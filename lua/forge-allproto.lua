-- zapret-forge custom Lua 5.5 plugin: All-Protocol DPI Desync Helpers
-- Designed for bol-van/zapret2 v1.0.9+ (loaded after zapret-lib.lua and zapret-antidpi.lua).
--
-- Functions provided:
--   1. forge_quic_v2_decoy : Injects a crafted 1200-byte QUIC v2 (RFC 9369, 0x6b3343cf)
--                            Initial decoy mirroring the real packet's DCID/SCID right
--                            before the genuine QUIC v1 Initial to desync L7 QUIC DPI.
--   2. forge_non_tls_guard : Explicitly handles unknown-payload TCP first packets
--                            (Shadowsocks / SS-2022 / VMess / Mieru / custom binary)
--                            without relying on L7 protocol dissectors.

local QUIC_V1_VERSION = string.char(0x00, 0x00, 0x00, 0x01)
local QUIC_V2_INITIAL_HDR = string.char(0xd0, 0x6b, 0x33, 0x43, 0xcf)

-- Injects a RFC 9369 QUIC v2 Initial decoy mirroring real DCID/SCID.
-- Safe no-op on non-UDP or non-QUIC-v1 packets.
function forge_quic_v2_decoy(ctx, desync)
    if not desync.dis.udp then
        if not desync.dis.icmp then
            instance_cutoff_shim(ctx, desync)
        end
        return
    end
    direction_cutoff_opposite(ctx, desync)
    if not desync.outgoing or not replay_first(desync) then
        return
    end

    local payload = desync.dis.payload
    if not payload or #payload < 16 then
        return
    end
    -- Verify QUIC v1 long-header Initial signature (version bytes 2..5 == 0x00000001)
    if string.sub(payload, 2, 5) ~= QUIC_V1_VERSION then
        return
    end

    local dcid_len = string.byte(payload, 6)
    if not dcid_len or dcid_len < 4 or dcid_len > 20 then
        return
    end
    local scid_len_pos = 7 + dcid_len
    if #payload < scid_len_pos then
        return
    end
    local scid_len = string.byte(payload, scid_len_pos)
    if not scid_len or scid_len > 20 then
        return
    end
    local hdr_end = scid_len_pos + scid_len
    if #payload < hdr_end then
        return
    end

    -- Build a 1200-byte QUIC v2 Initial decoy carrying the real CID pair
    local decoy_hdr = QUIC_V2_INITIAL_HDR .. string.sub(payload, 6, hdr_end)
    local pad_len = 1200 - #decoy_hdr
    if pad_len < 0 then
        pad_len = 0
    end
    local decoy = decoy_hdr .. string.rep("\x00", pad_len)
    if b_debug then
        DLOG("forge_quic_v2_decoy: sending 1200B QUICv2 decoy dcid_len=" .. dcid_len .. " scid_len=" .. scid_len)
    end
    rawsend_payload_segmented(desync, decoy)
end

-- All-protocol TCP splitter for non-TLS unknown payloads (SS / SS-2022 / VMess / Mieru).
-- Splits first outgoing data packet at byte `pos` (default 2) regardless of L7 recognition.
-- arg: pos=N (default 2), seqovl=N (optional)
function forge_non_tls_guard(ctx, desync)
    if not desync.dis.tcp then
        if not desync.dis.icmp then
            instance_cutoff_shim(ctx, desync)
        end
        return
    end
    direction_cutoff_opposite(ctx, desync)
    if not direction_check(desync) then
        return
    end
    local data = desync.reasm_data or desync.dis.payload
    if not data or #data < 4 then
        return
    end
    if not replay_first(desync) then
        if replay_drop(desync) then
            return VERDICT_DROP
        end
        return
    end

    local split_at = tonumber(desync.arg.pos) or 2
    if split_at < 1 or split_at >= #data then
        return
    end

    local part1 = string.sub(data, 1, split_at)
    local part2 = string.sub(data, split_at + 1)
    if b_debug then
        DLOG("forge_non_tls_guard: splitting payload(" .. #data .. "B) at byte " .. split_at)
    end
    if not rawsend_payload_segmented(desync, part1, 0) then
        return VERDICT_PASS
    end
    if not rawsend_payload_segmented(desync, part2, split_at) then
        return VERDICT_PASS
    end
    replay_drop_set(desync)
    return VERDICT_DROP
end
