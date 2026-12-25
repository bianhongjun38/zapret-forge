-- zapret-forge custom Lua 5.5 plugin: Telemetry-Enabled Circular Orchestrator
-- Wraps bol-van/zapret2's standard zapret-auto.lua `circular` orchestrator and emits
-- structured `FORGE_ROTATE` markers on stderr whenever a per-host strategy rotates,
-- enabling millisecond visibility in zapret-forge's Watchdog & Web Console.
--
-- Load order:
--   --lua-init=@zapret-lib.lua
--   --lua-init=@zapret-antidpi.lua
--   --lua-init=@zapret-auto.lua
--   --lua-init=@forge-allproto.lua
--   --lua-init=@forge-telemetry.lua

function forge_circular(ctx, desync)
    if type(circular) ~= "function" then
        error("forge_circular: zapret-auto.lua must be loaded before forge-telemetry.lua")
    end

    -- Snapshot current per-host strategy index before circular evaluates failure counters
    local hrec = nil
    local prev_strategy = nil
    if desync.track and type(automate_host_record) == "function" then
        hrec = automate_host_record(desync)
        if hrec then
            prev_strategy = hrec.nstrategy
        end
    end

    local verdict = circular(ctx, desync)

    if hrec and prev_strategy and hrec.nstrategy and hrec.nstrategy ~= prev_strategy then
        local host = (type(standard_hostkey) == "function" and standard_hostkey(desync)) or "unknown"
        local total = hrec.ctstrategy or 0
        -- Always emit rotation event via DLOG_ERR so it surfaces even without verbose --debug
        DLOG_ERR("FORGE_ROTATE host=" .. tostring(host) .. " from=" .. tostring(prev_strategy) .. " to=" .. tostring(hrec.nstrategy) .. " total=" .. tostring(total))
    end

    return verdict
end
