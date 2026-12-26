//! Multi-Engine Strategy Compiler (winws2 / winws / ByeDPI / SpoofDPI) & Packet Flow Visualizer IR.

pub mod vault;
pub use vault::strategy_vault;

use crate::config::{ensure_applist_file, resolve_path, ForgeConfig};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct DesyncAction {
    pub func: &'static str,
    pub params: Vec<(&'static str, &'static str)>,
    pub payload: &'static str,
    pub label: &'static str,
}

#[derive(Debug, Clone)]
pub struct StrategySpec {
    pub id: &'static str,
    pub name: &'static str,
    pub origin: &'static str,
    pub transport: &'static str,
    pub protocols: Vec<&'static str>,
    pub summary: &'static str,
    pub stealth_rating: u8,
    pub needs_inbound: bool,
    pub actions: Vec<DesyncAction>,
    pub winws1_args: Vec<&'static str>,
    pub byedpi_args: Vec<&'static str>,
    pub tags: Vec<&'static str>,
}

impl StrategySpec {
    pub fn to_json(&self) -> Value {
        let acts: Vec<Value> = self
            .actions
            .iter()
            .map(|a| {
                let mut pm = serde_json::Map::new();
                for (k, v) in &a.params {
                    pm.insert((*k).into(), Value::String((*v).into()));
                }
                json!({
                    "func": a.func,
                    "params": pm,
                    "payload": a.payload,
                    "label": a.label,
                })
            })
            .collect();
        json!({
            "id": self.id,
            "name": self.name,
            "origin": self.origin,
            "transport": self.transport,
            "protocols": self.protocols,
            "summary": self.summary,
            "stealth_rating": self.stealth_rating,
            "needs_inbound": self.needs_inbound,
            "tags": self.tags,
            "actions": acts,
            "winws1_preview": self.winws1_args.join(" "),
            "byedpi_preview": self.byedpi_args.join(" "),
            "packet_flow": build_packet_flow(self),
        })
    }
}

pub fn get_strategy(id: &str) -> Option<StrategySpec> {
    strategy_vault().into_iter().find(|s| s.id == id)
}

pub fn list_strategies_json() -> Vec<Value> {
    strategy_vault().iter().map(|s| s.to_json()).collect()
}

fn has_entries(path: &Path) -> bool {
    let Ok(txt) = fs::read_to_string(path) else { return false };
    txt.trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .any(|l| !l.is_empty() && !l.starts_with('#'))
}

fn merge_ports(specs: &[String]) -> String {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for sp in specs {
        for raw in sp.split(',') {
            let tok = raw.trim();
            if !tok.is_empty() && seen.insert(tok.to_string()) {
                out.push(tok.to_string());
            }
        }
    }
    out.join(",")
}

fn format_lua_desync(
    action: &DesyncAction,
    strategy_num: Option<usize>,
    ttl_override: Option<u32>,
    force_payload_all: bool,
) -> String {
    let mut parts = vec![action.func.to_string()];
    let mut has_payload = false;
    for (k, v) in &action.params {
        if *k == "payload" {
            has_payload = true;
        }
        if *k == "ip_ttl" {
            if let Some(ttl) = ttl_override {
                parts.push(format!("ip_ttl={ttl}"));
                continue;
            }
        }
        if v.is_empty() {
            parts.push((*k).to_string());
        } else {
            parts.push(format!("{k}={v}"));
        }
    }
    if force_payload_all && !has_payload && !matches!(action.func, "syndata" | "wssize_fixer" | "oob") {
        parts.push("payload=all".to_string());
    }
    if let Some(num) = strategy_num {
        parts.push(format!("strategy={num}"));
    }
    format!("--lua-desync={}", parts.join(":"))
}

#[derive(Default)]
pub struct Winws2CompileOpts<'a> {
    pub override_strategy_id: Option<&'a str>,
    pub raw_filter: Option<&'a str>,
    pub ttl_override: Option<u32>,
    pub extra_target_ips: &'a [String],
    pub allow_empty_sets: bool,
    pub require_auto_lua: bool,
}

pub fn compile_winws2_args(cfg: &ForgeConfig, root: &Path, opts: &Winws2CompileOpts<'_>) -> Result<Vec<String>, String> {
    let z2_lua = resolve_path(root, &cfg.paths.winws2_lua_dir);
    let forge_lua = resolve_path(root, &cfg.paths.forge_lua_dir);
    let exclude_ipset = resolve_path(root, &cfg.paths.exclude_ipset);
    let applist_path = ensure_applist_file(cfg, root);

    let active_sets: Vec<_> = cfg.sets.iter().filter(|s| s.enabled).collect();
    if active_sets.is_empty() {
        return Err("No enabled Target Sets in configuration.".into());
    }

    let mut tcp_ports = Vec::new();
    let mut udp_ports = Vec::new();
    let mut need_tcp_in = false;
    let mut need_udp_in = false;
    let mut use_circular_any = false;
    let auto_lua_exists = z2_lua.join("zapret-auto.lua").exists();
    let allow_circular = !opts.require_auto_lua || auto_lua_exists;

    for s in &active_sets {
        if s.transport == "tcp" {
            tcp_ports.push(s.ports.trim().to_string());
        } else {
            udp_ports.push(s.ports.trim().to_string());
        }
        let chain_len = if !s.circular_strategies.is_empty() {
            s.circular_strategies.len()
        } else {
            cfg.circular.strategies.len()
        };
        let use_circ = allow_circular
            && opts.override_strategy_id.is_none()
            && cfg.circular_enabled
            && s.strategy_mode == "circular"
            && chain_len >= 2;
        if use_circ {
            use_circular_any = true;
            if s.transport == "tcp" {
                need_tcp_in = true;
            } else {
                need_udp_in = true;
            }
        } else {
            let sid = opts
                .override_strategy_id
                .or(if s.strategy_id.is_empty() { None } else { Some(s.strategy_id.as_str()) })
                .unwrap_or(cfg.active_strategy.as_str());
            let spec = get_strategy(sid).ok_or_else(|| format!("Unknown strategy: {sid}"))?;
            if spec.needs_inbound && s.transport == "tcp" {
                need_tcp_in = true;
            }
        }
    }

    let mut args = Vec::new();
    if let Some(rf) = opts.raw_filter {
        args.push(format!("--wf-priority={}", cfg.wf_priority.max(2000)));
        args.push(format!("--wf-raw-filter={rf}"));
    } else {
        if cfg.wf_priority > 0 {
            args.push(format!("--wf-priority={}", cfg.wf_priority));
        }
        if !tcp_ports.is_empty() {
            let mt = merge_ports(&tcp_ports);
            args.push(format!("--wf-tcp-out={mt}"));
            if need_tcp_in {
                args.push(format!("--wf-tcp-in={mt}"));
            }
        }
        if !udp_ports.is_empty() {
            let mu = merge_ports(&udp_ports);
            args.push(format!("--wf-udp-out={mu}"));
            if need_udp_in {
                args.push(format!("--wf-udp-in={mu}"));
            }
        }
    }

    args.push("--blob=zero4:0x00000000".into());
    args.push(format!("--lua-init=@{}", z2_lua.join("zapret-lib.lua").display()));
    args.push(format!("--lua-init=@{}", z2_lua.join("zapret-antidpi.lua").display()));
    if use_circular_any {
        args.push(format!("--lua-init=@{}", z2_lua.join("zapret-auto.lua").display()));
    }
    let forge_allproto = forge_lua.join("forge-allproto.lua");
    if forge_allproto.exists() {
        args.push(format!("--lua-init=@{}", forge_allproto.display()));
    }
    let forge_telemetry = forge_lua.join("forge-telemetry.lua");
    if use_circular_any && forge_telemetry.exists() {
        args.push(format!("--lua-init=@{}", forge_telemetry.display()));
    }

    let has_exclude_tpl = has_entries(&exclude_ipset);
    if has_exclude_tpl && opts.raw_filter.is_none() {
        args.push("--template=forge_excl".into());
        args.push(format!("--ipset-exclude={}", exclude_ipset.display()));
        args.push("--new".into());
    }

    let mut compiled_profiles = 0usize;
    for s in &active_sets {
        let ipset_path = if s.ipset_file.trim().is_empty() {
            None
        } else {
            Some(resolve_path(root, s.ipset_file.trim()))
        };
        let hostlist_path = if s.hostlist_file.trim().is_empty() {
            None
        } else {
            Some(resolve_path(root, s.hostlist_file.trim()))
        };

        let mut has_target = !opts.extra_target_ips.is_empty() || opts.raw_filter.is_some();
        if ipset_path.as_ref().map(|p| has_entries(p)).unwrap_or(false) {
            has_target = true;
        }
        if hostlist_path.as_ref().map(|p| has_entries(p)).unwrap_or(false) {
            has_target = true;
        }
        if !has_target && !opts.allow_empty_sets {
            continue;
        }

        if compiled_profiles > 0 {
            args.push("--new".into());
        }
        compiled_profiles += 1;

        args.push(format!("--name={}", s.id));
        if has_exclude_tpl && opts.raw_filter.is_none() {
            args.push("--import=forge_excl".into());
        }
        if s.transport == "tcp" {
            args.push(format!("--filter-tcp={}", s.ports.trim()));
        } else {
            args.push(format!("--filter-udp={}", s.ports.trim()));
        }

        if !opts.extra_target_ips.is_empty() {
            for ip in opts.extra_target_ips {
                args.push(format!("--ipset-ip={ip}"));
            }
        } else {
            if let Some(ref p) = ipset_path {
                if has_entries(p) {
                    args.push(format!("--ipset={}", p.display()));
                }
            }
            if let Some(ref p) = hostlist_path {
                if has_entries(p) {
                    args.push(format!("--hostlist={}", p.display()));
                }
            }
        }

        if let Some(ref ap) = applist_path {
            if s.use_applist {
                args.push(format!("--applist={}", ap.display()));
            }
        }
        if !s.out_range.trim().is_empty() {
            args.push(format!("--out-range={}", s.out_range.trim()));
        }

        let use_circ = allow_circular
            && opts.override_strategy_id.is_none()
            && cfg.circular_enabled
            && s.strategy_mode == "circular";
        let raw_chain = if !s.circular_strategies.is_empty() {
            &s.circular_strategies
        } else {
            &cfg.circular.strategies
        };
        let chain_specs: Vec<StrategySpec> = raw_chain
            .iter()
            .filter_map(|id| get_strategy(id))
            .filter(|sp| sp.transport == s.transport)
            .collect();
        let force_all = matches!(s.protocol.as_str(), "unknown" | "mixed");

        if use_circ && chain_specs.len() >= 2 {
            if s.transport == "tcp" {
                args.push(format!("--in-range=-s{}", cfg.circular.maxseq + 1460));
            }
            if matches!(s.protocol.as_str(), "unknown" | "mixed" | "quic") {
                args.push("--payload=all".into());
            }
            let circ_fn = if forge_telemetry.exists() { "forge_circular" } else { "circular" };
            let mut c_parts = vec![
                circ_fn.to_string(),
                format!("fails={}", cfg.circular.fails),
                format!("time={}", cfg.circular.time),
                format!("retrans={}", cfg.circular.retrans),
                format!("inseq={}", cfg.circular.inseq),
                format!("maxseq={}", cfg.circular.maxseq),
            ];
            if cfg.circular.reset {
                c_parts.push("reset".into());
            }
            args.push(format!("--lua-desync={}", c_parts.join(":")));
            for (idx, spec) in chain_specs.iter().enumerate() {
                for action in &spec.actions {
                    args.push(format_lua_desync(action, Some(idx + 1), opts.ttl_override, force_all));
                }
            }
        } else {
            let sid = opts
                .override_strategy_id
                .or(if s.strategy_id.is_empty() { None } else { Some(s.strategy_id.as_str()) })
                .unwrap_or(cfg.active_strategy.as_str());
            let spec = get_strategy(sid).ok_or_else(|| format!("Unknown strategy: {sid}"))?;
            if spec.needs_inbound && s.transport == "tcp" {
                args.push("--in-range=-d4".into());
            }
            match s.protocol.as_str() {
                "tls" => args.push("--payload=tls_client_hello".into()),
                "http" => args.push("--payload=http_req".into()),
                _ => args.push("--payload=all".into()),
            }
            for action in &spec.actions {
                args.push(format_lua_desync(action, None, opts.ttl_override, force_all));
            }
        }
    }

    if compiled_profiles == 0 {
        return Err("All enabled Target Sets have empty IPSets/Hostlists.".into());
    }
    Ok(args)
}

pub fn compile_winws1_args(
    cfg: &ForgeConfig,
    root: &Path,
    override_strategy_id: Option<&str>,
    allow_empty_sets: bool,
) -> Result<Vec<String>, String> {
    let active_sets: Vec<_> = cfg.sets.iter().filter(|s| s.enabled).collect();
    let tcp_ports: Vec<String> = active_sets.iter().filter(|s| s.transport == "tcp").map(|s| s.ports.clone()).collect();
    let udp_ports: Vec<String> = active_sets.iter().filter(|s| s.transport == "udp").map(|s| s.ports.clone()).collect();

    let mut args = Vec::new();
    if !tcp_ports.is_empty() {
        args.push(format!("--wf-tcp={}", merge_ports(&tcp_ports)));
    }
    if !udp_ports.is_empty() {
        args.push(format!("--wf-udp={}", merge_ports(&udp_ports)));
    }

    let mut compiled = 0usize;
    for s in &active_sets {
        let ipset_path = if s.ipset_file.trim().is_empty() {
            None
        } else {
            Some(resolve_path(root, s.ipset_file.trim()))
        };
        if !allow_empty_sets && !ipset_path.as_ref().map(|p| has_entries(p)).unwrap_or(false) {
            continue;
        }
        if compiled > 0 {
            args.push("--new".into());
        }
        compiled += 1;
        let sid = override_strategy_id
            .or(if s.strategy_id.is_empty() { None } else { Some(s.strategy_id.as_str()) })
            .unwrap_or(cfg.active_strategy.as_str());
        let spec = get_strategy(sid).ok_or_else(|| format!("Unknown strategy: {sid}"))?;
        if s.transport == "tcp" {
            args.push(format!("--filter-tcp={}", s.ports.trim()));
        } else {
            args.push(format!("--filter-udp={}", s.ports.trim()));
        }
        if let Some(ref p) = ipset_path {
            if has_entries(p) {
                args.push(format!("--ipset={}", p.display()));
            }
        }
        for tok in &spec.winws1_args {
            args.push((*tok).to_string());
        }
        if matches!(s.protocol.as_str(), "unknown" | "mixed" | "quic")
            && !spec.winws1_args.contains(&"--dpi-desync-any-protocol=1")
        {
            args.push("--dpi-desync-any-protocol=1".into());
        }
    }
    if compiled == 0 {
        return Err("No non-empty sets to compile for winws v1 fallback.".into());
    }
    Ok(args)
}

pub fn compile_byedpi_args(cfg: &ForgeConfig, strategy_id: Option<&str>, conn_ip: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "--ip".into(),
        cfg.byedpi.listen_host.clone(),
        "--port".into(),
        cfg.byedpi.listen_port.to_string(),
    ];
    if let Some(ip) = conn_ip {
        if !ip.is_empty() {
            args.push("--conn-ip".into());
            args.push(ip.to_string());
        }
    }
    if cfg.byedpi.tls_only {
        args.push("-K".into());
        args.push("tls".into());
    }
    if let Some(sid) = strategy_id {
        if let Some(spec) = get_strategy(sid) {
            if !spec.byedpi_args.is_empty() {
                for a in spec.byedpi_args {
                    args.push(a.to_string());
                }
                return args;
            }
        }
    }
    args.extend(cfg.byedpi.extra_args.clone());
    args
}

pub fn compile_spoofdpi_args(cfg: &ForgeConfig) -> Vec<String> {
    let mut args = vec![
        "--addr".into(),
        cfg.spoofdpi.listen_host.clone(),
        "--port".into(),
        cfg.spoofdpi.listen_port.to_string(),
        "--window-size".into(),
        cfg.spoofdpi.chunk_size.to_string(),
    ];
    args.extend(cfg.spoofdpi.extra_args.clone());
    args
}

pub fn build_packet_flow(spec: &StrategySpec) -> Value {
    let mut packets: Vec<Value> = Vec::new();
    let mut t_ms = 0u32;

    if spec.transport == "tcp" {
        let has_syndata = spec.actions.iter().any(|a| a.func == "syndata");
        let has_wssize = spec.actions.iter().any(|a| a.func == "wssize_fixer");
        let fooling: Vec<&str> = if has_syndata {
            vec!["syndata"]
        } else if has_wssize {
            vec!["wssize=1:6"]
        } else {
            vec![]
        };
        packets.push(json!({
            "seq": packets.len() + 1, "t_ms": t_ms, "kind": "syn",
            "flags": if has_syndata { "SYN + DATA" } else { "SYN" },
            "label": if has_syndata { "SYN + Decoy Payload" } else { "TCP SYN" },
            "detail": if has_wssize { "Win=1:6 (Shrink)" } else if has_syndata { "Injects decoy before ClientHello" } else { "Standard 3-way handshake" },
            "fooling": fooling,
            "dpi_sees": if has_syndata { "Confused state / Decoy" } else { "Session start" },
            "server_sees": if has_syndata { "Ignores SYN payload (RFC)" } else { "SYN-ACK" },
            "dropped_before_server": false,
        }));
        t_ms += 1;
    }

    for action in &spec.actions {
        if action.func == "syndata" { continue; }
        let get_p = |k: &str| action.params.iter().find(|(pk, _)| *pk == k).map(|(_, pv)| *pv);
        let mut fooling: Vec<String> = Vec::new();
        if get_p("badsum").is_some() { fooling.push("badsum".into()); }
        if let Some(v) = get_p("tcp_seq") { fooling.push(format!("seq{v}")); }
        if let Some(v) = get_p("tcp_ack") { fooling.push(format!("ack{v}")); }
        if let Some(v) = get_p("tcp_ts") { fooling.push(format!("ts{v}")); }
        if let Some(v) = get_p("ip_ttl") { fooling.push(format!("TTL={v}")); }
        if let Some(v) = get_p("ip_id") { fooling.push(format!("ip_id={v}")); }
        if let Some(v) = get_p("tls_mod") { fooling.push(format!("tls_mod:{v}")); }
        if get_p("payload") == Some("all") || action.payload == "all" { fooling.push("payload=all".into()); }

        match action.func {
            "tls_client_hello_clone" => {
                packets.push(json!({
                    "seq": packets.len() + 1, "t_ms": t_ms, "kind": "meta", "flags": "LUA",
                    "label": "Clone Real ClientHello",
                    "detail": format!("Keep real JA3, swap SNI -> {}", get_p("sni_first").unwrap_or("decoy")),
                    "fooling": ["ja3-clone"], "dpi_sees": "Not on wire (in-memory)", "server_sees": "Not on wire",
                    "dropped_before_server": false,
                }));
            }
            "fake" => {
                let rep = get_p("repeats").unwrap_or("1");
                packets.push(json!({
                    "seq": packets.len() + 1, "t_ms": t_ms, "kind": "fake",
                    "flags": if spec.transport == "udp" { "UDP" } else { "PSH,ACK" },
                    "label": format!("FAKE {} x{rep}", get_p("blob").unwrap_or("decoy")),
                    "detail": if action.label.is_empty() { "Injected decoy packet" } else { action.label },
                    "fooling": fooling,
                    "dpi_sees": "Parses fake SNI/header (POISONED)",
                    "server_sees": "Drops invalid packet",
                    "dropped_before_server": true,
                }));
                t_ms += 1;
            }
            "multisplit" | "multidisorder" => {
                let ordered = action.func == "multisplit";
                let split_pos = get_p("pos").unwrap_or("1,midsld");
                let mut parts = vec!["Part 1 (Head)", "Part 2 (Mid-SNI)", "Part 3 (Tail)"];
                if !ordered { parts.reverse(); }
                for (idx, part_name) in parts.into_iter().enumerate() {
                    let mut extra: Vec<String> = Vec::new();
                    if idx == 0 {
                        if let Some(sv) = get_p("seqovl") { extra.push(format!("seqovl={sv}")); }
                    }
                    if !ordered { extra.push("reverse-order".into()); }
                    if get_p("payload") == Some("all") { extra.push("payload=all".into()); }
                    packets.push(json!({
                        "seq": packets.len() + 1, "t_ms": t_ms, "kind": "real", "flags": "PSH,ACK",
                        "label": format!("REAL {part_name}"), "detail": format!("Split @ {split_pos}"),
                        "fooling": extra, "dpi_sees": "Fragmented / out-of-order (BLIND)",
                        "server_sees": "Reassembles full TCP stream cleanly", "dropped_before_server": false,
                    }));
                    t_ms += 1;
                }
            }
            "fakedsplit" | "fakeddisorder" | "hostfakesplit" => {
                let is_host = action.func == "hostfakesplit";
                let fake_lbl = if is_host {
                    format!("FAKE Host ({})", get_p("host").unwrap_or("decoy"))
                } else {
                    "FAKE Split Pre-Decoy".to_string()
                };
                packets.push(json!({
                    "seq": packets.len() + 1, "t_ms": t_ms, "kind": "fake", "flags": "PSH,ACK",
                    "label": fake_lbl, "detail": "Interleaved before real segment",
                    "fooling": fooling, "dpi_sees": "Reads fake domain/bytes (POISONED)",
                    "server_sees": "Discards fooled fake", "dropped_before_server": true,
                }));
                t_ms += 1;
                packets.push(json!({
                    "seq": packets.len() + 1, "t_ms": t_ms, "kind": "real", "flags": "PSH,ACK",
                    "label": "REAL SNI Part A + Part B",
                    "detail": format!("Mid-host split @ {}", get_p("midhost").or_else(|| get_p("pos")).unwrap_or("midsld")),
                    "fooling": if get_p("payload") == Some("all") { vec!["payload=all"] } else { vec![] },
                    "dpi_sees": "Overwritten by surrounding fakes",
                    "server_sees": "Reassembles intact payload", "dropped_before_server": false,
                }));
                t_ms += 1;
                packets.push(json!({
                    "seq": packets.len() + 1, "t_ms": t_ms, "kind": "fake", "flags": "PSH,ACK",
                    "label": "FAKE Post-Overwrite Decoy", "detail": "Overwrites DPI reassembly buffer",
                    "fooling": fooling, "dpi_sees": "Corrupted buffer",
                    "server_sees": "Discards fooled fake", "dropped_before_server": true,
                }));
                t_ms += 1;
            }
            "oob" => {
                packets.push(json!({
                    "seq": packets.len() + 1, "t_ms": t_ms, "kind": "oob", "flags": "PSH,ACK,URG",
                    "label": format!("REAL + 1B OOB ('{}') @ {}", get_p("char").unwrap_or("a"), get_p("urp").unwrap_or("midsld")),
                    "detail": "Urgent Pointer hides 1 junk byte inside SNI",
                    "fooling": ["TH_URG", &format!("urp={}", get_p("urp").unwrap_or("midsld"))],
                    "dpi_sees": "Corrupted SNI string",
                    "server_sees": "TCP stack strips URG byte -> clean SNI", "dropped_before_server": false,
                }));
                t_ms += 1;
            }
            "wssize_fixer" => {
                packets.push(json!({
                    "seq": packets.len() + 1, "t_ms": t_ms, "kind": "meta", "flags": "ACK (WIN)",
                    "label": format!("WSSize {}:{} -> Restore @ {}", get_p("wsize").unwrap_or("1"), get_p("scale").unwrap_or("6"), get_p("cutoff").unwrap_or("d2")),
                    "detail": "Forces ServerHello fragmentation then restores full speed",
                    "fooling": ["wssize_fixer"], "dpi_sees": "ServerHello split into tiny chunks",
                    "server_sees": "Full throughput restored after handshake", "dropped_before_server": false,
                }));
                t_ms += 1;
            }
            "http_methodeol" => {
                packets.push(json!({
                    "seq": packets.len() + 1, "t_ms": t_ms, "kind": "real", "flags": "PSH,ACK",
                    "label": "CRLF + HTTP Request",
                    "detail": "Prepends \\r\\n before GET/POST (RFC 9112 tolerant)",
                    "fooling": ["http_methodeol"], "dpi_sees": "HTTP parser desynced",
                    "server_sees": "Ignores leading CRLF -> HTTP 101/200", "dropped_before_server": false,
                }));
                t_ms += 1;
            }
            "forge_quic_v2_decoy" => {
                packets.push(json!({
                    "seq": packets.len() + 1, "t_ms": t_ms, "kind": "fake", "flags": "UDP QUICv2",
                    "label": "Crafted 1200B QUIC v2 Decoy",
                    "detail": "Mirrors real DCID/SCID with 0x6b3343cf long header",
                    "fooling": ["quic-v2-decoy"], "dpi_sees": "Desynced QUIC Initial parser",
                    "server_sees": "Ignores version mismatch, completes real v1", "dropped_before_server": true,
                }));
                t_ms += 1;
            }
            "udplen" => {
                packets.push(json!({
                    "seq": packets.len() + 1, "t_ms": t_ms, "kind": "real", "flags": "UDP PAD",
                    "label": format!("REAL UDP +{}B", get_p("increment").unwrap_or("32")),
                    "detail": "Defeats packet-length heuristics",
                    "fooling": [format!("udplen+{}", get_p("increment").unwrap_or("32"))],
                    "dpi_sees": "Non-matching packet size", "server_sees": "Valid UDP datagram",
                    "dropped_before_server": false,
                }));
                t_ms += 1;
            }
            _ => {}
        }
    }

    json!({
        "strategy_id": spec.id,
        "transport": spec.transport,
        "protocols": spec.protocols,
        "packet_count": packets.len(),
        "packets": packets,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_12_strategies_compile_and_visualize() {
        let mut cfg = ForgeConfig::default();
        for s in &mut cfg.sets {
            s.enabled = true;
        }
        let w2 = compile_winws2_args(
            &cfg,
            Path::new("."),
            &Winws2CompileOpts { allow_empty_sets: true, ..Default::default() },
        )
        .unwrap();
        let joined = w2.join(" ");
        assert!(joined.contains("--wf-tcp-in="));
        assert!(joined.contains("--wf-udp-out="));
        assert!(joined.contains("payload=all"));

        let v = strategy_vault();
        assert_eq!(v.len(), 12);
        for sp in &v {
            assert!(build_packet_flow(sp)["packet_count"].as_u64().unwrap_or(0) >= 1);
            for a in &sp.actions {
                if a.func == "fakedsplit" {
                    for (k, val) in &a.params {
                        if *k == "pos" {
                            assert!(!val.contains(','));
                        }
                    }
                }
            }
        }
    }
}
