#!/usr/bin/env node
// qsg-preflight 1.0.0 - offline, read-only host-readiness and air-gap preflight.
// Zero dependencies (Node.js >= 18 built-ins only). Makes no network calls and
// sends no telemetry. Every check only reads OS state; nothing is modified.
// Copyright 2026 Quorum Seal Group. MIT License.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { performance } from "node:perf_hooks";

const TOOL = "qsg-preflight";
const VERSION = "1.0.0";
const SCHEMA_VERSION = "1.0.0";
const FOOTER =
  "Need continuous offline enforcement & signed SHA-512/Ed25519 audit logs? https://quorumsealgroup.com/watchdog/ | CMMC: https://quorumsealgroup.com/cmmc/";

const MAX_DEPTH = 3;
const MAX_ENTRIES = 500;
const CMD_TIMEOUT_MS = 8000;

const HELP = `qsg-preflight ${VERSION} - offline, read-only host-readiness and air-gap preflight

USAGE
  qsg-preflight [options]

OPTIONS
  --json                 Print a deterministic JSON report instead of the terminal report
  --airgap               Strict mode: any non-loopback listener or active connection is FAIL
  --path <dir>           Directory to scan for permission drift (repeatable).
                         Default: current directory + user config directory (if present)
  --rss-warn-mb <N>      Flag processes whose resident memory exceeds N MiB (default: 1024)
  --version              Print the version and exit
  --help, -h             Show this help and exit

CHECKS (all read-only)
  net-exposure      Non-loopback listening ports and active connections
  proc-bounds       Processes above the memory threshold and cgroup memory limits (Linux)
  perm-drift        World-writable entries and lax-permission scripts (depth <= 3, <= 500 entries)
  audit-readiness   Whether signed or tamper-evident local audit logging is present

EXIT CODES
  0  all checks PASS
  1  at least one WARN, no FAIL
  2  at least one FAIL, or invalid usage

Runs fully offline with zero dependencies and zero telemetry.
`;

// ---------------------------------------------------------------------------
// Argument parsing
// ---------------------------------------------------------------------------

function parseArgs(argv) {
  const opts = { json: false, airgap: false, paths: [], rssWarnMb: 1024, help: false, version: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const eq = arg.startsWith("--") ? arg.indexOf("=") : -1;
    const name = eq > 0 ? arg.slice(0, eq) : arg;
    const inline = eq > 0 ? arg.slice(eq + 1) : null;
    const takeValue = () => {
      if (inline !== null) return inline;
      if (i + 1 >= argv.length) throw new Error(`${name} requires a value`);
      return argv[++i];
    };
    switch (name) {
      case "--json": opts.json = true; break;
      case "--airgap": opts.airgap = true; break;
      case "--help": case "-h": opts.help = true; break;
      case "--version": case "-v": opts.version = true; break;
      case "--path": {
        const v = takeValue();
        if (!v) throw new Error("--path requires a non-empty directory");
        opts.paths.push(v);
        break;
      }
      case "--rss-warn-mb": {
        const v = takeValue();
        const n = Number(v);
        if (!Number.isFinite(n) || n <= 0) throw new Error(`--rss-warn-mb must be a positive number (got "${v}")`);
        opts.rssWarnMb = n;
        break;
      }
      default:
        throw new Error(`unknown option "${arg}"`);
    }
  }
  return opts;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function run(cmd, args) {
  try {
    const r = spawnSync(cmd, args, {
      encoding: "utf8",
      timeout: CMD_TIMEOUT_MS,
      windowsHide: true,
      maxBuffer: 32 * 1024 * 1024,
      stdio: ["ignore", "pipe", "pipe"],
    });
    if (r.error || r.status !== 0 || typeof r.stdout !== "string") return null;
    return r.stdout;
  } catch {
    return null;
  }
}

function readText(p) {
  try { return fs.readFileSync(p, "utf8"); } catch { return null; }
}

function exists(p) {
  try { fs.statSync(p); return true; } catch { return false; }
}

function plural(n, word) {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

function topCounts(items, limit = 6) {
  const m = new Map();
  for (const it of items) m.set(it, (m.get(it) || 0) + 1);
  return [...m.entries()]
    .sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0])))
    .slice(0, limit)
    .map(([k, v]) => (v > 1 ? `${k} (x${v})` : String(k)));
}

// ---------------------------------------------------------------------------
// Check 1: Network & outbound exposure
// ---------------------------------------------------------------------------

function splitHostPort(s) {
  if (!s) return { host: "", port: "" };
  s = s.trim();
  if (s.startsWith("[")) {
    const end = s.indexOf("]");
    if (end > 0) return { host: s.slice(1, end), port: s.slice(end + 2) };
  }
  const idx = s.lastIndexOf(":");
  if (idx < 0) return { host: s, port: "" };
  return { host: s.slice(0, idx), port: s.slice(idx + 1) };
}

function isLoopbackHost(h) {
  if (!h) return false;
  h = h.toLowerCase().replace(/^\[|\]$/g, "");
  const pct = h.indexOf("%");
  if (pct >= 0) h = h.slice(0, pct);
  if (h === "::1" || h === "localhost") return true;
  if (/^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h)) return true;
  const mapped = h.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (mapped) return mapped[1].startsWith("127.");
  const hexMapped = h.match(/^::ffff:([0-9a-f]{1,4}):[0-9a-f]{1,4}$/);
  if (hexMapped) return parseInt(hexMapped[1], 16) >> 8 === 127;
  return false;
}

function isUnspecifiedHost(h) {
  if (h === undefined || h === null) return true;
  h = h.toLowerCase().replace(/^\[|\]$/g, "");
  return h === "" || h === "*" || h === "0.0.0.0" || h === "::" || h === "::0";
}

function parseSs(out) {
  const rows = [];
  for (const line of out.split(/\r?\n/)) {
    const t = line.trim();
    if (!t) continue;
    const f = t.split(/\s+/);
    if (f.length < 6) continue;
    const proto = f[0].toLowerCase();
    if (!/^(tcp|udp)$/.test(proto)) continue;
    rows.push({ proto, state: f[1].toUpperCase(), local: f[4], peer: f[5] });
  }
  return rows;
}

function hexToIpv4(hex) {
  const b = [];
  for (let i = 0; i < 8; i += 2) b.push(parseInt(hex.slice(i, i + 2), 16));
  return b.reverse().join(".");
}

function hexToIpv6(hex) {
  const bytes = [];
  for (let w = 0; w < 4; w++) {
    const word = hex.slice(w * 8, w * 8 + 8);
    for (let i = 6; i >= 0; i -= 2) bytes.push(parseInt(word.slice(i, i + 2), 16));
  }
  const groups = [];
  for (let i = 0; i < 16; i += 2) groups.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
  return groups.join(":");
}

const TCP_STATES = {
  "01": "ESTAB", "02": "SYN-SENT", "03": "SYN-RECV", "04": "FIN-WAIT-1", "05": "FIN-WAIT-2",
  "06": "TIME-WAIT", "07": "CLOSE", "08": "CLOSE-WAIT", "09": "LAST-ACK", "0A": "LISTEN", "0B": "CLOSING",
};

function parseProcNet(text, proto, v6) {
  const rows = [];
  if (text === null) return rows;
  const lines = text.split(/\r?\n/).slice(1);
  for (const line of lines) {
    const f = line.trim().split(/\s+/);
    if (f.length < 4) continue;
    const [lh, lp] = f[1].split(":");
    const [rh, rp] = f[2].split(":");
    if (!lh || !rh) continue;
    const lhost = v6 ? hexToIpv6(lh) : hexToIpv4(lh);
    const rhost = v6 ? hexToIpv6(rh) : hexToIpv4(rh);
    const st = f[3].toUpperCase();
    let state = proto === "tcp" ? (TCP_STATES[st] || st) : (st === "01" ? "ESTAB" : "UNCONN");
    const wrap = (h) => (v6 ? `[${h}]` : h);
    rows.push({
      proto,
      state,
      local: `${wrap(lhost)}:${parseInt(lp, 16)}`,
      peer: `${wrap(rhost)}:${rp === undefined ? "*" : parseInt(rp, 16)}`,
    });
  }
  return rows;
}

function parseNetstatWindows(out) {
  const rows = [];
  for (const line of out.split(/\r?\n/)) {
    const f = line.trim().split(/\s+/);
    if (f.length < 3) continue;
    const proto = f[0].toLowerCase();
    if (proto !== "tcp" && proto !== "udp") continue;
    if (proto === "tcp" && f.length >= 4) {
      rows.push({ proto, state: f[3].toUpperCase(), local: f[1], peer: f[2] });
    } else {
      rows.push({ proto, state: "UNCONN", local: f[1], peer: f[2] });
    }
  }
  return rows;
}

const ACTIVE_STATES = new Set([
  "ESTAB", "ESTABLISHED", "SYN-SENT", "SYN_SENT", "SYN-RECV", "SYN_RECV", "SYN_RECEIVED",
  "CLOSE-WAIT", "CLOSE_WAIT", "FIN-WAIT-1", "FIN-WAIT-2", "FIN_WAIT_1", "FIN_WAIT_2",
]);
const LISTEN_STATES = new Set(["LISTEN", "LISTENING"]);

function collectSockets() {
  if (process.platform === "win32") {
    const out = run("netstat", ["-ano"]);
    if (out !== null) return { source: "netstat -ano", rows: parseNetstatWindows(out) };
    return { source: null, rows: null };
  }
  if (process.platform === "linux") {
    const files = [
      ["/proc/net/tcp", "tcp", false],
      ["/proc/net/tcp6", "tcp", true],
      ["/proc/net/udp", "udp", false],
      ["/proc/net/udp6", "udp", true],
    ];
    let any = false;
    const rows = [];
    for (const [file, proto, v6] of files) {
      const text = readText(file);
      if (text === null) continue;
      any = true;
      rows.push(...parseProcNet(text, proto, v6));
    }
    if (any) return { source: "/proc/net/{tcp,tcp6,udp,udp6}", rows };
  }
  const out = run("ss", ["-H", "-tuna"]);
  if (out !== null) return { source: "ss -tuna", rows: parseSs(out) };
  const ns = run("netstat", ["-an"]);
  if (ns !== null) return { source: "netstat -an", rows: parseNetstatWindows(ns) };
  return { source: null, rows: null };
}

function checkNetExposure(airgap) {
  const id = "net-exposure";
  const title = "Network & Outbound Exposure";
  const { source, rows } = collectSockets();
  if (rows === null) {
    return {
      id, title, status: airgap ? "FAIL" : "WARN",
      summary: "Could not read the host socket table; network exposure is unverified" + (airgap ? " (fail-closed in --airgap mode)" : ""),
      details: { source: null, inspected: false },
    };
  }
  const listeners = [];
  const connections = [];
  let loopbackOnly = 0;
  for (const r of rows) {
    const local = splitHostPort(r.local);
    const peer = splitHostPort(r.peer);
    if (r.proto === "tcp" && LISTEN_STATES.has(r.state)) {
      if (isLoopbackHost(local.host)) loopbackOnly++;
      else listeners.push({ proto: "tcp", address: local.host, port: local.port });
      continue;
    }
    if (r.proto === "udp" && !ACTIVE_STATES.has(r.state)) {
      if (isLoopbackHost(local.host)) loopbackOnly++;
      else listeners.push({ proto: "udp", address: local.host, port: local.port });
      continue;
    }
    if (ACTIVE_STATES.has(r.state)) {
      const localLoop = isLoopbackHost(local.host);
      const peerLoop = isLoopbackHost(peer.host) || isUnspecifiedHost(peer.host);
      if (localLoop && peerLoop) { loopbackOnly++; continue; }
      connections.push({
        proto: r.proto,
        local: `${local.host}:${local.port}`,
        peer: `${peer.host}:${peer.port}`,
        peer_port: peer.port,
        state: r.state,
      });
    }
  }
  const exposed = listeners.length + connections.length;
  const details = {
    source,
    sockets_examined: rows.length,
    loopback_only_sockets: loopbackOnly,
    non_loopback_listeners: listeners.length,
    active_non_loopback_connections: connections.length,
    top_listener_ports: topCounts(listeners.map((l) => `${l.port}/${l.proto}`)),
    top_connection_peer_ports: topCounts(connections.map((c) => `${c.peer_port}/${c.proto}`)),
  };
  if (exposed === 0) {
    return { id, title, status: "PASS", summary: `No non-loopback listeners or active connections (${plural(loopbackOnly, "loopback-only socket")})`, details };
  }
  const parts = [];
  if (listeners.length) parts.push(`${plural(listeners.length, "non-loopback listener")} [${details.top_listener_ports.join(", ")}]`);
  if (connections.length) parts.push(`${plural(connections.length, "active non-loopback connection")} [peer ports ${details.top_connection_peer_ports.join(", ")}]`);
  const status = airgap ? "FAIL" : "WARN";
  const suffix = airgap ? " - not acceptable on an air-gapped host" : "";
  return { id, title, status, summary: parts.join("; ") + suffix, details };
}

// ---------------------------------------------------------------------------
// Check 2: Process memory & unbounded runtime
// ---------------------------------------------------------------------------

function listProcessesLinux() {
  const out = run("ps", ["-eo", "pid=,rss=,comm="]);
  if (out !== null) {
    const procs = [];
    for (const line of out.split(/\r?\n/)) {
      const m = line.trim().match(/^(\d+)\s+(\d+)\s+(.+)$/);
      if (m) procs.push({ pid: Number(m[1]), rssKb: Number(m[2]), name: m[3].trim() });
    }
    if (procs.length) return { source: "ps -eo pid,rss,comm", procs };
  }
  // Fallback: read /proc directly.
  try {
    const procs = [];
    for (const d of fs.readdirSync("/proc")) {
      if (!/^\d+$/.test(d)) continue;
      const status = readText(`/proc/${d}/status`);
      if (!status) continue;
      const name = (status.match(/^Name:\s*(.+)$/m) || [])[1] || "?";
      const rss = (status.match(/^VmRSS:\s*(\d+)\s*kB/m) || [])[1];
      procs.push({ pid: Number(d), rssKb: rss ? Number(rss) : 0, name: name.trim() });
    }
    if (procs.length) return { source: "/proc/<pid>/status", procs };
  } catch { /* ignore */ }
  return { source: null, procs: null };
}

function parseCsvLine(line) {
  const out = [];
  let cur = "";
  let q = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (q) {
      if (c === '"') {
        if (line[i + 1] === '"') { cur += '"'; i++; } else q = false;
      } else cur += c;
    } else if (c === '"') q = true;
    else if (c === ",") { out.push(cur); cur = ""; }
    else cur += c;
  }
  out.push(cur);
  return out;
}

function listProcessesWindows() {
  const out = run("tasklist", ["/fo", "csv", "/nh"]);
  if (out === null) return { source: null, procs: null };
  const procs = [];
  for (const line of out.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const f = parseCsvLine(line);
    if (f.length < 5) continue;
    const kb = Number(f[4].replace(/[^\d]/g, ""));
    procs.push({ pid: Number(f[1]), rssKb: Number.isFinite(kb) ? kb : 0, name: f[0] });
  }
  return { source: "tasklist /fo csv", procs };
}

function parseLimit(text) {
  if (text === null) return null;
  const t = text.trim();
  if (t === "max") return Infinity;
  const n = Number(t);
  if (!Number.isFinite(n)) return null;
  // cgroup v1 reports a huge sentinel value when unlimited.
  if (n >= 0x7ffffffffffff000) return Infinity;
  return n;
}

function checkCgroupLimits() {
  if (process.platform !== "linux") {
    return { applicable: false, enforced: null, note: "cgroup memory limits apply to Linux only" };
  }
  const cg = readText("/proc/self/cgroup") || "";
  let v2Path = null;
  let v1Path = null;
  for (const line of cg.split(/\r?\n/)) {
    const f = line.split(":");
    if (f.length < 3) continue;
    if (f[0] === "0" && f[1] === "") v2Path = f[2];
    else if (f[1].split(",").includes("memory")) v1Path = f[2];
  }
  const chain = [];
  if (v2Path !== null && exists("/sys/fs/cgroup/cgroup.controllers")) {
    const segs = v2Path.split("/").filter(Boolean);
    for (let i = segs.length; i >= 0; i--) {
      const dir = path.join("/sys/fs/cgroup", ...segs.slice(0, i));
      const lim = parseLimit(readText(path.join(dir, "memory.max")));
      chain.push({ path: "/" + segs.slice(0, i).join("/"), limit_bytes: lim });
    }
  } else if (v1Path !== null && exists("/sys/fs/cgroup/memory")) {
    const segs = v1Path.split("/").filter(Boolean);
    for (let i = segs.length; i >= 0; i--) {
      const dir = path.join("/sys/fs/cgroup/memory", ...segs.slice(0, i));
      const lim = parseLimit(readText(path.join(dir, "memory.limit_in_bytes")));
      chain.push({ path: "/" + segs.slice(0, i).join("/"), limit_bytes: lim });
    }
  } else {
    return { applicable: true, enforced: null, note: "cgroup memory controller files not readable" };
  }
  const finite = chain.filter((c) => typeof c.limit_bytes === "number" && Number.isFinite(c.limit_bytes));
  const effective = finite.length ? finite.reduce((a, b) => (b.limit_bytes < a.limit_bytes ? b : a)) : null;
  return {
    applicable: true,
    enforced: finite.length > 0,
    cgroup: "/" + (v2Path !== null && exists("/sys/fs/cgroup/cgroup.controllers") ? v2Path : v1Path || "").split("/").filter(Boolean).join("/"),
    effective_limit_bytes: effective ? effective.limit_bytes : null,
    effective_limit_path: effective ? effective.path : null,
    hierarchy: chain.map((c) => ({ path: c.path, limit_bytes: c.limit_bytes === Infinity ? "max" : c.limit_bytes })),
  };
}

function checkProcBounds(rssWarnMb) {
  const id = "proc-bounds";
  const title = "Process Memory & Unbounded Runtime";
  const { source, procs } = process.platform === "win32" ? listProcessesWindows() : listProcessesLinux();
  const cg = checkCgroupLimits();
  const thresholdKb = rssWarnMb * 1024;
  const findings = [];
  let over = [];
  if (procs === null) {
    findings.push("could not list running processes");
  } else {
    over = procs.filter((p) => p.rssKb > thresholdKb).sort((a, b) => b.rssKb - a.rssKb);
    if (over.length) {
      const top = over.slice(0, 5).map((p) => `${p.name} (pid ${p.pid}, ${Math.round(p.rssKb / 1024)} MiB)`);
      findings.push(`${plural(over.length, "process")} above ${rssWarnMb} MiB RSS: ${top.join(", ")}`);
    }
  }
  if (cg.applicable && cg.enforced === false) findings.push("no cgroup memory limit enforced for the current slice");
  if (cg.applicable && cg.enforced === null) findings.push("cgroup memory limit could not be verified");
  const details = {
    source,
    processes_examined: procs ? procs.length : 0,
    rss_warn_mb: rssWarnMb,
    processes_over_threshold: over.length,
    largest_over_threshold: over.slice(0, 10).map((p) => ({ pid: p.pid, name: p.name, rss_mb: Math.round(p.rssKb / 1024) })),
    cgroup_memory: cg,
  };
  if (findings.length === 0) {
    let cgNote = "";
    if (cg.applicable && cg.enforced) {
      cgNote = `; cgroup memory limit enforced (${(cg.effective_limit_bytes / 1024 / 1024 / 1024).toFixed(1)} GiB at ${cg.effective_limit_path})`;
    }
    return { id, title, status: "PASS", summary: `No process above ${rssWarnMb} MiB RSS${cgNote}`, details };
  }
  return { id, title, status: "WARN", summary: findings.join("; "), details };
}

// ---------------------------------------------------------------------------
// Check 3: Permission & config drift
// ---------------------------------------------------------------------------

const SCRIPT_EXT = new Set([".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ps1", ".bat", ".cmd", ".rb", ".pl"]);

function defaultPaths() {
  const paths = [process.cwd()];
  let cfg = null;
  if (process.platform === "win32") cfg = process.env.APPDATA || null;
  else if (process.env.XDG_CONFIG_HOME) cfg = process.env.XDG_CONFIG_HOME;
  else cfg = path.join(os.homedir(), ".config");
  if (cfg && exists(cfg) && path.resolve(cfg) !== path.resolve(paths[0])) paths.push(cfg);
  return paths;
}

function hasShebang(p) {
  let fd = null;
  try {
    fd = fs.openSync(p, "r");
    const buf = Buffer.alloc(2);
    const n = fs.readSync(fd, buf, 0, 2, 0);
    return n === 2 && buf[0] === 0x23 && buf[1] === 0x21;
  } catch { return false; }
  finally { if (fd !== null) try { fs.closeSync(fd); } catch { /* ignore */ } }
}

function octal(mode) {
  return "0" + (mode & 0o7777).toString(8).padStart(3, "0");
}

function checkPermDrift(paths) {
  const id = "perm-drift";
  const title = "Permission & Config Drift";
  const findings = [];
  const missing = [];
  let entries = 0;
  let unreadable = 0;
  let truncated = false;
  const scanned = [];

  const visit = (p, depth, root) => {
    if (entries >= MAX_ENTRIES) { truncated = true; return; }
    let st;
    try { st = fs.lstatSync(p); } catch { unreadable++; return; }
    entries++;
    if (st.isSymbolicLink()) return; // never follow symlinks
    const mode = st.mode;
    const isDir = st.isDirectory();
    if (process.platform !== "win32") {
      if (mode & 0o002) {
        findings.push({ path: p, type: isDir ? "directory" : "file", mode: octal(mode), issue: "world-writable" });
      } else if (!isDir && st.isFile() && (mode & 0o111) && (mode & 0o020)) {
        const script = SCRIPT_EXT.has(path.extname(p).toLowerCase()) || hasShebang(p);
        if (script) findings.push({ path: p, type: "script", mode: octal(mode), issue: "group-writable executable script" });
      }
    }
    if (isDir && depth < MAX_DEPTH) {
      let children;
      try { children = fs.readdirSync(p).sort(); } catch { unreadable++; return; }
      for (const c of children) {
        if (c === ".git" || c === "node_modules") continue;
        visit(path.join(p, c), depth + 1, root);
        if (truncated) return;
      }
    }
  };

  for (const raw of paths) {
    const abs = path.resolve(raw);
    if (!exists(abs)) { missing.push(abs); continue; }
    scanned.push(abs);
    visit(abs, 0, abs);
  }

  const details = {
    paths_scanned: scanned,
    paths_missing: missing,
    entries_examined: entries,
    max_depth: MAX_DEPTH,
    max_entries: MAX_ENTRIES,
    truncated,
    unreadable_entries: unreadable,
    findings_count: findings.length,
    findings: findings.slice(0, 25),
    platform_note: process.platform === "win32" ? "POSIX mode bits are not meaningful on Windows; ACL review recommended" : undefined,
  };
  if (process.platform === "win32") {
    return { id, title, status: "WARN", summary: "POSIX permission bits are not meaningful on Windows; review NTFS ACLs for the scanned paths", details };
  }
  if (scanned.length === 0) {
    return { id, title, status: "WARN", summary: `None of the requested paths exist: ${missing.join(", ")}`, details };
  }
  if (findings.length) {
    const sample = findings.slice(0, 3).map((f) => `${f.path} (${f.mode}, ${f.issue})`);
    return { id, title, status: "WARN", summary: `${plural(findings.length, "lax-permission entry")} found: ${sample.join("; ")}${findings.length > 3 ? "; ..." : ""}`, details };
  }
  const extra = [];
  if (truncated) extra.push(`scan capped at ${MAX_ENTRIES} entries`);
  if (missing.length) extra.push(`${plural(missing.length, "path")} not found`);
  return {
    id, title,
    status: missing.length ? "WARN" : "PASS",
    summary: `No world-writable entries or lax-permission scripts in ${entries} entries across ${plural(scanned.length, "path")}` + (extra.length ? ` (${extra.join("; ")})` : ""),
    details,
  };
}

// ---------------------------------------------------------------------------
// Check 4: Offline audit & integrity readiness
// ---------------------------------------------------------------------------

const SIG_EXT = new Set([".sig", ".asc", ".minisig", ".p7s"]);
const MANIFEST_RE = /^(sha256sums|sha512sums|checksums?(\.(sha256|sha512|txt))?|.*\.sha512|.*\.sha256)$/i;
const LOG_RE = /\.(log|jsonl|ndjson)$/i;
const AUDIT_NAME_RE = /(audit|ledger|journal|evidence)/i;

function checkAuditReadiness(paths) {
  const id = "audit-readiness";
  const title = "Offline Audit & Integrity Readiness";
  const roots = [];
  for (const p of paths) { const a = path.resolve(p); if (exists(a) && !roots.includes(a)) roots.push(a); }
  for (const std of [path.join(process.cwd(), "logs"), path.join(process.cwd(), "audit")]) {
    if (exists(std) && !roots.includes(std)) roots.push(std);
  }
  const systemLogDir = process.platform === "win32" ? null : "/var/log";

  const signed = [];
  const plainLogs = [];
  let entries = 0;

  const visit = (p, depth, maxDepth) => {
    if (entries >= MAX_ENTRIES) return;
    let st;
    try { st = fs.lstatSync(p); } catch { return; }
    entries++;
    if (st.isSymbolicLink()) return;
    if (st.isFile()) {
      const base = path.basename(p);
      const ext = path.extname(base).toLowerCase();
      if (SIG_EXT.has(ext) || MANIFEST_RE.test(base)) signed.push(p);
      else if (LOG_RE.test(base) || (AUDIT_NAME_RE.test(base) && /\.(log|json|txt)$/i.test(base))) plainLogs.push(p);
      return;
    }
    if (st.isDirectory() && depth < maxDepth) {
      let children;
      try { children = fs.readdirSync(p).sort(); } catch { return; }
      for (const c of children) {
        if (c === ".git" || c === "node_modules") continue;
        visit(path.join(p, c), depth + 1, maxDepth);
      }
    }
  };

  for (const r of roots) visit(r, 0, MAX_DEPTH);
  if (systemLogDir && exists(systemLogDir)) visit(systemLogDir, 0, 1);

  const details = {
    paths_examined: roots.concat(systemLogDir && exists(systemLogDir) ? [systemLogDir] : []),
    entries_examined: entries,
    signed_or_manifest_artifacts: signed.slice(0, 10),
    plain_log_files: plainLogs.length,
    plain_log_samples: plainLogs.slice(0, 5),
  };
  if (signed.length) {
    return { id, title, status: "PASS", summary: `Found ${plural(signed.length, "signature or checksum-manifest artifact")} (e.g. ${signed[0]})`, details };
  }
  if (plainLogs.length) {
    return { id, title, status: "WARN", summary: `Only plain, mutable local logs found (${plural(plainLogs.length, "file")}); no signed or tamper-evident audit log detected`, details };
  }
  return { id, title, status: "WARN", summary: "No local audit logs found, and no signed or tamper-evident audit trail detected", details };
}

// ---------------------------------------------------------------------------
// Reporting
// ---------------------------------------------------------------------------

function exitCodeFor(checks) {
  if (checks.some((c) => c.status === "FAIL")) return 2;
  if (checks.some((c) => c.status === "WARN")) return 1;
  return 0;
}

function renderTerminal(report) {
  const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
  const paint = (status, text) => {
    if (!useColor) return text;
    const code = status === "PASS" ? "32" : status === "WARN" ? "33" : "31";
    return `\x1b[${code}m${text}\x1b[0m`;
  };
  const lines = [];
  lines.push(`QSG Preflight ${report.version}  |  ${report.platform}  |  ${report.mode} mode`);
  lines.push("Read-only host readiness check  |  offline  |  zero telemetry");
  lines.push("");
  for (const c of report.checks) {
    const badge = paint(c.status, `[${c.status}]`.padEnd(6));
    lines.push(`${badge}  ${c.id.padEnd(17)} ${c.summary}`);
  }
  lines.push("");
  const s = report.summary;
  lines.push(`Summary: ${s.pass} PASS  ${s.warn} WARN  ${s.fail} FAIL   ${s.duration_ms} ms   exit ${s.exit_code}`);
  lines.push("");
  lines.push(FOOTER);
  return lines.join("\n") + "\n";
}

function main() {
  const started = performance.now();
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`qsg-preflight: ${err.message}\nTry --help for usage.\n`);
    return 2;
  }
  if (opts.help) { process.stdout.write(HELP); return 0; }
  if (opts.version) { process.stdout.write(`${TOOL} ${VERSION}\n`); return 0; }

  const paths = opts.paths.length ? opts.paths : defaultPaths();
  const checks = [
    checkNetExposure(opts.airgap),
    checkProcBounds(opts.rssWarnMb),
    checkPermDrift(paths),
    checkAuditReadiness(paths),
  ];
  const exitCode = exitCodeFor(checks);
  const duration = Math.round(performance.now() - started);
  const report = {
    schema_version: SCHEMA_VERSION,
    tool: TOOL,
    version: VERSION,
    timestamp_utc: new Date().toISOString(),
    platform: process.platform,
    mode: opts.airgap ? "airgap" : "standard",
    summary: {
      pass: checks.filter((c) => c.status === "PASS").length,
      warn: checks.filter((c) => c.status === "WARN").length,
      fail: checks.filter((c) => c.status === "FAIL").length,
      exit_code: exitCode,
      duration_ms: duration,
    },
    checks,
  };
  if (opts.json) process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  else process.stdout.write(renderTerminal(report));
  return exitCode;
}

process.exitCode = main();
