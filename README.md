# qsg-preflight

A tiny, free, MIT-licensed host-readiness and air-gap preflight check. It runs in well under a second, uses only Node.js built-ins, works fully offline, and never changes anything on the host.

```bash
node bin/qsg-preflight.mjs
```

Built by [Quorum Seal Group](https://quorumsealgroup.com/) for security engineers, self-hosters, people running local AI agents, and teams preparing for CMMC Level 2.

## Why

Before you trust a host with sensitive work, an offline signing ceremony, or a local model runtime, four questions are worth answering quickly:

1. Is anything listening beyond loopback, or talking to the network right now?
2. Is any process using unbounded memory, and is a memory limit actually enforced?
3. Are config files, scripts, or directories writable by users who should not be able to change them?
4. Is there any signed or tamper-evident local audit trail, or only plain logs that can be edited after the fact?

`qsg-preflight` answers those four questions with standard, read-only operating-system checks and prints a short PASS / WARN / FAIL report.

## Properties

- **Zero dependencies.** Pure Node.js >= 18 built-ins (`node:fs`, `node:os`, `node:path`, `node:child_process`, `node:perf_hooks`). No `npm install` needed.
- **Zero network calls, zero telemetry.** The tool imports no HTTP, socket, DNS, or datagram modules, and the test suite enforces that.
- **Read-only.** It reads `/proc`, process lists, socket tables, cgroup files, and file metadata. It never writes, kills, or reconfigures anything.
- **Cross-platform.** Linux (full checks) and Windows (network, process, and audit checks; permission bits are reported as not meaningful on NTFS).
- **Fast and bounded.** Permission and audit scans stop at depth 3 and 500 entries, so a run typically finishes in tens of milliseconds.
- **Scriptable.** Stable JSON output and exit codes: `0` all PASS, `1` at least one WARN, `2` at least one FAIL or invalid usage.

## Quick start

```bash
# From a checkout
node bin/qsg-preflight.mjs

# Or run the file directly (it is executable)
./bin/qsg-preflight.mjs --help
```

## Options

| Flag | Meaning |
| --- | --- |
| `--json` | Print a deterministic JSON report instead of the terminal report |
| `--airgap` | Strict mode: any non-loopback listener or active connection is `FAIL` instead of `WARN` |
| `--path <dir>` | Directory to scan for permission drift (repeatable). Default: current directory plus the user config directory if present |
| `--rss-warn-mb <N>` | Flag processes whose resident memory exceeds N MiB (default `1024`) |
| `--version` | Print the version |
| `--help` | Show help |

## What it checks

### 1. `net-exposure` - Network & Outbound Exposure

Reads the socket table (`/proc/net/tcp`, `tcp6`, `udp`, `udp6` on Linux, with `ss` as a fallback; `netstat -ano` on Windows) and summarizes:

- TCP listeners and bound UDP sockets on non-loopback addresses (wildcard binds such as `0.0.0.0` and `::` count as non-loopback)
- Active connections whose local or peer address is not loopback

Loopback-only sockets are counted but never flagged. In standard mode any exposure is `WARN`; with `--airgap`, it is `FAIL`. If the socket table cannot be read, `--airgap` fails closed.

### 2. `proc-bounds` - Process Memory & Unbounded Runtime

Lists running processes (`ps -eo pid,rss,comm` on Linux, `tasklist /fo csv` on Windows) and flags any process whose resident memory exceeds `--rss-warn-mb`. On Linux it also walks the current cgroup hierarchy (cgroup v2 `memory.max` or cgroup v1 `memory.limit_in_bytes`) to see whether a finite memory limit is enforced for the current slice. This matters for local AI agents and long-running background services that can otherwise grow until the host starts swapping or killing processes.

### 3. `perm-drift` - Permission & Config Drift

Scans the target paths (depth <= 3, at most 500 entries, never following symlinks, skipping `.git` and `node_modules`) for:

- World-writable files and directories (`mode & 0o002`)
- Executable scripts that are group-writable (`mode & 0o020`), identified by extension or `#!` shebang

### 4. `audit-readiness` - Offline Audit & Integrity Readiness

Looks in the inspected paths and standard log locations for evidence of signed or tamper-evident audit logging: detached signatures (`.sig`, `.asc`, `.minisig`, `.p7s`) or checksum manifests (`SHA256SUMS`, `SHA512SUMS`, `*.sha512`, and similar). If only plain, mutable log files are found, or none at all, the check reports `WARN`. This is a presence check, not a signature verification.

## Sample output

Real output from a Linux host:

```text
QSG Preflight 1.0.0  |  linux  |  standard mode
Read-only host readiness check  |  offline  |  zero telemetry

[WARN]  net-exposure      20 non-loopback listeners [1337/tcp, 1338/tcp, 1339/tcp, 1340/tcp, 2375/tcp, 26500/tcp]; 14 active non-loopback connections [peer ports 443/tcp (x5), 40000/tcp, 40008/tcp, 41624/tcp, 44914/tcp, 46372/tcp]
[PASS]  proc-bounds       No process above 1024 MiB RSS; cgroup memory limit enforced (14.1 GiB at /agent/workload)
[PASS]  perm-drift        No world-writable entries or lax-permission scripts in 146 entries across 2 paths
[WARN]  audit-readiness   Only plain, mutable local logs found (21 files); no signed or tamper-evident audit log detected

Summary: 2 PASS  2 WARN  0 FAIL   34 ms   exit 1

Need continuous offline enforcement & signed SHA-512/Ed25519 audit logs? https://quorumsealgroup.com/watchdog/ | CMMC: https://quorumsealgroup.com/cmmc/
```

Detecting a world-writable file:

```bash
node bin/qsg-preflight.mjs --path ./enclave-config
```

```text
[WARN]  perm-drift        1 lax-permission entry found: /tmp/tmp.yRdYoPSFDr/secrets.env (0666, world-writable)
```

## Air-gap strict mode

```bash
node bin/qsg-preflight.mjs --airgap
```

```text
QSG Preflight 1.0.0  |  linux  |  airgap mode
Read-only host readiness check  |  offline  |  zero telemetry

[FAIL]  net-exposure      20 non-loopback listeners [1337/tcp, 1338/tcp, 1339/tcp, 1340/tcp, 2375/tcp, 26500/tcp]; 14 active non-loopback connections [peer ports 443/tcp (x5), 40000/tcp, 40008/tcp, 41624/tcp, 44914/tcp, 46372/tcp] - not acceptable on an air-gapped host
[PASS]  proc-bounds       No process above 1024 MiB RSS; cgroup memory limit enforced (14.1 GiB at /agent/workload)
[PASS]  perm-drift        No world-writable entries or lax-permission scripts in 146 entries across 2 paths
[WARN]  audit-readiness   Only plain, mutable local logs found (21 files); no signed or tamper-evident audit log detected

Summary: 2 PASS  1 WARN  1 FAIL   34 ms   exit 2
```

## JSON output

```bash
node bin/qsg-preflight.mjs --json
```

```json
{
  "schema_version": "1.0.0",
  "tool": "qsg-preflight",
  "version": "1.0.0",
  "timestamp_utc": "2026-12-27T03:16:28.575Z",
  "platform": "linux",
  "mode": "standard",
  "summary": {
    "pass": 2,
    "warn": 2,
    "fail": 0,
    "exit_code": 1,
    "duration_ms": 33
  },
  "checks": [
    { "id": "net-exposure", "status": "WARN", "...": "details omitted" },
    { "id": "proc-bounds", "status": "PASS", "...": "details omitted" },
    { "id": "perm-drift", "status": "PASS", "...": "details omitted" },
    { "id": "audit-readiness", "status": "WARN", "...": "details omitted" }
  ]
}
```

Each check object contains `id`, `title`, `status`, `summary`, and a `details` object with the underlying counts, paths, and findings. Key order is fixed, so reports diff cleanly.

Use the exit code in scripts:

```bash
node bin/qsg-preflight.mjs --airgap --json > preflight.json
echo "exit=$?"
```

## CMMC Level 2 and NIST SP 800-171 relevance

`qsg-preflight` is a readiness snapshot, not a compliance assessment or certification. Its checks map to practical questions behind several NIST SP 800-171 Rev. 2 families that CMMC Level 2 assesses:

- **Access Control (3.1) and System and Communications Protection (3.13):** non-loopback listeners and active connections show where a host is reachable or communicating beyond itself.
- **Configuration Management (3.4):** world-writable files and group-writable scripts are common configuration drift that weakens least-functionality and least-privilege baselines.
- **Audit and Accountability (3.9):** plain local logs can be modified or deleted; signed or tamper-evident records make audit review defensible.
- **System and Information Integrity (3.14):** unbounded process memory is an availability and integrity risk for hosts running automated workloads.

Because it runs offline and sends nothing anywhere, it can be run inside enclaves that must not add cloud telemetry or external dependencies to their assessment scope.

For CMMC-oriented guidance, see [quorumsealgroup.com/cmmc](https://quorumsealgroup.com/cmmc/).

## Limitations

- It reports what the operating system exposes to the current user. Sockets owned by other users may be visible without process names.
- The audit check detects the presence of signature or manifest files; it does not verify signatures.
- On Windows, POSIX permission bits are not meaningful, so `perm-drift` reports `WARN` and recommends an NTFS ACL review.
- A point-in-time check cannot enforce anything after it exits.

## Tests

```bash
node --test
```

The suite uses the Node.js built-in test runner and covers `--help`, `--version`, the terminal report, the JSON schema, `--airgap` behavior, real world-writable and group-writable fixtures, scan bounds, and the absence of network modules.

## Next step

`qsg-preflight` tells you where a host stands right now. If you need continuous offline enforcement and signed SHA-512 / Ed25519 audit logs, see [QSG Watchdog](https://quorumsealgroup.com/watchdog/).

## License

MIT License. Copyright (c) 2026 Quorum Seal Group. See [LICENSE](LICENSE).
