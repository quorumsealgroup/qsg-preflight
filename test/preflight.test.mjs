// Automated tests for qsg-preflight. Node.js built-in test runner only.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const BIN = path.join(ROOT, "bin", "qsg-preflight.mjs");

function runCli(args, opts = {}) {
  const r = spawnSync(process.execPath, [BIN, ...args], {
    encoding: "utf8",
    cwd: opts.cwd || ROOT,
    timeout: 30000,
    env: { ...process.env, NO_COLOR: "1" },
  });
  return { code: r.status, stdout: r.stdout || "", stderr: r.stderr || "" };
}

function tempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "qsg-preflight-test-"));
}

test("--help prints usage and exits 0", () => {
  const r = runCli(["--help"]);
  assert.equal(r.code, 0);
  assert.match(r.stdout, /USAGE/);
  for (const flag of ["--json", "--airgap", "--path", "--rss-warn-mb", "--version", "--help"]) {
    assert.ok(r.stdout.includes(flag), `help should mention ${flag}`);
  }
});

test("--version prints 1.0.0 and exits 0", () => {
  const r = runCli(["--version"]);
  assert.equal(r.code, 0);
  assert.equal(r.stdout.trim(), "qsg-preflight 1.0.0");
});

test("unknown option exits 2", () => {
  const r = runCli(["--definitely-not-a-flag"]);
  assert.equal(r.code, 2);
  assert.match(r.stderr, /unknown option/);
});

test("human-readable terminal run shows all four checks, summary, and footer", () => {
  const dir = tempDir();
  try {
    const r = runCli(["--path", dir]);
    assert.ok([0, 1, 2].includes(r.code), `unexpected exit code ${r.code}`);
    for (const id of ["net-exposure", "proc-bounds", "perm-drift", "audit-readiness"]) {
      assert.ok(r.stdout.includes(id), `output should include ${id}`);
    }
    assert.match(r.stdout, /\[(PASS|WARN|FAIL)\]/);
    assert.match(r.stdout, /Summary: \d+ PASS\s+\d+ WARN\s+\d+ FAIL\s+\d+ ms\s+exit [012]/);
    assert.ok(r.stdout.includes("https://quorumsealgroup.com/watchdog/"));
    assert.ok(r.stdout.includes("https://quorumsealgroup.com/cmmc/"));
    assert.ok(!/\x1b\[/.test(r.stdout), "NO_COLOR output should not contain ANSI codes");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("--json emits a valid, schema-shaped report with a matching exit code", () => {
  const dir = tempDir();
  try {
    const r = runCli(["--json", "--path", dir]);
    const j = JSON.parse(r.stdout);
    assert.deepEqual(Object.keys(j), ["schema_version", "tool", "version", "timestamp_utc", "platform", "mode", "summary", "checks"]);
    assert.equal(j.schema_version, "1.0.0");
    assert.equal(j.tool, "qsg-preflight");
    assert.equal(j.version, "1.0.0");
    assert.ok(!Number.isNaN(Date.parse(j.timestamp_utc)));
    assert.ok(j.timestamp_utc.endsWith("Z"));
    assert.equal(j.platform, process.platform);
    assert.equal(j.mode, "standard");
    assert.deepEqual(j.checks.map((c) => c.id), ["net-exposure", "proc-bounds", "perm-drift", "audit-readiness"]);
    for (const c of j.checks) {
      assert.ok(["PASS", "WARN", "FAIL"].includes(c.status), `bad status ${c.status}`);
      assert.equal(typeof c.summary, "string");
      assert.equal(typeof c.details, "object");
    }
    const count = (s) => j.checks.filter((c) => c.status === s).length;
    assert.equal(j.summary.pass, count("PASS"));
    assert.equal(j.summary.warn, count("WARN"));
    assert.equal(j.summary.fail, count("FAIL"));
    const expected = count("FAIL") ? 2 : count("WARN") ? 1 : 0;
    assert.equal(j.summary.exit_code, expected);
    assert.equal(r.code, expected);
    assert.equal(typeof j.summary.duration_ms, "number");
    assert.ok(j.summary.duration_ms < 5000, "preflight should finish quickly");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function keyPaths(value, prefix = "", out = []) {
  if (Array.isArray(value)) value.forEach((v, i) => keyPaths(v, `${prefix}[${i}]`, out));
  else if (value && typeof value === "object") {
    for (const k of Object.keys(value)) {
      out.push(`${prefix}.${k}`);
      keyPaths(value[k], `${prefix}.${k}`, out);
    }
  }
  return out;
}

test("--json output has a deterministic key order and stable serialization", () => {
  const dir = tempDir();
  try {
    const a = runCli(["--json", "--path", dir]).stdout;
    const b = runCli(["--json", "--path", dir]).stdout;
    const ja = JSON.parse(a);
    const jb = JSON.parse(b);
    // Key order (including nested objects) must be identical across runs.
    // Live host values such as socket counts may legitimately change between runs.
    const shape = (j) => keyPaths(j).map((k) => k.replace(/\[\d+\]/g, "[]"));
    assert.deepEqual([...new Set(shape(ja))], [...new Set(shape(jb))]);
    assert.deepEqual(Object.keys(ja), Object.keys(jb));
    assert.deepEqual(ja.checks.map((c) => Object.keys(c)), jb.checks.map((c) => Object.keys(c)));
    // Serializing the parsed object again reproduces the exact bytes (stable formatting).
    assert.equal(JSON.stringify(ja, null, 2) + "\n", a);
    assert.equal(JSON.stringify(jb, null, 2) + "\n", b);
    // Static permission results for an untouched fixture directory are identical.
    const permA = ja.checks.find((c) => c.id === "perm-drift");
    const permB = jb.checks.find((c) => c.id === "perm-drift");
    assert.deepEqual(permA, permB);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("--airgap strict mode turns non-loopback exposure into FAIL", () => {
  const dir = tempDir();
  try {
    const std = JSON.parse(runCli(["--json", "--path", dir]).stdout);
    const strictRun = runCli(["--json", "--airgap", "--path", dir]);
    const strict = JSON.parse(strictRun.stdout);
    assert.equal(strict.mode, "airgap");
    const stdNet = std.checks.find((c) => c.id === "net-exposure");
    const strictNet = strict.checks.find((c) => c.id === "net-exposure");
    if (stdNet.status === "PASS") {
      assert.equal(strictNet.status, "PASS");
    } else {
      assert.equal(stdNet.status, "WARN");
      assert.equal(strictNet.status, "FAIL");
      assert.equal(strict.summary.exit_code, 2);
      assert.equal(strictRun.code, 2);
    }
    // Strict mode only changes network severity; other checks keep their status.
    for (const id of ["proc-bounds", "perm-drift", "audit-readiness"]) {
      assert.equal(strict.checks.find((c) => c.id === id).status, std.checks.find((c) => c.id === id).status);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("perm-drift detects a real world-writable file fixture", { skip: process.platform === "win32" }, () => {
  const dir = tempDir();
  try {
    const clean = path.join(dir, "clean.conf");
    fs.writeFileSync(clean, "ok\n", { mode: 0o600 });
    fs.chmodSync(clean, 0o600);
    const before = JSON.parse(runCli(["--json", "--path", dir]).stdout).checks.find((c) => c.id === "perm-drift");
    assert.equal(before.status, "PASS", before.summary);

    const loose = path.join(dir, "secrets.env");
    fs.writeFileSync(loose, "PLACEHOLDER=1\n");
    fs.chmodSync(loose, 0o666);
    const sub = path.join(dir, "shared");
    fs.mkdirSync(sub);
    fs.chmodSync(sub, 0o777);

    const after = JSON.parse(runCli(["--json", "--path", dir]).stdout).checks.find((c) => c.id === "perm-drift");
    assert.equal(after.status, "WARN", after.summary);
    const paths = after.details.findings.map((f) => f.path);
    assert.ok(paths.includes(loose), "should flag the world-writable file");
    assert.ok(paths.includes(sub), "should flag the world-writable directory");
    assert.ok(!paths.includes(clean), "should not flag the 0600 file");
    assert.ok(after.details.findings.every((f) => f.issue === "world-writable"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("perm-drift detects a group-writable executable script", { skip: process.platform === "win32" }, () => {
  const dir = tempDir();
  try {
    const script = path.join(dir, "deploy.sh");
    fs.writeFileSync(script, "#!/bin/sh\necho hi\n");
    fs.chmodSync(script, 0o775);
    const c = JSON.parse(runCli(["--json", "--path", dir]).stdout).checks.find((x) => x.id === "perm-drift");
    assert.equal(c.status, "WARN");
    assert.ok(c.details.findings.some((f) => f.path === script && f.issue === "group-writable executable script"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("perm-drift respects the depth bound and does not follow symlinks", { skip: process.platform === "win32" }, () => {
  const dir = tempDir();
  const outside = tempDir();
  try {
    const deep = path.join(dir, "a", "b", "c", "d");
    fs.mkdirSync(deep, { recursive: true });
    const deepFile = path.join(deep, "too-deep.txt");
    fs.writeFileSync(deepFile, "x");
    fs.chmodSync(deepFile, 0o666);
    const target = path.join(outside, "linked.txt");
    fs.writeFileSync(target, "x");
    fs.chmodSync(target, 0o666);
    fs.symlinkSync(outside, path.join(dir, "link-to-outside"));
    const c = JSON.parse(runCli(["--json", "--path", dir]).stdout).checks.find((x) => x.id === "perm-drift");
    assert.equal(c.status, "PASS", c.summary);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(outside, { recursive: true, force: true });
  }
});

test("audit-readiness passes when a signature or checksum manifest is present", () => {
  const dir = tempDir();
  try {
    fs.writeFileSync(path.join(dir, "audit.log"), "entry\n");
    const before = JSON.parse(runCli(["--json", "--path", dir]).stdout).checks.find((c) => c.id === "audit-readiness");
    assert.equal(before.status, "WARN");
    fs.writeFileSync(path.join(dir, "SHA512SUMS"), "00  audit.log\n");
    const after = JSON.parse(runCli(["--json", "--path", dir]).stdout).checks.find((c) => c.id === "audit-readiness");
    assert.equal(after.status, "PASS", after.summary);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("--rss-warn-mb accepts a value and rejects invalid values", () => {
  const dir = tempDir();
  try {
    const ok = JSON.parse(runCli(["--json", "--rss-warn-mb", "1", "--path", dir]).stdout);
    assert.equal(ok.checks.find((c) => c.id === "proc-bounds").details.rss_warn_mb, 1);
    const bad = runCli(["--rss-warn-mb", "abc"]);
    assert.equal(bad.code, 2);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("zero network calls: no network modules imported or network APIs referenced", () => {
  const src = fs.readFileSync(BIN, "utf8");
  const importRe = /(?:\bfrom\s*|\bimport\s*\(\s*|\brequire\s*\(\s*)["']([^"']+)["']/g;
  const allowed = new Set(["node:fs", "node:os", "node:path", "node:child_process", "node:perf_hooks"]);
  const found = [];
  for (const m of src.matchAll(importRe)) found.push(m[1]);
  assert.ok(found.length > 0, "expected to find imports");
  for (const mod of found) assert.ok(allowed.has(mod), `unexpected import: ${mod}`);
  const banned = [
    /["'](node:)?(http|https|http2|net|tls|dgram|dns|dns\/promises)["']/,
    /\bfetch\s*\(/,
    /\bnet\.connect\b/,
    /\bXMLHttpRequest\b/,
    /\bWebSocket\b/,
    /\bcreateConnection\b/,
  ];
  for (const re of banned) assert.ok(!re.test(src), `network API reference found: ${re}`);
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
  assert.deepEqual(pkg.dependencies, {});
});
