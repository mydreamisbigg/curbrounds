import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { test } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { buildServer } from "../src/server.js";
import { Service } from "../src/service.js";
import { fakeNet, tempDir } from "./fake.js";

const TOOLS = ["assess_public_posture", "check_ownership_verification", "generate_report", "start_ownership_verification", "view_audit_log"];
const body = (r: unknown) => (r as { content: { text: string }[] }).content[0]!.text;
const env = (extra: Record<string, string>) => ({ PATH: process.env.PATH!, CURBROUNDS_STATE_DIR: tempDir(), ...extra });

async function exercise(c: Client) {
  assert.deepEqual((await c.listTools()).tools.map((t) => t.name).sort(), TOOLS);
  const bad = await c.callTool({ name: "assess_public_posture", arguments: { domain: "https://x.com/patient/1", data_classes: ["payer"], relationship: "own" } });
  assert.equal(bad.isError, true); assert.match(body(bad), /bad_target/);
  const none = await c.callTool({ name: "assess_public_posture", arguments: { domain: "x.com", data_classes: [], relationship: "own" } });
  assert.equal(none.isError, true);
  assert.match(body(await c.callTool({ name: "start_ownership_verification", arguments: { domain: "x.com", attested_by: "me@x.com" } })), /_curbrounds-verify\.x\.com/);
  assert.match(body(await c.callTool({ name: "view_audit_log", arguments: {} })), /"intact": true/);
}

test("assess then report through an MCP client", async () => {
  const [a, b] = InMemoryTransport.createLinkedPair(); const c = new Client({ name: "t", version: "1" });
  await Promise.all([buildServer(new Service(fakeNet().net, tempDir())).connect(a), c.connect(b)]);
  const r = JSON.parse(body(await c.callTool({ name: "assess_public_posture", arguments: { domain: "startup.health", data_classes: ["patient_member"], relationship: "own" } })));
  assert.ok(r.fix_first.length > 5);
  assert.match(body(await c.callTool({ name: "generate_report", arguments: { assessment_id: r.assessment_id } })), /^# Outside-in posture report: startup\.health/);
  await c.close();
});

test("built server over stdio", async () => {
  const c = new Client({ name: "t", version: "1" });
  await c.connect(new StdioClientTransport({ command: process.execPath, args: ["bundle/curbrounds.mjs"], env: env({}), stderr: "ignore" }));
  try { await exercise(c); } finally { await c.close(); }
});

test("built server over HTTP, with and without the token", async () => {
  assert.equal(spawnSync(process.execPath, ["bundle/curbrounds.mjs", "serve"], { env: env({}) }).status, 1);
  assert.equal(spawnSync(process.execPath, ["bundle/curbrounds.mjs", "serve"], { env: env({ CURBROUNDS_HTTP_TOKEN: "t".repeat(40), HOST: "0.0.0.0" }) }).status, 1);
  const port = 18787, token = "t".repeat(40), url = new URL(`http://127.0.0.1:${port}/mcp`);
  const p = spawn(process.execPath, ["bundle/curbrounds.mjs", "serve"], { env: env({ CURBROUNDS_HTTP_TOKEN: token, PORT: String(port) }) });
  try {
    await once(p.stderr, "data");
    assert.equal((await fetch(url, { method: "POST" })).status, 401);
    assert.equal((await fetch(url, { headers: { Authorization: `Bearer ${token}` } })).status, 405);
    const c = new Client({ name: "t", version: "1" });
    await c.connect(new StreamableHTTPClientTransport(url, { requestInit: { headers: { Authorization: `Bearer ${token}` } } }));
    await exercise(c); await c.close();
  } finally { p.kill(); }
});

const cli = (...args: string[]) => spawnSync(process.execPath, ["bundle/curbrounds.mjs", ...args], { env: env({}), encoding: "utf8" });

test("terminal command: help, guardrails and exit codes", () => {
  assert.match(cli("help").stdout, /curbrounds check/);
  for (const [args, why] of [
    [["check", "x.com", "--data", "payer"], /--own/], [["check", "x.com", "--own"], /--data/], [["check", "--own", "--data", "payer"], /domain/],
    [["check", "https://x.com/p/1", "--own", "--data", "payer"], /bare domain/], [["check", "x.com", "--own", "--data", "dogs"], /patient/], [["check", "x.com", "--own", "--wat"], /wat/], [["wat"], /curbrounds help/],
  ] as [string[], RegExp][]) {
    const r = cli(...args); assert.equal(r.status, 1, args.join(" ")); assert.match(r.stderr, why); assert.equal(r.stdout, "");
  }
});
