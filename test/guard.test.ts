import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { AuditLog } from "../src/guard/audit.js";
import { CAPABILITIES, Gate } from "../src/guard/gate.js";
import { Ownership } from "../src/guard/ownership.js";
import { GuardError, isPublicAddress, normalizeDomain } from "../src/guard/target.js";
import { tempDir } from "./fake.js";

const code = (c: string) => (e: unknown) => e instanceof GuardError && e.code === c;

test("accepts bare public domains only", () => {
  assert.equal(normalizeDomain(" App.Startup.Health. "), "app.startup.health");
  for (const bad of ["https://a.com", "a.com/patient/123", "a.com?mrn=1", "a.com:8443", "user@a.com", "10.0.0.1", "127.1", "0x7f.1", "2130706433", "[::1]", "localhost", "db.internal", "a.local", "x.test", "nodots", "-a.com", "a..com", ""]) {
    assert.throws(() => normalizeDomain(bad), code("bad_target"), bad);
  }
});

test("private and reserved addresses are not public", () => {
  for (const ip of ["10.1.2.3", "127.0.0.1", "169.254.169.254", "172.20.0.1", "192.168.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1", "::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::", "junk"]) assert.equal(isPublicAddress(ip), false, ip);
  for (const ip of ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"]) assert.equal(isPublicAddress(ip), true, ip);
});

test("deep capabilities need a live grant, unknown ones never run", async () => {
  const dir = tempDir(); let now = Date.now(); const dns: Record<string, string[]> = {};
  const own = new Ownership(dir, Buffer.alloc(32, 1), async (n) => dns[n] ?? [], () => now);
  const audit = new AuditLog(dir);
  const gate = new Gate(own, audit, 30, { public_posture: "public", deep_thing: "deep" });
  assert.throws(() => gate.authorize("deep_thing", "a.health"), code("ownership_required"));
  assert.throws(() => gate.authorize("constructor", "a.health"), code("unknown_capability"));
  const c = own.challenge("a.health", "Dev@a.health");
  await assert.rejects(own.check("a.health", "dev@a.health", true), code("not_verified"));
  dns[c.recordName] = [c.recordValue];
  await assert.rejects(own.check("a.health", "dev@a.health", false), code("no_attestation"));
  await assert.rejects(own.check("a.health", "someone@else.com", true), code("not_verified"));
  await own.check("a.health", "dev@a.health", true);
  gate.authorize("deep_thing", "a.health");
  gate.authorize("deep_thing", "app.a.health");
  assert.throws(() => gate.authorize("deep_thing", "nota.health"), code("ownership_required"));
  now += 31 * 86_400_000;
  assert.throws(() => gate.authorize("deep_thing", "a.health"), code("ownership_required"));
  assert.equal(audit.entries().filter((e) => e.outcome === "refused").length, 4);
});

test("phase 1 ships no deep capability", () => assert.ok(Object.values(CAPABILITIES).every((m) => m === "public")));

test("rate limit holds and resets", () => {
  const dir = tempDir(); let now = 0;
  const gate = new Gate(new Ownership(dir, Buffer.alloc(32), async () => []), new AuditLog(dir), 2, CAPABILITIES, () => now);
  gate.authorize("public_posture", "a.health"); gate.authorize("public_posture", "b.health");
  assert.throws(() => gate.authorize("public_posture", "c.health"), code("rate_limited"));
  now = 3_600_001; gate.authorize("public_posture", "c.health");
});

test("editing or removing an audit entry is detected", () => {
  const dir = tempDir(); const log = new AuditLog(dir); const file = join(dir, "audit.jsonl");
  for (const d of ["a.health", "b.health", "c.health"]) log.record("x", d, "allowed", { n: 1 });
  assert.deepEqual(log.verify(), { intact: true, brokenAt: null });
  const original = readFileSync(file, "utf8");
  writeFileSync(file, original.replace("b.health", "z.health"));
  assert.equal(log.verify().brokenAt, 2);
  writeFileSync(file, original.split("\n").filter((_, i) => i !== 1).join("\n"));
  assert.equal(log.verify().intact, false);
});
