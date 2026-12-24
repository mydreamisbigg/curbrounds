import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { renderReport } from "../src/analyze/report.js";
import { GuardError } from "../src/guard/target.js";
import { Service } from "../src/service.js";
import type { Assessment } from "../src/types.js";
import { fakeNet, strongPage, tempDir } from "./fake.js";

process.env.CURBROUNDS_RESEARCH = "1";
const status = (a: Assessment, id: string) => a.findings.find((f) => f.id === id)!.status;

test("a well configured site passes everything", async () => {
  const { assessment: a } = await new Service(fakeNet({ strong: true }).net, tempDir()).assess("startup.health", ["payer"], "own");
  assert.deepEqual(a.findings.filter((f) => f.status !== "pass").map((f) => f.id), []);
  assert.equal(a.score, 100);
});

test("a weak site: findings, priorities, footprint, and no cookie values anywhere", async () => {
  const dir = tempDir(); const { net, calls } = fakeNet();
  const { assessment: a } = await new Service(net, dir).assess("startup.health", ["patient_member"], "public_research");
  for (const id of ["https-redirect", "hsts", "csp", "framing", "cookies", "trackers", "dmarc", "spf", "version-disclosure", "security-txt"]) assert.equal(status(a, id), "fail", id);
  assert.ok(a.score! < 50);
  const report = renderReport(a);
  assert.match(report, /Do not publish it by name/); assert.match(report, /not a penetration test/); assert.match(report, /Moved up because you handle:\*\* patient or member data/);
  assert.ok(!report.includes("\u2014"));
  assert.ok(!(JSON.stringify(a) + report + readFileSync(join(dir, "audit.jsonl"), "utf8")).includes("SECRETVALUE"));
  assert.deepEqual(calls, ["addr startup.health", "tls", "https://startup.health/", "http://startup.health/", "https://startup.health/.well-known/security.txt"]);
});

test("declared data changes the order", async () => {
  const s = new Service(fakeNet().net, tempDir());
  const p = renderReport((await s.assess("startup.health", ["patient_member"], "own")).assessment);
  const y = renderReport((await s.assess("startup.health", ["payer"], "own")).assessment);
  assert.match(p, /### 1\. Redirect from http to https/); assert.match(y, /### 1\. Spoofed mail protection/);
});

test("lookup failures and error pages become unknown, not failures", async () => {
  const boom = async () => { throw Object.assign(new Error("x"), { code: "ECONNREFUSED" }); };
  const { assessment: a } = await new Service(fakeNet({ txt: async () => null, tls: boom, get: boom }).net, tempDir()).assess("startup.health", ["payer"], "own");
  assert.equal(a.score, null); assert.equal(status(a, "dmarc"), "unknown"); assert.match(renderReport(a), /No score/);
  const { assessment: b } = await new Service(fakeNet({ page: { status: 403, headers: {}, body: "" } }).net, tempDir()).assess("startup.health", ["payer"], "own");
  assert.equal(status(b, "csp"), "unknown");
});

test("a filtering network gives unknown, never a false failure", async () => {
  const { net } = fakeNet({ hasNs: async () => false, hasMx: async () => false, tls: async () => ({ protocol: "TLSv1.3", trusted: false, trustError: "x", issuer: "Hospital Proxy", localTrustOnly: true, daysToExpiry: 5 }) });
  const { assessment: a } = await new Service(net, tempDir()).assess("startup.health", ["payer"], "own");
  for (const id of ["spf", "dmarc", "caa", "tls-certificate", "tls-expiry", "tls-version"]) assert.equal(status(a, id), "unknown", id);
  assert.equal(a.score, null); assert.match(renderReport(a), /Hospital Proxy/);
});

test("research use is refused unless switched on", async () => {
  delete process.env.CURBROUNDS_RESEARCH;
  const { net, calls } = fakeNet();
  await assert.rejects(new Service(net, tempDir()).assess("startup.health", ["payer"], "public_research"), /own or have permission/);
  assert.deepEqual(calls, []);
  process.env.CURBROUNDS_RESEARCH = "1";
});

test("a Lovable subdomain is scored without blaming the owner for platform DNS", async () => {
  const { assessment: a } = await new Service(fakeNet().net, tempDir()).assess("my-clinic.lovable.app", ["patient_member"], "own");
  for (const id of ["spf", "dmarc", "caa"]) assert.equal(status(a, id), "unknown", id);
  assert.notEqual(a.score, null); assert.match(renderReport(a), /custom domain/);
});

test("DMARC is inherited from the parent domain", async () => {
  const { net } = fakeNet({ txtRecords: { "_dmarc.startup.health": ["v=DMARC1; p=quarantine"] } });
  assert.equal(status((await new Service(net, tempDir()).assess("app.startup.health", ["payer"], "own")).assessment, "dmarc"), "pass");
});

test("off-site redirects are not followed, same-site ones are re-vetted", async () => {
  const off = fakeNet({ page: { status: 302, headers: { location: "https://other.com/x" }, body: "" } });
  await new Service(off.net, tempDir()).assess("startup.health", ["payer"], "own");
  assert.ok(!off.calls.some((c) => c.includes("other.com")));
  let first = true;
  const on = fakeNet({ get: async (s, h, _a, p) => { on.calls.push(`${s}://${h}${p}`); if (first && s === "https") { first = false; return { status: 301, headers: { location: "https://www.startup.health/home?mrn=1" }, body: "" }; } return strongPage; } });
  await new Service(on.net, tempDir()).assess("startup.health", ["payer"], "own");
  assert.ok(on.calls.includes("addr www.startup.health") && on.calls.includes("https://www.startup.health/home"));
});

test("a private address stops the run before any contact", async () => {
  const { net, calls } = fakeNet({ addresses: async () => { throw new GuardError("private_address", "no"); } });
  await assert.rejects(new Service(net, tempDir()).assess("startup.health", ["payer"], "own"), /no/);
  assert.deepEqual(calls, []);
});

test("a repeat within minutes reuses the first read", async () => {
  const { net, calls } = fakeNet(); const s = new Service(net, tempDir());
  await s.assess("startup.health", ["payer"], "own"); const n = calls.length;
  const again = await s.assess("startup.health", ["provider"], "own");
  assert.equal(again.reused, true); assert.equal(calls.length, n); assert.deepEqual(again.assessment.dataClasses, ["provider"]);
});
