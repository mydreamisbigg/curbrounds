import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { test } from "node:test";
import { plainGet, probeTls } from "../src/collect/network.js";
import { tempDir } from "./fake.js";

test("real TLS probe and GET against a local server", async () => {
  const d = tempDir();
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "40", "-subj", "/CN=app.startup.health", "-addext", "subjectAltName=DNS:app.startup.health", "-keyout", join(d, "k"), "-out", join(d, "c")], { stdio: "ignore" });
  const cert = readFileSync(join(d, "c"), "utf8"); let seen: http.IncomingHttpHeaders = {};
  const srv = https.createServer({ key: readFileSync(join(d, "k")), cert }, (q, r) => { seen = q.headers; r.setHeader("set-cookie", ["a=1", "b=2"]); r.end("x".repeat(700_000)); });
  await new Promise<void>((ok) => srv.listen(0, "127.0.0.1", ok));
  const port = (srv.address() as AddressInfo).port;
  try {
    const t = await probeTls("app.startup.health", "127.0.0.1", port);
    assert.equal(t.trusted, false); assert.ok(t.trustError); assert.equal(t.localTrustOnly, false);
    assert.equal((await probeTls("app.startup.health", "127.0.0.1", port, cert)).localTrustOnly, true); assert.equal(t.protocol, "TLSv1.3"); assert.ok(t.daysToExpiry! >= 38 && t.daysToExpiry! <= 40);
    const r = await plainGet("https", "app.startup.health", "127.0.0.1", "/", { port, ca: cert });
    assert.equal(r.status, 200); assert.equal(r.body.length, 512 * 1024); assert.equal(seen.host, "app.startup.health"); assert.equal(seen.cookie, undefined);
    assert.equal(r.headers["set-cookie"]!.length, 2);
    await assert.rejects(plainGet("https", "app.startup.health", "127.0.0.1", "/", { port }), "an untrusted certificate must be refused for page reads");
  } finally { srv.close(); srv.closeAllConnections(); }
});
