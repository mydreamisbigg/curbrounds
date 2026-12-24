import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Network, RawResponse } from "../src/collect/network.js";

export const tempDir = () => mkdtempSync(join(tmpdir(), "curbrounds-"));
export const weakPage: RawResponse = { status: 200, headers: { server: "nginx/1.18.0", "set-cookie": ["sid=SECRETVALUE; Path=/", "ok=1; Secure; HttpOnly; SameSite=Lax"] }, body: '<script src="https://www.googletagmanager.com/gtm.js?id=X"></script><img src="/logo.png">' };
export const strongPage: RawResponse = { status: 200, body: "<h1>Hi</h1>", headers: { "strict-transport-security": "max-age=31536000", "content-security-policy": "default-src 'self'; frame-ancestors 'none'", "x-content-type-options": "nosniff", "referrer-policy": "no-referrer" } };

export function fakeNet(over: Partial<Network> & { page?: RawResponse; txtRecords?: Record<string, string[]>; strong?: boolean } = {}) {
  const calls: string[] = [];
  const strong = over.strong ?? false;
  const txt = over.txtRecords ?? (strong ? { "startup.health": ["v=spf1 include:_spf.x.com -all"], "_dmarc.startup.health": ["v=DMARC1; p=reject"] } : {});
  const net: Network = {
    async addresses(h) { calls.push("addr " + h); return ["8.8.8.8"]; },
    async txt(n) { return txt[n] ?? []; },
    async hasMx() { return true; },
    async hasNs() { return true; },
    async hasCaa() { return strong; },
    async tls() { calls.push("tls"); return { protocol: "TLSv1.3", trusted: true, trustError: null, issuer: "Test CA", localTrustOnly: false, daysToExpiry: 60 }; },
    async get(scheme, host, _a, path) {
      calls.push(`${scheme}://${host}${path}`);
      if (scheme === "http") return strong ? { status: 301, headers: { location: `https://${host}/` }, body: "" } : { status: 200, headers: {}, body: "" };
      if (path === "/.well-known/security.txt") return strong ? { status: 200, headers: {}, body: "Contact: mailto:security@startup.health" } : { status: 404, headers: {}, body: "" };
      return over.page ?? (strong ? strongPage : weakPage);
    },
    ...over,
  };
  return { net, calls };
}
