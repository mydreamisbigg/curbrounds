import { isSameSite, normalizeDomain, parentChain, sharedHost } from "../guard/target.js";
import type { CookieSignal, DnsSignals, HttpSignals, Signals } from "../types.js";
import type { Network, RawResponse } from "./network.js";

const MAX_REDIRECTS = 3;
const REDIRECT = new Set([301, 302, 303, 307, 308]);

async function collectDns(net: Network, domain: string, notes: string[]): Promise<DnsSignals> {
  const host = sharedHost(domain);
  if (host) {
    notes.push(`This address belongs to ${host}, which controls its email and DNS records, so those checks were skipped. Check your custom domain to include them.`);
    return { reliable: false, hasMx: null, spf: null, dmarc: undefined, caa: null };
  }
  // Every public domain has name servers. If none can be seen, the resolver is filtering answers.
  const ns = await Promise.all(parentChain(domain).map((n) => net.hasNs(n)));
  if (!ns.includes(true)) {
    notes.push("This network hides DNS record details, so email and DNS checks were skipped. Run the tool from an unfiltered network to include them.");
    return { reliable: false, hasMx: null, spf: null, dmarc: undefined, caa: null };
  }
  const [hasMx, txt] = await Promise.all([net.hasMx(domain), net.txt(domain)]);
  let dmarc: string | null | undefined = null;
  for (const name of parentChain(domain)) {
    const records = await net.txt("_dmarc." + name);
    if (records === null) { dmarc = undefined; break; }
    const hit = records.find((r) => /^v=DMARC1\b/i.test(r));
    if (hit) { dmarc = hit; break; }
  }
  let caa: boolean | null = false;
  for (const name of parentChain(domain)) {
    caa = await net.hasCaa(name);
    if (caa !== false) break;
  }
  return { reliable: true, hasMx, spf: txt && txt.filter((r) => /^v=spf1(\s|$)/i.test(r)), dmarc, caa };
}

/** Keeps the cookie's name and flags. The value is dropped here and never leaves this function. */
export function parseCookie(header: string): CookieSignal {
  const [pair = "", ...attrs] = header.split(";");
  const names = attrs.map((a) => a.split("=")[0]!.trim().toLowerCase());
  return { name: pair.split("=")[0]!.trim().slice(0, 60), secure: names.includes("secure"), httpOnly: names.includes("httponly"), sameSite: names.includes("samesite") };
}

/** Hosts that the page loads scripts, frames or images from. Paths and query strings are dropped. */
export function thirdPartyHosts(html: string, pageHost: string, domain: string): string[] {
  const hosts = new Set<string>();
  for (const m of html.matchAll(/<(?:script|iframe|img)\b[^>]*?\ssrc\s*=\s*["']?([^"'\s>]+)/gi)) {
    try {
      const host = new URL(m[1]!, `https://${pageHost}/`).hostname;
      if (host && !isSameSite(host, domain) && !isSameSite(host, pageHost)) hosts.add(host);
    } catch { /* not a URL */ }
  }
  return [...hosts].sort().slice(0, 50);
}

function toSignals(res: RawResponse, host: string, domain: string): HttpSignals {
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(res.headers)) if (k !== "set-cookie" && v !== undefined) headers[k] = Array.isArray(v) ? v.join(", ") : v;
  return { status: res.status, finalHost: host, headers, cookies: (res.headers["set-cookie"] ?? []).map(parseCookie), thirdPartyHosts: thirdPartyHosts(res.body, host, domain) };
}

/** Load the home page, following redirects only while they stay on the same site. */
async function homePage(net: Network, domain: string, address: string, notes: string[]): Promise<HttpSignals> {
  let host = domain, addr = address, path = "/";
  for (let hop = 0; ; hop++) {
    const res = await net.get("https", host, addr, path);
    const location = REDIRECT.has(res.status) ? res.headers.location : undefined;
    if (!location) return toSignals(res, host, domain);
    const next = new URL(location, `https://${host}${path}`);
    if (hop >= MAX_REDIRECTS || next.protocol !== "https:" || next.port !== "" || !isSameSite(next.hostname, domain)) {
      notes.push(`The home page redirects to ${next.hostname}. That host was not followed, so page-level checks describe the redirect only.`);
      return toSignals(res, host, domain);
    }
    host = normalizeDomain(next.hostname);
    addr = (await net.addresses(host))[0]!;
    path = next.pathname;
  }
}

/**
 * The whole footprint on the target: one TLS handshake, the public home page
 * over http and https (plus same-site redirects), and /.well-known/security.txt.
 */
export async function collectSignals(net: Network, domain: string): Promise<Signals> {
  const notes: string[] = [];
  const address = (await net.addresses(domain))[0]!;
  const attempt = async <T>(label: string, run: () => Promise<T>): Promise<T | null> => {
    try { return await run(); } catch (e) { notes.push(`${label} could not be read (${(e as NodeJS.ErrnoException).code ?? (e as Error).message}).`); return null; }
  };
  const dns = await collectDns(net, domain, notes);
  const tls = await attempt("TLS", () => net.tls(domain, address));
  if (tls?.localTrustOnly) notes.push(`The certificate seen was issued by ${tls.issuer ?? "a private authority"} and is trusted only on this machine. A network filter is probably inspecting traffic, so certificate checks were skipped and headers may have been altered.`);
  const https = await attempt("The https home page", () => homePage(net, domain, address, notes));
  const httpRedirectsToHttps = await attempt("The http home page", async () => {
    const res = await net.get("http", domain, address, "/");
    return REDIRECT.has(res.status) && /^https:/i.test(res.headers.location ?? "");
  });
  const securityTxt = https && await attempt("security.txt", async () => {
    const res = await net.get("https", domain, address, "/.well-known/security.txt");
    if (REDIRECT.has(res.status)) return null;
    return res.status === 200 && /^contact:/im.test(res.body);
  });
  return { dns, tls, https, httpRedirectsToHttps, securityTxt, notes };
}
