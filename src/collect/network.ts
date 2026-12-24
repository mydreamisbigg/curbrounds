import { Resolver } from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import tls from "node:tls";
import { GuardError, isPublicAddress, parentChain } from "../guard/target.js";
import type { TlsSignals } from "../types.js";

const TIMEOUT = 8_000;
const MAX_BODY = 512 * 1024;
const USER_AGENT = "curbrounds/0.1 (outside-in posture check)";
const NO_RECORD = new Set(["ENODATA", "ENOTFOUND"]);

export interface RawResponse { status: number; headers: http.IncomingHttpHeaders; body: string }

/** Everything that touches the network sits behind this interface, so tests can replace it. */
export interface Network {
  /** Public addresses for a host. Throws GuardError if any address is private. */
  addresses(host: string): Promise<string[]>;
  /** [] = no record, null = lookup failed. */
  txt(name: string): Promise<string[] | null>;
  hasMx(name: string): Promise<boolean | null>;
  hasCaa(name: string): Promise<boolean | null>;
  hasNs(name: string): Promise<boolean | null>;
  tls(host: string, address: string): Promise<TlsSignals>;
  get(scheme: "http" | "https", host: string, address: string, path: string): Promise<RawResponse>;
}

const resolver = new Resolver({ timeout: 4_000, tries: 2 });

async function lookup<T>(run: () => Promise<T[]>): Promise<T[] | null> {
  try { return await run(); } catch (e) { return NO_RECORD.has((e as NodeJS.ErrnoException).code ?? "") ? [] : null; }
}

/**
 * Ordinary TLS handshake, no application data. Trust is judged against the
 * public authorities bundled with Node, not this machine's own additions. If
 * only the machine's additions accept it, a network filter is probably in the
 * way and the certificate seen is not the site's.
 */
export async function probeTls(host: string, address: string, port = 443, localCa?: string): Promise<TlsSignals> {
  const seen = await handshake(host, address, port, [...tls.rootCertificates]);
  if (seen.trusted) return seen;
  const local = await handshake(host, address, port, localCa).catch(() => null);
  return { ...seen, localTrustOnly: local?.trusted ?? false };
}

function handshake(host: string, address: string, port: number, ca: string | string[] | undefined): Promise<TlsSignals> {
  return new Promise((resolve, reject) => {
    // Trust is inspected rather than enforced here so that a bad certificate can be reported.
    const socket = tls.connect({ host: address, port, servername: host, ca, rejectUnauthorized: false, timeout: TIMEOUT }, () => {
      const cert = socket.getPeerCertificate();
      const expiry = cert?.valid_to ? Date.parse(cert.valid_to) : NaN;
      resolve({
        protocol: socket.getProtocol(),
        trusted: socket.authorized,
        trustError: socket.authorized ? null : String((socket.authorizationError as Error | undefined)?.message ?? socket.authorizationError),
        issuer: [cert?.issuer?.O].flat()[0] ?? null,
        localTrustOnly: false,
        daysToExpiry: Number.isNaN(expiry) ? null : Math.floor((expiry - Date.now()) / 86_400_000),
      });
      socket.destroy();
    });
    socket.on("timeout", () => socket.destroy(new Error("TLS timeout")));
    socket.on("error", reject);
  });
}

/** One plain GET to a pinned address, as a browser would make. No cookies, no credentials, body capped. */
export function plainGet(scheme: "http" | "https", host: string, address: string, path: string, opts: { port?: number; ca?: string } = {}): Promise<RawResponse> {
  return new Promise((resolve, reject) => {
    const lib = scheme === "https" ? https : http;
    const req = lib.request({
      host: address, port: opts.port ?? (scheme === "https" ? 443 : 80), path, method: "GET", servername: host, ca: opts.ca, agent: false,
      headers: { Host: host, "User-Agent": USER_AGENT, Accept: "text/html,text/plain;q=0.9,*/*;q=0.1", "Accept-Encoding": "identity" },
    }, (res) => {
      const chunks: Buffer[] = [];
      let size = 0;
      const done = () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks).toString("utf8") });
      res.on("data", (c: Buffer) => {
        chunks.push(c.subarray(0, MAX_BODY - size));
        size += c.length;
        if (size >= MAX_BODY) { done(); res.destroy(); }
      });
      res.on("end", done);
      res.on("error", reject);
    });
    // Total deadline, not just idle time, so a slow server cannot hold the call open.
    const deadline = setTimeout(() => req.destroy(new Error("HTTP timeout")), TIMEOUT);
    req.on("close", () => clearTimeout(deadline));
    req.on("error", reject);
    req.end();
  });
}

export const liveNetwork: Network = {
  async addresses(host) {
    const [v4, v6] = await Promise.all([lookup(() => resolver.resolve4(host)), lookup(() => resolver.resolve6(host))]);
    if (v4 === null && v6 === null) throw new GuardError("dns_unavailable", "DNS is not reachable from this machine, so the check could not run.");
    const all = [...(v4 ?? []), ...(v6 ?? [])];
    if (all.length === 0) {
      // A registered domain has name servers. If those are hidden too, blame neither the network nor the spelling.
      const ns = await Promise.all(parentChain(host).map((n) => lookup(() => resolver.resolveNs(n))));
      throw ns.some((r) => r && r.length > 0)
        ? new GuardError("no_address", `${host} is registered but has no public address yet. Check the subdomain, or launch it first.`)
        : new GuardError("not_found", `${host} could not be found from this network. Either the name is misspelled or unregistered, or this network blocks it. Try another network, such as home wifi.`);
    }
    if (!all.every(isPublicAddress)) throw new GuardError("private_address", `${host} points at a private or reserved address, so it was not contacted.`);
    return all;
  },
  async txt(name) { return (await lookup(() => resolver.resolveTxt(name)))?.map((parts) => parts.join("")) ?? null; },
  async hasMx(name) { const r = await lookup(() => resolver.resolveMx(name)); return r && r.some((m) => m.exchange !== "" && m.exchange !== "."); },
  async hasNs(name) { const r = await lookup(() => resolver.resolveNs(name)); return r && r.length > 0; },
  async hasCaa(name) { const r = await lookup(() => resolver.resolveCaa(name)); return r && r.length > 0; },
  tls: (host, address) => probeTls(host, address),
  get: (scheme, host, address, path) => plainGet(scheme, host, address, path),
};
