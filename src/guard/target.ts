import { BlockList, isIP } from "node:net";
import { domainToASCII } from "node:url";

export class GuardError extends Error {
  constructor(public readonly code: string, message: string) { super(message); }
}

const RESERVED_SUFFIXES = ["localhost", "local", "internal", "intranet", "lan", "home", "corp", "test", "example", "invalid", "onion", "arpa"];

/**
 * Accept a bare public hostname and nothing else. Paths and query strings are
 * refused because in healthcare apps they can carry patient identifiers.
 */
export function normalizeDomain(input: string): string {
  const raw = input.trim().toLowerCase().replace(/\.$/, "");
  if (/[/?#@:\\\s]/.test(raw)) {
    throw new GuardError("bad_target", "Give a bare domain such as app.yourstartup.com. No https://, path, port, query string or login details.");
  }
  if (isIP(raw)) throw new GuardError("bad_target", "IP addresses are not accepted. Give a domain name.");
  const host = domainToASCII(raw);
  const labels = host.split(".");
  const valid = host.length > 0 && host.length <= 253 && labels.length >= 2 &&
    labels.every((l) => /^(?!-)[a-z0-9-]{1,63}(?<!-)$/.test(l)) && !/^\d+$/.test(labels.at(-1)!);
  if (!valid || isIP(host)) throw new GuardError("bad_target", "That is not a valid public domain name.");
  if (RESERVED_SUFFIXES.includes(labels.at(-1)!)) {
    throw new GuardError("bad_target", "That name is reserved for private or test use. Only public domains can be read from the outside.");
  }
  return host;
}

const blocked = new BlockList();
for (const [net, bits] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4]] as const) {
  blocked.addSubnet(net, bits, "ipv4");
}
const globalV6 = new BlockList();
globalV6.addSubnet("2000::", 3, "ipv6");
for (const [net, bits] of [["2001::", 23], ["2001:db8::", 32], ["2002::", 16], ["3fff::", 20]] as const) blocked.addSubnet(net, bits, "ipv6");

/** True only for addresses on the public internet. Keeps a hosted copy of this server from being used to reach private networks. */
export function isPublicAddress(ip: string): boolean {
  const family = isIP(ip);
  if (family === 4) return !blocked.check(ip, "ipv4");
  if (family === 6) return globalV6.check(ip, "ipv6") && !blocked.check(ip, "ipv6");
  return false;
}

/** The domain itself, its parents down to two labels. Used for records that inherit. */
export function parentChain(domain: string): string[] {
  const labels = domain.split(".");
  return labels.slice(0, -1).map((_, i) => labels.slice(i).join("."));
}

/** Platforms that hand out subdomains. The platform, not the app owner, controls DNS records there. */
const SHARED_HOSTS = ["lovable.app", "lovableproject.com", "vercel.app", "netlify.app", "github.io", "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "onrender.com", "herokuapp.com", "replit.app", "fly.dev", "up.railway.app", "azurewebsites.net"];
export function sharedHost(domain: string): string | null {
  return SHARED_HOSTS.find((h) => domain === h || domain.endsWith("." + h)) ?? null;
}

export function isSameSite(host: string, domain: string): boolean {
  return host === domain || host.endsWith("." + domain) || domain === "www." + host;
}
