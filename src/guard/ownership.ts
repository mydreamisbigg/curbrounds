import { createHmac } from "node:crypto";
import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { GuardError } from "./target.js";

const GRANT_DAYS = 30;
export interface Grant { domain: string; attestedBy: string; verifiedAt: string; expiresAt: string }
export type TxtLookup = (name: string) => Promise<string[] | null>;

/** Proof of control: a signed statement plus a DNS record only the domain's owner can add. */
export class Ownership {
  private readonly file: string;
  constructor(dir: string, private readonly secret: Buffer, private readonly lookupTxt: TxtLookup, private readonly now = () => Date.now()) {
    this.file = join(dir, "grants.json");
  }

  challenge(domain: string, attestedBy: string) {
    const token = createHmac("sha256", this.secret).update(`${domain}\n${attestedBy.trim().toLowerCase()}`).digest("hex").slice(0, 40);
    return { recordType: "TXT", recordName: `_curbrounds-verify.${domain}`, recordValue: `curbrounds-verify=${token}` };
  }

  async check(domain: string, attestedBy: string, attests: boolean): Promise<Grant> {
    if (!attests) throw new GuardError("no_attestation", "Ownership needs a person to attest that they own or are authorized to test this domain.");
    const c = this.challenge(domain, attestedBy);
    const records = await this.lookupTxt(c.recordName);
    if (records === null) throw new GuardError("dns_unavailable", "The DNS lookup failed, so ownership could not be checked. Try again shortly.");
    if (!records.includes(c.recordValue)) throw new GuardError("not_verified", `No matching TXT record at ${c.recordName} yet. DNS changes can take time to appear.`);
    const now = this.now();
    const grant: Grant = { domain, attestedBy: attestedBy.trim(), verifiedAt: new Date(now).toISOString(), expiresAt: new Date(now + GRANT_DAYS * 86_400_000).toISOString() };
    const all = [...this.load().filter((g) => g.domain !== domain), grant];
    writeFileSync(this.file + ".tmp", JSON.stringify(all, null, 2), { mode: 0o600 });
    renameSync(this.file + ".tmp", this.file);
    return grant;
  }

  /** A live grant for this domain or a parent of it. */
  activeGrant(domain: string): Grant | null {
    return this.load().find((g) => (g.domain === domain || domain.endsWith("." + g.domain)) && Date.parse(g.expiresAt) > this.now()) ?? null;
  }

  private load(): Grant[] {
    return existsSync(this.file) ? (JSON.parse(readFileSync(this.file, "utf8")) as Grant[]) : [];
  }
}
