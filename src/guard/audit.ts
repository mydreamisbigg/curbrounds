import { createHash } from "node:crypto";
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

export interface AuditEntry {
  seq: number; at: string; action: string; domain: string | null;
  outcome: "allowed" | "refused" | "completed" | "failed";
  detail: Record<string, unknown>; prev: string; hash: string;
}

const digest = (e: Omit<AuditEntry, "hash">) =>
  createHash("sha256").update(JSON.stringify([e.seq, e.at, e.action, e.domain, e.outcome, e.detail, e.prev])).digest("hex");

/**
 * Append-only log. Each entry includes the hash of the one before it, so a
 * later edit is detectable. It is tamper-evident, not tamper-proof: someone
 * with file access could rebuild the whole chain.
 */
export class AuditLog {
  private readonly file: string;
  constructor(dir: string) { this.file = join(dir, "audit.jsonl"); }

  entries(): AuditEntry[] {
    if (!existsSync(this.file)) return [];
    return readFileSync(this.file, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l) as AuditEntry);
  }

  /** Throws if the log cannot be written, so an unlogged check never runs. */
  record(action: string, domain: string | null, outcome: AuditEntry["outcome"], detail: Record<string, unknown> = {}): AuditEntry {
    const last = this.entries().at(-1);
    const base = { seq: (last?.seq ?? 0) + 1, at: new Date().toISOString(), action, domain, outcome, detail, prev: last?.hash ?? "genesis" };
    const entry: AuditEntry = { ...base, hash: digest(base) };
    appendFileSync(this.file, JSON.stringify(entry) + "\n", { mode: 0o600 });
    return entry;
  }

  verify(): { intact: boolean; brokenAt: number | null } {
    let prev = "genesis";
    let seq = 1;
    for (const e of this.entries()) {
      if (e.seq !== seq || e.prev !== prev || digest(e) !== e.hash) return { intact: false, brokenAt: seq };
      prev = e.hash; seq++;
    }
    return { intact: true, brokenAt: null };
  }
}
