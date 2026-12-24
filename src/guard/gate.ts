import type { AuditLog } from "./audit.js";
import type { Ownership } from "./ownership.js";
import { GuardError } from "./target.js";

export type Mode = "public" | "deep";

/**
 * Every capability that touches a target is listed here with its mode. An
 * unlisted capability is refused. Phase 1 ships public capabilities only.
 * Phase 2 and 3 checks must be added as "deep", which forces ownership proof.
 */
export const CAPABILITIES: Readonly<Record<string, Mode>> = Object.freeze({ public_posture: "public" });

export class Gate {
  private starts: number[] = [];
  constructor(
    private readonly ownership: Ownership,
    private readonly audit: AuditLog,
    private readonly maxPerHour = 30,
    private readonly capabilities: Readonly<Record<string, Mode>> = CAPABILITIES,
    private readonly now = () => Date.now(),
  ) {}

  /** Call before any network traffic to a target. Throws, and logs why, unless allowed. */
  authorize(capability: string, domain: string, detail: Record<string, unknown> = {}): void {
    try {
      const mode = Object.hasOwn(this.capabilities, capability) ? this.capabilities[capability] : undefined;
      if (!mode) throw new GuardError("unknown_capability", `"${capability}" is not a registered capability.`);
      if (mode === "deep" && !this.ownership.activeGrant(domain)) {
        throw new GuardError("ownership_required", `This check needs proof that you control ${domain}. Run start_ownership_verification first.`);
      }
      this.starts = this.starts.filter((t) => t > this.now() - 3_600_000);
      if (this.starts.length >= this.maxPerHour) throw new GuardError("rate_limited", `Limit of ${this.maxPerHour} assessments an hour reached. Try again later.`);
    } catch (e) {
      this.audit.record(capability, domain, "refused", { ...detail, reason: e instanceof GuardError ? e.code : "error" });
      throw e;
    }
    this.audit.record(capability, domain, "allowed", detail);
    this.starts.push(this.now());
  }
}
