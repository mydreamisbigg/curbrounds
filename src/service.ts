import { randomUUID } from "node:crypto";
import { analyze, score } from "./analyze/findings.js";
import { liveNetwork, type Network } from "./collect/network.js";
import { collectSignals } from "./collect/signals.js";
import { AuditLog } from "./guard/audit.js";
import { Gate } from "./guard/gate.js";
import { Ownership } from "./guard/ownership.js";
import { installSecret, stateDir } from "./guard/state.js";
import { GuardError, normalizeDomain } from "./guard/target.js";
import { allowedRelationships, type Assessment, type DataClass, type Relationship } from "./types.js";

const REUSE_MS = 10 * 60_000;
const KEEP = 200;

export class Service {
  readonly audit: AuditLog;
  readonly ownership: Ownership;
  private readonly gate: Gate;
  private readonly results = new Map<string, Assessment>();

  constructor(private readonly net: Network = liveNetwork, dir = stateDir()) {
    this.audit = new AuditLog(dir);
    this.ownership = new Ownership(dir, installSecret(dir), (n) => net.txt(n));
    this.gate = new Gate(this.ownership, this.audit);
  }

  async assess(input: string, dataClasses: DataClass[], relationship: Relationship): Promise<{ assessment: Assessment; reused: boolean }> {
    const domain = normalizeDomain(input);
    if (!allowedRelationships().includes(relationship)) throw new GuardError("not_your_domain", "CurbRounds checks domains you own or have permission to check.");
    const classes = [...new Set(dataClasses)];
    if (!classes.length) throw new GuardError("data_class_required", "Say which data the product handles: provider, patient_member or payer.");
    // Re-reading the same site within minutes adds load and no information.
    const recent = [...this.results.values()].reverse().find((r) => r.domain === domain && Date.now() - Date.parse(r.assessedAt) < REUSE_MS);
    if (recent) {
      const assessment = { ...recent, id: randomUUID(), dataClasses: classes, relationship };
      this.keep(assessment);
      return { assessment, reused: true };
    }
    this.gate.authorize("public_posture", domain, { relationship, dataClasses: classes });
    try {
      const signals = await collectSignals(this.net, domain);
      const findings = analyze(signals);
      const assessment: Assessment = { id: randomUUID(), domain, relationship, dataClasses: classes, assessedAt: new Date().toISOString(), ...score(findings), findings, notes: signals.notes };
      this.keep(assessment);
      this.audit.record("public_posture", domain, "completed", { assessmentId: assessment.id });
      return { assessment, reused: false };
    } catch (e) {
      this.audit.record("public_posture", domain, "failed", { reason: e instanceof GuardError ? e.code : "error" });
      throw e;
    }
  }

  get(id: string): Assessment {
    const a = this.results.get(id);
    if (!a) throw new GuardError("no_assessment", "No assessment with that id in this session. Run assess_public_posture again.");
    return a;
  }

  private keep(a: Assessment) {
    this.results.set(a.id, a);
    if (this.results.size > KEEP) this.results.delete(this.results.keys().next().value!);
  }
}
