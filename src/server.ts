import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { prioritize } from "./analyze/dataClasses.js";
import { renderReport, SCOPE_STATEMENT } from "./analyze/report.js";
import { GuardError, normalizeDomain } from "./guard/target.js";
import type { Service } from "./service.js";
import { allowedRelationships, DATA_CLASSES, type Relationship } from "./types.js";

const text = (value: unknown) => ({ content: [{ type: "text" as const, text: typeof value === "string" ? value : JSON.stringify(value, null, 2) }] });
async function guarded(run: () => unknown) {
  try { return text(await run()); } catch (e) {
    if (e instanceof GuardError) return { ...text(`${e.message} [${e.code}]`), isError: true };
    console.error(e); // stderr only: stdout belongs to the protocol
    return { ...text("The check failed unexpectedly. Details are in the server log."), isError: true };
  }
}

const domain = z.string().max(253).describe("Bare public domain, for example app.yourstartup.com. No https://, path or port.");
const attestedBy = z.string().min(3).max(120).describe("Work email of the person attesting. Use the same one in both verification steps.");

/** Tools only, with plain text results, because that is the part of MCP every major client supports. */
export function buildServer(service: Service): McpServer {
  const server = new McpServer({ name: "curbrounds", version: "0.1.0" }, {
    instructions: "Outside-in security posture checks for healthcare products. Ask the user which data they handle (provider, patient_member, payer) and what their relationship to the domain is. Never guess either. Never put patient information in a tool call. " + SCOPE_STATEMENT,
  });

  server.registerTool("assess_public_posture", {
    title: "Assess public posture",
    description: "Reads what a healthcare product's domain shows any visitor: certificate, security headers, email protection, DNS and trackers on the public home page. Does not log in, submit forms, scan ports or test for exploits. Returns a summary and an assessment_id for generate_report.",
    inputSchema: {
      domain,
      data_classes: z.array(z.enum(DATA_CLASSES)).min(1).describe("Data the product handles. Ask the user."),
      relationship: z.enum(allowedRelationships() as [Relationship, ...Relationship[]]).describe("The user's relationship to the domain: own, or authorized by the owner. Ask the user."),
    },
    annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: true },
  }, (a) => guarded(async () => {
    const { assessment: r, reused } = await service.assess(a.domain, a.data_classes, a.relationship);
    return {
      assessment_id: r.id, domain: r.domain, score: r.score, coverage_percent: Math.round(r.coverage * 100), reused_recent_read: reused,
      fix_first: prioritize(r.findings, r.dataClasses).map(({ finding: f }) => ({ id: f.id, title: f.title, severity: f.severity, seen: f.evidence, fix: f.fix })),
      not_readable: r.findings.filter((f) => f.status === "unknown").map((f) => f.title), notes: r.notes,
      use_limit: r.relationship === "public_research" ? "Combined, unnamed statistics only. Do not publish or send this result by name." : undefined,
      scope: SCOPE_STATEMENT,
    };
  }));

  server.registerTool("generate_report", {
    title: "Generate report", description: "Turns an assessment into a plain-language markdown report with prioritized fixes.",
    inputSchema: { assessment_id: z.string().uuid() }, annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  }, (a) => guarded(() => renderReport(service.get(a.assessment_id))));

  server.registerTool("start_ownership_verification", {
    title: "Start ownership verification", description: "Returns the DNS TXT record that proves control of a domain. Needed for deeper checks, which arrive in a later version. Not needed for assess_public_posture.",
    inputSchema: { domain, attested_by: attestedBy }, annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  }, (a) => guarded(() => {
    const d = normalizeDomain(a.domain);
    service.audit.record("ownership_start", d, "allowed", { attestedBy: a.attested_by });
    return { ...service.ownership.challenge(d, a.attested_by), next: "Add this record at your DNS provider, then run check_ownership_verification." };
  }));

  server.registerTool("check_ownership_verification", {
    title: "Check ownership verification", description: "Looks for the DNS record and, with the person's attestation, records proof of control for 30 days.",
    inputSchema: { domain, attested_by: attestedBy, i_own_or_am_authorized_to_test_this_domain: z.boolean().describe("Set true only after the user has said so in their own words.") },
    annotations: { readOnlyHint: false, destructiveHint: false, openWorldHint: true },
  }, (a) => guarded(async () => {
    const d = normalizeDomain(a.domain);
    try {
      const grant = await service.ownership.check(d, a.attested_by, a.i_own_or_am_authorized_to_test_this_domain);
      service.audit.record("ownership_check", d, "completed", { attestedBy: grant.attestedBy, expiresAt: grant.expiresAt });
      return { verified: true, ...grant };
    } catch (e) {
      service.audit.record("ownership_check", d, "refused", { attestedBy: a.attested_by, reason: e instanceof GuardError ? e.code : "error" });
      throw e;
    }
  }));

  server.registerTool("view_audit_log", {
    title: "View audit log", description: "Shows recent checks and refusals, and whether the log has been altered.",
    inputSchema: { limit: z.number().int().min(1).max(100).default(20) }, annotations: { readOnlyHint: true, destructiveHint: false, openWorldHint: false },
  }, (a) => guarded(() => ({ integrity: service.audit.verify(), entries: service.audit.entries().slice(-a.limit) })));

  return server;
}
