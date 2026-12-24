import type { DataClass, Finding } from "../types.js";

export const PROFILE: Record<DataClass, { label: string; holds: string; note: string; raises: string[] }> = {
  provider: {
    label: "Provider data", holds: "credentialing files, licenses, NPI and DEA numbers, schedules, payment details",
    note: "NPI details are public, but credentialing files often hold Social Security and DEA numbers. Provider data alone may fall outside HIPAA and under state breach laws instead.",
    raises: ["dmarc", "spf"],
  },
  patient_member: {
    label: "Patient or member data", holds: "identity, conditions, visits, messages, results",
    note: "HIPAA applies if you are a covered entity or work for one as a business associate. A consumer health app outside HIPAA may fall under the FTC Health Breach Notification Rule and state health privacy laws.",
    raises: ["trackers", "referrer", "cookies", "https-redirect"],
  },
  payer: {
    label: "Payer data", holds: "eligibility, claims, prior authorizations, remittance and bank details",
    note: "Health plan clients usually ask for a business associate agreement and evidence such as SOC 2 or HITRUST. Claims and remittance traffic also makes payment fraud by email a leading risk.",
    raises: ["dmarc", "spf", "tls-version"],
  },
};

const RANK = { high: 3, medium: 2, low: 1 } as const;

/** Failed checks, most urgent first. A finding that matters more for the declared data moves up one step. */
export function prioritize(findings: Finding[], classes: DataClass[]): { finding: Finding; raisedBy: DataClass[] }[] {
  return findings.filter((f) => f.status === "fail")
    .map((finding) => ({ finding, raisedBy: classes.filter((c) => PROFILE[c].raises.includes(finding.id)) }))
    .sort((a, b) => (RANK[b.finding.severity] + (b.raisedBy.length ? 1 : 0)) - (RANK[a.finding.severity] + (a.raisedBy.length ? 1 : 0)));
}
