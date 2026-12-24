import type { Assessment } from "../types.js";
import { PROFILE, prioritize } from "./dataClasses.js";

export const SCOPE_STATEMENT = "This is an automated read of public signals from the outside. It is not a penetration test, a HIPAA risk analysis, a certification or legal advice. A high score does not mean the application is secure: nothing behind login was looked at.";

const cell = (s: string) => s.replace(/[\r\n]+/g, " ").replace(/\|/g, "\\|").replace(/[<>`]/g, "");

export function renderReport(a: Assessment): string {
  const todo = prioritize(a.findings, a.dataClasses);
  const passed = a.findings.filter((f) => f.status === "pass");
  const unknown = a.findings.filter((f) => f.status === "unknown");
  const L: string[] = [`# Outside-in posture report: ${a.domain}`, "", `Assessed ${a.assessedAt.slice(0, 10)}. Data handled: ${a.dataClasses.map((c) => PROFILE[c].label.toLowerCase()).join(", ")}.`, ""];
  L.push(a.score === null
    ? `**No score.** Only ${Math.round(a.coverage * 100)}% of the checks could be read, which is too few to score fairly.`
    : `**Score: ${a.score} out of 100**, from ${Math.round(a.coverage * 100)}% of the checks. ${todo.length} to fix, ${passed.length} passed, ${unknown.length} not readable.`);
  L.push("", `> ${SCOPE_STATEMENT}`, "");
  if (a.relationship === "public_research") L.push("> **Research use.** You said this domain is not yours. Use this result only in combined, unnamed statistics. Do not publish it by name or attach it to a sales message.", "");
  L.push("## Fix first", "");
  if (!todo.length) L.push(unknown.length ? "No failed checks among those that could be read." : "No failed checks.", "");
  todo.forEach(({ finding: f, raisedBy }, i) => {
    L.push(`### ${i + 1}. ${f.title} (${f.severity})`, "", `- **Seen:** ${cell(f.evidence)}`, `- **Why it matters:** ${f.why}`, `- **Fix:** ${f.fix}`);
    if (raisedBy.length) L.push(`- **Moved up because you handle:** ${raisedBy.map((c) => PROFILE[c].label.toLowerCase()).join(", ")}`);
    L.push(`- **Read alongside:** ${f.references.join("; ")}`, "");
  });
  L.push("## What your data means", "", "| Data | Typically holds | Keep in mind |", "| --- | --- | --- |");
  for (const c of a.dataClasses) L.push(`| ${PROFILE[c].label} | ${PROFILE[c].holds} | ${PROFILE[c].note} |`);
  L.push("", "## Every check", "", "| Check | Result | Seen |", "| --- | --- | --- |");
  for (const f of a.findings) L.push(`| ${f.title} | ${{ pass: "Passed", fail: "To fix", unknown: "Not readable" }[f.status]} | ${cell(f.evidence)} |`);
  if (a.notes.length) L.push("", "## Limits of this run", "", ...a.notes.map((n) => `- ${cell(n)}`));
  L.push("", "Rule references show where to read next. Whether a rule applies to you is a question for counsel.");
  return L.join("\n");
}
