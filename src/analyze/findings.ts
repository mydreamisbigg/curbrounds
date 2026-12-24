import type { Finding, Severity, Signals, Status } from "../types.js";

const REF = {
  transmission: "45 CFR 164.312(e)(1) transmission security",
  risk: "45 CFR 164.308(a)(1)(ii)(A) risk analysis",
  malware: "45 CFR 164.308(a)(5)(ii)(B) protection from malicious software",
  access: "45 CFR 164.312(a)(1) access control",
  incident: "45 CFR 164.308(a)(6)(ii) incident response",
  disclosure: "45 CFR 164.502(a) uses and disclosures of PHI",
};

/** Hosts commonly used for analytics, advertising or session recording. Deliberately short and easy to review. */
const TRACKERS = ["google-analytics.com", "googletagmanager.com", "doubleclick.net", "googleadservices.com", "connect.facebook.net", "facebook.com", "analytics.tiktok.com", "snap.licdn.com", "px.ads.linkedin.com", "bat.bing.com", "clarity.ms", "hotjar.com", "fullstory.com", "mixpanel.com", "segment.com", "ads-twitter.com", "criteo.com"];
const isTracker = (h: string) => TRACKERS.some((t) => h === t || h.endsWith("." + t));

type Draft = Omit<Finding, "status" | "evidence"> & { result: [Status, string] };
const known = (v: boolean | null | undefined, pass: string, fail: string): [Status, string] =>
  v === null || v === undefined ? ["unknown", "Not readable. See the limits of this run."] : v ? ["pass", pass] : ["fail", fail];

export function analyze(s: Signals): Finding[] {
  const out: Finding[] = [];
  const add = ({ result, ...rest }: Draft) => out.push({ ...rest, status: result[0], evidence: result[1] });

  // Transport
  const t = s.tls && !s.tls.localTrustOnly ? s.tls : null;
  add({ id: "tls-certificate", category: "transport", title: "Valid certificate", severity: "high", references: [REF.transmission],
    result: known(t && t.trusted, "The certificate is trusted.", `The certificate is not trusted (${t?.trustError ?? "unknown reason"}, issuer ${t?.issuer ?? "not stated"}).`),
    why: "Without a trusted certificate, people sending health information cannot tell your app from an impostor.", fix: "Install a certificate from a public authority for this exact hostname and automate renewal." });
  add({ id: "tls-expiry", category: "transport", title: "Certificate expiry", severity: "medium", references: [REF.transmission],
    result: known(t && t.daysToExpiry !== null ? t.daysToExpiry >= 14 : null, `${t?.daysToExpiry} days left.`, `${t?.daysToExpiry} days left.`),
    why: "An expired certificate takes a portal offline for most users.", fix: "Turn on automatic renewal and alert at 14 days." });
  add({ id: "tls-version", category: "transport", title: "TLS version", severity: "high", references: [REF.transmission],
    result: known(t && t.protocol ? ["TLSv1.2", "TLSv1.3"].includes(t.protocol) : null, `Negotiated ${t?.protocol}. Older versions were not tested.`, `Negotiated ${t?.protocol}.`),
    why: "Older protocol versions have known weaknesses.", fix: "Allow only TLS 1.2 and 1.3." });
  add({ id: "https-redirect", category: "transport", title: "Redirect from http to https", severity: "high", references: [REF.transmission],
    result: known(s.httpRedirectsToHttps, "http redirects to https.", "The http home page does not redirect to https."),
    why: "A visitor who types your address without https may otherwise send data unencrypted.", fix: "Redirect all http traffic to https at the load balancer or CDN." });

  // Headers. An error page's headers say little about the real app, so those stay unknown.
  const page = s.https && s.https.status < 400 ? s.https : null;
  const h = page?.headers ?? {};
  const blocked: [Status, string] = ["unknown", s.https ? `The home page answered ${s.https.status}, so its headers were not judged.` : "The https home page could not be read."];
  const head = (v: boolean, pass: string, fail: string): [Status, string] => (page ? known(v, pass, fail) : blocked);
  const maxAge = Number(/max-age\s*=\s*"?(\d+)/i.exec(h["strict-transport-security"] ?? "")?.[1] ?? 0);
  const csp = h["content-security-policy"];
  add({ id: "hsts", category: "headers", title: "Always-https instruction (HSTS)", severity: "medium", references: [REF.transmission],
    result: head(maxAge >= 15_552_000, `HSTS max-age is ${maxAge}.`, maxAge ? `HSTS max-age is only ${maxAge} seconds.` : "No Strict-Transport-Security header."),
    why: "Closes the gap where a first visit on hostile wifi can be downgraded.", fix: "Send Strict-Transport-Security: max-age=31536000 once every page works on https." });
  add({ id: "csp", category: "headers", title: "Content security policy", severity: "medium", references: [REF.malware],
    result: head(!!csp, "A policy is present. Its strength was not graded.", "No Content-Security-Policy header."),
    why: "Limits what an injected script can do on a page that shows health data.", fix: "Start with Content-Security-Policy-Report-Only, review what it reports, then enforce." });
  add({ id: "framing", category: "headers", title: "Framing protection", severity: "medium", references: [REF.access],
    result: head(!!h["x-frame-options"] || /frame-ancestors/i.test(csp ?? ""), "Framing is restricted.", "Neither frame-ancestors nor X-Frame-Options is set."),
    why: "Stops another site from placing your login page inside its own.", fix: "Add frame-ancestors 'none' to the policy, or list the partners that embed you." });
  add({ id: "nosniff", category: "headers", title: "Content type protection", severity: "low", references: [REF.malware],
    result: head(/nosniff/i.test(h["x-content-type-options"] ?? ""), "nosniff is set.", "X-Content-Type-Options is missing."),
    why: "Stops browsers treating an uploaded file as a script.", fix: "Send X-Content-Type-Options: nosniff." });
  const ref = (h["referrer-policy"] ?? "").toLowerCase();
  add({ id: "referrer", category: "privacy", title: "Page address privacy (Referrer-Policy)", severity: "low", references: [REF.disclosure],
    result: head(ref !== "" && !/unsafe-url|no-referrer-when-downgrade/.test(ref), `Referrer-Policy is ${ref}.`, ref ? `Referrer-Policy is ${ref}, which shares full addresses.` : "No Referrer-Policy header. Browser defaults apply."),
    why: "Addresses such as /conditions/diabetes can reveal health information to other sites.", fix: "Send Referrer-Policy: strict-origin-when-cross-origin or stricter." });
  const weak = (page?.cookies ?? []).filter((c) => !c.secure);
  add({ id: "cookies", category: "privacy", title: "Cookie protection", severity: "medium", references: [REF.access, REF.transmission],
    result: head(weak.length === 0, `${page?.cookies.length ?? 0} home page cookies, all marked Secure.`, `Not marked Secure: ${weak.map((c) => c.name).slice(0, 5).join(", ")}.`),
    why: "A session cookie sent in the clear can be reused by someone else.", fix: "Mark every cookie Secure, and session cookies HttpOnly and SameSite too." });
  const trackers = (page?.thirdPartyHosts ?? []).filter(isTracker);
  add({ id: "trackers", category: "privacy", title: "Common trackers on the home page", severity: "medium", references: [REF.disclosure],
    result: head(trackers.length === 0, "None from the built-in list. Trackers added later by scripts would not show here.", `Loads ${trackers.slice(0, 6).join(", ")}.${trackers.some((h) => h.endsWith("googletagmanager.com")) ? " A tag manager can add more trackers that this check cannot see. Open the site in a private window and look at what loads before you accept cookies." : ""}`),
    why: "Tracking tools on health pages have drawn regulator action and lawsuits, above all behind login and on condition or booking pages.", fix: "Remove trackers from login, booking and condition pages. Have counsel review any that stay." });
  const version = [h["server"], h["x-powered-by"]].filter((v) => v && /\d/.test(v));
  add({ id: "version-disclosure", category: "disclosure", title: "Software version exposure", severity: "low", references: [REF.risk],
    result: head(version.length === 0, "No version numbers in the server headers.", `Headers show ${version.join(", ").slice(0, 120)}.`),
    why: "Tells an attacker which known issues to try.", fix: "Remove version numbers from Server and X-Powered-By." });
  add({ id: "security-txt", category: "disclosure", title: "Security contact (security.txt)", severity: "low", references: [REF.incident],
    result: known(s.securityTxt, "security.txt is published.", "No /.well-known/security.txt."),
    why: "Gives a well-meaning finder a channel other than social media.", fix: "Publish security.txt with a monitored contact address (RFC 9116)." });

  // Email and DNS
  const { spf, dmarc, hasMx, caa } = s.dns;
  const mails = hasMx === true;
  const all = /(?:^|\s)([+?~-]?)all(?:\s|$)/i.exec(spf?.[0] ?? "");
  const spfOk = spf && spf.length === 1 && (/redirect=/i.test(spf[0]!) || (!!all && ["-", "~"].includes(all[1]!)));
  add({ id: "spf", category: "email", title: "Approved mail senders (SPF)", severity: mails ? "medium" : "low", references: [REF.malware],
    result: known(spf === null ? null : !!spfOk, "One SPF record that restricts senders.", !spf?.length ? "No SPF record." : spf.length > 1 ? `${spf.length} SPF records. Only one is allowed.` : "The SPF record does not restrict other senders."),
    why: "Helps mail services reject messages that pretend to come from you.", fix: mails ? "Publish one SPF record that lists your senders and ends in ~all or -all." : "This name receives no mail. Publish v=spf1 -all if it sends none either." });
  const policy = /(?:^|;)\s*p\s*=\s*(\w+)/i.exec(dmarc ?? "")?.[1]?.toLowerCase();
  const enforced = policy === "quarantine" || policy === "reject";
  add({ id: "dmarc", category: "email", title: "Spoofed mail protection (DMARC)", severity: mails ? "high" : "medium", references: [REF.malware],
    result: known(dmarc === undefined ? null : enforced, `DMARC policy is ${policy}.`, dmarc ? `DMARC policy is ${policy ?? "missing"}, which only monitors.` : "No DMARC record."),
    why: "Without enforcement, anyone can send convincing appointment, claim or payment emails in your name.", fix: "Publish DMARC with p=none and reporting, fix legitimate senders, then move to quarantine and reject." });
  add({ id: "caa", category: "dns", title: "Certificate issuer limits (CAA)", severity: "low", references: [REF.transmission],
    result: known(caa, "A CAA record is present.", "No CAA record."),
    why: "Limits which authorities may issue certificates for your name.", fix: "Add a CAA record that names the authority you use." });
  return out;
}

const WEIGHT: Record<Severity, number> = { high: 10, medium: 5, low: 2 };
export const MIN_COVERAGE = 0.7;

/** Weighted share of passed checks. Unknown checks lower coverage instead of the score, and low coverage means no score. */
export function score(findings: Finding[]): { score: number | null; coverage: number } {
  const sum = (f: Finding[]) => f.reduce((n, x) => n + WEIGHT[x.severity], 0);
  const read = findings.filter((f) => f.status !== "unknown");
  const coverage = findings.length ? sum(read) / sum(findings) : 0;
  return { coverage, score: coverage >= MIN_COVERAGE ? Math.round((100 * sum(read.filter((f) => f.status === "pass"))) / sum(read)) : null };
}
