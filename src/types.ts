export const DATA_CLASSES = ["provider", "patient_member", "payer"] as const;
export type DataClass = (typeof DATA_CLASSES)[number];

export const RELATIONSHIPS = ["own", "authorized", "public_research"] as const;
/** Research use is for the operator's own unnamed statistics. It is off unless switched on. */
export const allowedRelationships = (): Relationship[] => (process.env.CURBROUNDS_RESEARCH === "1" ? [...RELATIONSHIPS] : ["own", "authorized"]);
export type Relationship = (typeof RELATIONSHIPS)[number];

export type Severity = "high" | "medium" | "low";
export type Status = "pass" | "fail" | "unknown";

export interface Finding {
  id: string;
  category: "transport" | "headers" | "email" | "dns" | "privacy" | "disclosure";
  title: string;
  status: Status;
  severity: Severity;
  evidence: string;
  why: string;
  fix: string;
  /** Rule sections a reviewer may want to read next to this finding. Not a compliance verdict. */
  references: string[];
}

export interface DnsSignals {
  /** false when even name server records are hidden, so "no record" cannot be believed. */
  reliable: boolean;
  /** null means the lookup failed, which is different from "no record". */
  hasMx: boolean | null;
  spf: string[] | null;
  dmarc: string | null | undefined; // undefined = lookup failed, null = no record
  caa: boolean | null;
}

export interface TlsSignals {
  protocol: string | null;
  trusted: boolean;
  trustError: string | null;
  issuer: string | null;
  /** Trusted only through a certificate installed on this machine: a network filter, or a private authority. */
  localTrustOnly: boolean;
  daysToExpiry: number | null;
}

export interface CookieSignal { name: string; secure: boolean; httpOnly: boolean; sameSite: boolean }

export interface HttpSignals {
  status: number;
  finalHost: string;
  headers: Record<string, string>;
  cookies: CookieSignal[];
  thirdPartyHosts: string[];
}

export interface Signals {
  dns: DnsSignals;
  tls: TlsSignals | null;
  https: HttpSignals | null;
  httpRedirectsToHttps: boolean | null;
  securityTxt: boolean | null;
  notes: string[];
}

export interface Assessment {
  id: string;
  domain: string;
  relationship: Relationship;
  dataClasses: DataClass[];
  assessedAt: string;
  score: number | null;
  coverage: number;
  findings: Finding[];
  notes: string[];
}
