import { parseArgs } from "node:util";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { renderReport } from "./analyze/report.js";
import { GuardError } from "./guard/target.js";
import { serveHttp } from "./http.js";
import { buildServer } from "./server.js";
import { Service } from "./service.js";
import type { DataClass } from "./types.js";

const HELP = `CurbRounds: what your healthcare app shows any visitor, and what to fix first.

  curbrounds check <domain> --own --data patient     Print a report
  curbrounds                                         Run as a local MCP server for an AI assistant
  curbrounds serve                                   Run as an MCP server over HTTP

Options for check
  --data <list>    patient, provider, payer. Separate several with commas.
  --own            You own this domain, or
  --authorized     the owner has given you permission.
  --json           Print the raw result instead of the report.

It reads public signals only. It is not a penetration test or a HIPAA certification.`;

const DATA: Record<string, DataClass> = { patient: "patient_member", member: "patient_member", patient_member: "patient_member", provider: "provider", payer: "payer" };

async function check(args: string[]): Promise<void> {
  const { values: v, positionals } = parseArgs({ args, allowPositionals: true, options: { data: { type: "string" }, own: { type: "boolean" }, authorized: { type: "boolean" }, json: { type: "boolean" } } });
  if (positionals.length !== 1) throw new Error("Give one domain, for example: curbrounds check app.mystartup.com --own --data patient");
  if (!v.own && !v.authorized) throw new Error("Add --own if this is your domain, or --authorized if its owner gave you permission.");
  if (!v.data) throw new Error("Add --data with what the app handles: patient, provider or payer.");
  const classes = v.data.split(",").map((d) => {
    const c = Object.hasOwn(DATA, d.trim().toLowerCase()) ? DATA[d.trim().toLowerCase()] : undefined;
    if (!c) throw new Error(`"${d.trim()}" is not a data type. Use patient, provider or payer.`);
    return c;
  });
  const { assessment } = await new Service().assess(positionals[0]!, classes, v.own ? "own" : "authorized");
  console.log(v.json ? JSON.stringify(assessment, null, 2) : renderReport(assessment));
}

const [command, ...rest] = process.argv.slice(2);
try {
  if (!command) {
    if (process.stdin.isTTY) console.log(HELP);
    else await buildServer(new Service()).connect(new StdioServerTransport());
  } else if (command === "check") await check(rest);
  else if (command === "serve") serveHttp();
  else if (["help", "--help", "-h"].includes(command)) console.log(HELP);
  else throw new Error(`Unknown command "${command}". Try: curbrounds help`);
} catch (e) {
  const expected = e instanceof GuardError || command !== undefined;
  console.error(expected ? (e as Error).message : e);
  process.exitCode = 1;
}
