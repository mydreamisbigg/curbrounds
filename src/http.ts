import { createHash, timingSafeEqual } from "node:crypto";
import { createMcpExpressApp } from "@modelcontextprotocol/sdk/server/express.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { buildServer } from "./server.js";
import { Service } from "./service.js";

export function serveHttp(): void {
  const token = process.env.CURBROUNDS_HTTP_TOKEN ?? "";
  const host = process.env.HOST ?? "127.0.0.1";
  const port = Number(process.env.PORT ?? 8787);
  const allowedHosts = process.env.ALLOWED_HOSTS?.split(",").map((s) => s.trim()).filter(Boolean);
  const loopback = ["127.0.0.1", "localhost", "::1"].includes(host);

  if (token.length < 32) { console.error("Set CURBROUNDS_HTTP_TOKEN to a random value of at least 32 characters."); process.exit(1); }
  if (!loopback && !allowedHosts?.length) { console.error("Set ALLOWED_HOSTS to your public hostname when HOST is not local."); process.exit(1); }

  const sha = (s: string) => createHash("sha256").update(s).digest();
  const expected = sha(`Bearer ${token}`);
  const service = new Service();
  const app = createMcpExpressApp({ host, ...(allowedHosts?.length ? { allowedHosts } : {}) });

  app.get("/healthz", (_req, res) => { res.json({ ok: true }); });
  app.use("/mcp", (req, res, next) => {
    if (timingSafeEqual(sha(req.headers.authorization ?? ""), expected)) return next();
    res.status(401).set("WWW-Authenticate", "Bearer").json({ jsonrpc: "2.0", error: { code: -32001, message: "Unauthorized" }, id: null });
  });
  app.post("/mcp", async (req, res) => {
    const server = buildServer(service);
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    res.on("close", () => { void transport.close(); void server.close(); });
    try {
      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (e) {
      console.error(e);
      if (!res.headersSent) res.status(500).json({ jsonrpc: "2.0", error: { code: -32603, message: "Internal error" }, id: null });
    }
  });
  app.all("/mcp", (_req, res) => { res.status(405).set("Allow", "POST").end(); });
  app.listen(port, host, () => console.error(`curbrounds listening on http://${host}:${port}/mcp`));
}
