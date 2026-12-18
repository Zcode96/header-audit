import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { auditUrl } from "../src/audit";

let server: Server;
let base: string;

beforeAll(async () => {
  server = createServer((req, res) => {
    if (req.url === "/hardened") {
      res.setHeader("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'");
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader("Referrer-Policy", "no-referrer");
      res.setHeader("Permissions-Policy", "geolocation=()");
      res.setHeader("Set-Cookie", ["a=1; HttpOnly; SameSite=Strict"]);
    } else {
      res.setHeader("X-Powered-By", "Express");
      res.setHeader("Set-Cookie", ["session=abc", "theme=dark"]);
    }
    res.end("hello");
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(() => server.close());

describe("auditUrl against a local server", () => {
  it("finds the problems on an unprotected page", async () => {
    const r = await auditUrl(`${base}/plain`);
    expect(r.statusCode).toBe(200);
    expect(r.grade).toBe("F");
    const byId = Object.fromEntries(r.findings.map((f) => [f.id, f.status]));
    expect(byId).toMatchObject({ csp: "fail", xcto: "fail", framing: "fail", disclosure: "warn", cookies: "warn" });
  });

  it("scores a hardened page higher (it only loses HSTS because the test server is HTTP)", async () => {
    const r = await auditUrl(`${base}/hardened`);
    expect(r.findings.filter((f) => f.status !== "pass").map((f) => f.id)).toEqual(["hsts"]);
    expect(r.score).toBe(80);
  });
});
