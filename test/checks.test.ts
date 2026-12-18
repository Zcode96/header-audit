import { describe, expect, it } from "vitest";
import {
  analyze, checkCookies, checkCsp, checkDisclosure, checkFraming, checkHsts, checkReferrerPolicy, gradeFor, parseCsp,
} from "../src/checks";

describe("HSTS", () => {
  it("fails on plain HTTP and when missing", () => {
    expect(checkHsts(null, false).status).toBe("fail");
    expect(checkHsts(null, true).status).toBe("fail");
  });
  it("warns on a short max-age or missing includeSubDomains", () => {
    expect(checkHsts("max-age=300", true).status).toBe("warn");
    expect(checkHsts("max-age=31536000", true).status).toBe("warn");
  });
  it("passes a strong policy", () => {
    expect(checkHsts("max-age=31536000; includeSubDomains; preload", true).status).toBe("pass");
  });
});

describe("CSP", () => {
  it("parses directives", () => {
    expect(parseCsp("default-src 'self'; img-src * data:")).toEqual({
      "default-src": ["'self'"],
      "img-src": ["*", "data:"],
    });
  });
  it("flags unsafe sources", () => {
    const f = checkCsp("script-src 'self' 'unsafe-inline' 'unsafe-eval'");
    expect(f.status).toBe("warn");
    expect(f.detail).toContain("unsafe-eval");
  });
  it("allows 'unsafe-inline' when a nonce is present (browsers then ignore it)", () => {
    expect(checkCsp("script-src 'nonce-abc' 'unsafe-inline'").status).toBe("pass");
  });
  it("passes a strict policy and fails when missing", () => {
    expect(checkCsp("default-src 'self'").status).toBe("pass");
    expect(checkCsp(null).status).toBe("fail");
  });
});

describe("other checks", () => {
  it("accepts either X-Frame-Options or frame-ancestors", () => {
    expect(checkFraming("DENY", null).status).toBe("pass");
    expect(checkFraming(null, "frame-ancestors 'none'").status).toBe("pass");
    expect(checkFraming(null, "default-src 'self'").status).toBe("fail");
  });
  it("uses the last Referrer-Policy value", () => {
    expect(checkReferrerPolicy("no-referrer, unsafe-url").status).toBe("fail");
    expect(checkReferrerPolicy("unsafe-url, strict-origin-when-cross-origin").status).toBe("pass");
  });
  it("flags version numbers but not a bare server name", () => {
    expect(checkDisclosure("nginx", null).status).toBe("pass");
    expect(checkDisclosure("Apache/2.4.41 (Ubuntu)", null).status).toBe("warn");
    expect(checkDisclosure(null, "Express").status).toBe("warn");
  });
  it("checks cookie flags", () => {
    expect(checkCookies(["sid=1; Path=/; Secure; HttpOnly; SameSite=Lax"], true).status).toBe("pass");
    const f = checkCookies(["sid=1; Path=/"], true);
    expect(f.status).toBe("warn");
    expect(f.detail).toContain("Secure, HttpOnly, SameSite");
  });
});

describe("grading", () => {
  it("maps scores to grades", () => {
    expect([95, 85, 75, 65, 10].map(gradeFor)).toEqual(["A", "B", "C", "D", "F"]);
  });
  it("gives a well-configured site an A and a bare one an F", () => {
    const good = new Headers({
      "strict-transport-security": "max-age=63072000; includeSubDomains",
      "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
      "x-content-type-options": "nosniff",
      "referrer-policy": "strict-origin-when-cross-origin",
      "permissions-policy": "camera=()",
    });
    expect(analyze("https://example.test", 200, good)).toMatchObject({ score: 100, grade: "A" });
    expect(analyze("http://example.test", 200, new Headers()).grade).toBe("F");
  });
});
