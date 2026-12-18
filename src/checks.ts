export type Status = "pass" | "warn" | "fail";

export interface Finding {
  id: string;
  title: string;
  status: Status;
  /** Points lost for this finding (0 when it passes). */
  penalty: number;
  detail: string;
  fix?: string;
}

export interface Report {
  url: string;
  statusCode: number;
  score: number;
  grade: string;
  findings: Finding[];
}

const HALF_YEAR = 15_552_000; // seconds

function finding(id: string, title: string, status: Status, penalty: number, detail: string, fix?: string): Finding {
  return { id, title, status, penalty: status === "pass" ? 0 : penalty, detail, fix };
}

export function checkHsts(value: string | null, isHttps: boolean): Finding {
  const title = "Strict-Transport-Security";
  if (!isHttps) {
    return finding("hsts", title, "fail", 20, "Site was fetched over plain HTTP, so traffic can be read or changed in transit.", "Serve the site over HTTPS and redirect HTTP to HTTPS.");
  }
  if (!value) {
    return finding("hsts", title, "fail", 20, "Header missing. Browsers may connect over HTTP first, which allows downgrade attacks.", "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains");
  }
  const maxAge = Number(/max-age=(\d+)/i.exec(value)?.[1] ?? 0);
  if (maxAge < HALF_YEAR) {
    return finding("hsts", title, "warn", 10, `max-age is ${maxAge}s, below the recommended 6 months (${HALF_YEAR}s).`, "Raise max-age to at least 31536000.");
  }
  if (!/includesubdomains/i.test(value)) {
    return finding("hsts", title, "warn", 5, "max-age is fine but includeSubDomains is missing.", "Add includeSubDomains if all subdomains support HTTPS.");
  }
  return finding("hsts", title, "pass", 0, `Present (max-age=${maxAge}, includeSubDomains).`);
}

/** Parses "default-src 'self'; script-src a b" into { "default-src": ["'self'"], ... }. */
export function parseCsp(value: string): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const part of value.split(";")) {
    const [name, ...sources] = part.trim().split(/\s+/);
    if (name) out[name.toLowerCase()] = sources;
  }
  return out;
}

export function checkCsp(value: string | null): Finding {
  const title = "Content-Security-Policy";
  if (!value) {
    return finding("csp", title, "fail", 25, "Header missing. Nothing limits where scripts can load from, which makes XSS easier to exploit.", "Start with: Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'self'");
  }
  const csp = parseCsp(value);
  const scriptSrc = csp["script-src"] ?? csp["default-src"];
  if (!scriptSrc) {
    return finding("csp", title, "warn", 15, "No script-src or default-src directive, so scripts are not restricted.", "Add default-src 'self' or a script-src directive.");
  }
  const problems: string[] = [];
  if (scriptSrc.includes("'unsafe-inline'") && !scriptSrc.some((s) => s.startsWith("'nonce-") || s.startsWith("'sha"))) {
    problems.push("'unsafe-inline' allows inline scripts");
  }
  if (scriptSrc.includes("'unsafe-eval'")) problems.push("'unsafe-eval' allows eval()");
  if (scriptSrc.includes("*") || scriptSrc.includes("https:") || scriptSrc.includes("http:")) {
    problems.push("wildcard sources allow scripts from any host");
  }
  if (problems.length) {
    return finding("csp", title, "warn", 10, `Present but weak: ${problems.join("; ")}.`, "Remove unsafe sources and use nonces or hashes for inline scripts.");
  }
  return finding("csp", title, "pass", 0, "Present and restricts script sources.");
}

export function checkContentTypeOptions(value: string | null): Finding {
  return value?.trim().toLowerCase() === "nosniff"
    ? finding("xcto", "X-Content-Type-Options", "pass", 0, "Set to nosniff.")
    : finding("xcto", "X-Content-Type-Options", "fail", 10, "Not set to nosniff, so browsers may guess file types (MIME sniffing).", "Add: X-Content-Type-Options: nosniff");
}

export function checkFraming(xfo: string | null, cspValue: string | null): Finding {
  const title = "Clickjacking protection";
  const ancestors = cspValue ? parseCsp(cspValue)["frame-ancestors"] : undefined;
  if (ancestors && !ancestors.includes("*")) {
    return finding("framing", title, "pass", 0, `CSP frame-ancestors: ${ancestors.join(" ")}.`);
  }
  const v = xfo?.trim().toUpperCase();
  if (v === "DENY" || v === "SAMEORIGIN") {
    return finding("framing", title, "pass", 0, `X-Frame-Options: ${v}.`);
  }
  return finding("framing", title, "fail", 10, "Neither X-Frame-Options nor CSP frame-ancestors is set, so other sites can embed this page in a frame.", "Add: X-Frame-Options: DENY (or CSP frame-ancestors 'self').");
}

export function checkReferrerPolicy(value: string | null): Finding {
  const safe = ["no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin", "no-referrer-when-downgrade"];
  // The header may list fallbacks; the last value the browser understands wins.
  const last = value?.split(",").map((s) => s.trim().toLowerCase()).pop();
  if (!last) return finding("referrer", "Referrer-Policy", "warn", 5, "Not set. Browsers default to strict-origin-when-cross-origin, but setting it explicitly is better.", "Add: Referrer-Policy: strict-origin-when-cross-origin");
  if (last === "unsafe-url") {
    return finding("referrer", "Referrer-Policy", "fail", 5, `"${last}" sends full URLs, including paths and query strings, to other sites.`, "Use strict-origin-when-cross-origin.");
  }
  return safe.includes(last) || last === "origin" || last === "origin-when-cross-origin"
    ? finding("referrer", "Referrer-Policy", "pass", 0, `Set to ${last}.`)
    : finding("referrer", "Referrer-Policy", "warn", 5, `Unrecognized value "${last}".`, "Use strict-origin-when-cross-origin.");
}

export function checkPermissionsPolicy(value: string | null): Finding {
  return value
    ? finding("permissions", "Permissions-Policy", "pass", 0, "Present.")
    : finding("permissions", "Permissions-Policy", "warn", 5, "Not set. Browser features like camera and geolocation are not explicitly restricted.", "Add e.g.: Permissions-Policy: camera=(), microphone=(), geolocation=()");
}

export function checkDisclosure(server: string | null, poweredBy: string | null): Finding {
  const leaks: string[] = [];
  if (server && /\d/.test(server)) leaks.push(`Server: ${server}`);
  if (poweredBy) leaks.push(`X-Powered-By: ${poweredBy}`);
  return leaks.length
    ? finding("disclosure", "Version disclosure", "warn", 5, `Reveals software details that help attackers find known bugs (${leaks.join(", ")}).`, "Remove X-Powered-By and version numbers from the Server header.")
    : finding("disclosure", "Version disclosure", "pass", 0, "No software versions revealed.");
}

export function checkCookies(setCookies: string[], isHttps: boolean): Finding {
  if (setCookies.length === 0) return finding("cookies", "Cookie flags", "pass", 0, "No cookies set on this response.");
  const issues: string[] = [];
  for (const c of setCookies) {
    const name = c.split("=")[0].trim();
    const attrs = c.toLowerCase();
    const missing: string[] = [];
    if (isHttps && !/;\s*secure/.test(attrs)) missing.push("Secure");
    if (!/;\s*httponly/.test(attrs)) missing.push("HttpOnly");
    if (!/;\s*samesite=/.test(attrs)) missing.push("SameSite");
    if (missing.length) issues.push(`${name} (missing ${missing.join(", ")})`);
  }
  return issues.length
    ? finding("cookies", "Cookie flags", "warn", Math.min(15, 5 * issues.length), `Cookies without protective flags: ${issues.join("; ")}.`, "Set cookies with Secure; HttpOnly; SameSite=Lax (or Strict).")
    : finding("cookies", "Cookie flags", "pass", 0, `${setCookies.length} cookie(s), all with Secure, HttpOnly and SameSite.`);
}

export function gradeFor(score: number): string {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 60) return "D";
  return "F";
}

export function analyze(url: string, statusCode: number, headers: Headers): Report {
  const isHttps = new URL(url).protocol === "https:";
  const csp = headers.get("content-security-policy");
  const findings = [
    checkHsts(headers.get("strict-transport-security"), isHttps),
    checkCsp(csp),
    checkContentTypeOptions(headers.get("x-content-type-options")),
    checkFraming(headers.get("x-frame-options"), csp),
    checkReferrerPolicy(headers.get("referrer-policy")),
    checkPermissionsPolicy(headers.get("permissions-policy")),
    checkDisclosure(headers.get("server"), headers.get("x-powered-by")),
    checkCookies(headers.getSetCookie(), isHttps),
  ];
  const score = Math.max(0, 100 - findings.reduce((sum, f) => sum + f.penalty, 0));
  return { url, statusCode, score, grade: gradeFor(score), findings };
}
