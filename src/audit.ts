import { analyze, type Report } from "./checks.js";

export async function auditUrl(target: string, timeoutMs = 10_000): Promise<Report> {
  const url = /^https?:\/\//i.test(target) ? target : `https://${target}`;
  const res = await fetch(url, {
    method: "GET",
    redirect: "follow",
    signal: AbortSignal.timeout(timeoutMs),
    headers: { "User-Agent": "header-audit/1.0" },
  });
  // Only the headers matter; don't download the whole page.
  await res.body?.cancel();
  return analyze(res.url || url, res.status, res.headers);
}
