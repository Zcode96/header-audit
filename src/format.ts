import type { Report } from "./checks.js";

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const paint = (code: number, s: string) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : s);
const icon = { pass: paint(32, "PASS"), warn: paint(33, "WARN"), fail: paint(31, "FAIL") };

export function formatReport(r: Report): string {
  const lines = [
    `${r.url}  (HTTP ${r.statusCode})`,
    `Grade: ${r.grade}   Score: ${r.score}/100`,
    "",
  ];
  for (const f of r.findings) {
    lines.push(`[${icon[f.status]}] ${f.title}${f.penalty ? `  (-${f.penalty})` : ""}`);
    lines.push(`       ${f.detail}`);
    if (f.fix && f.status !== "pass") lines.push(`       Fix: ${f.fix}`);
  }
  return lines.join("\n");
}
