#!/usr/bin/env node
import { auditUrl } from "./audit.js";
import { formatReport } from "./format.js";

const USAGE = `Usage: header-audit <url> [more urls...] [--json] [--min-grade A|B|C|D]

Checks HTTP security headers and cookie flags and grades each site.
  --json            print machine-readable JSON
  --min-grade X     exit with code 2 if any site grades below X (useful in CI)

Only scan sites you own or have permission to test.`;

async function main(argv: string[]) {
  const args = argv.slice(2);
  if (args.length === 0 || args.includes("-h") || args.includes("--help")) {
    console.log(USAGE);
    return 0;
  }
  const json = args.includes("--json");
  const minIdx = args.indexOf("--min-grade");
  const minGrade = minIdx >= 0 ? args[minIdx + 1]?.toUpperCase() : undefined;
  if (minGrade !== undefined && !"ABCD".includes(minGrade)) {
    console.error("--min-grade must be A, B, C or D");
    return 1;
  }
  const urls = args.filter((a, i) => !a.startsWith("--") && !(minIdx >= 0 && i === minIdx + 1));

  const order = "ABCDF";
  let exitCode = 0;
  const reports = [];
  for (const url of urls) {
    try {
      const report = await auditUrl(url);
      reports.push(report);
      if (minGrade && order.indexOf(report.grade) > order.indexOf(minGrade)) exitCode = 2;
      if (!json) console.log(formatReport(report) + "\n");
    } catch (err) {
      exitCode = 1;
      const message = (err as Error).message;
      if (json) reports.push({ url, error: message });
      else console.error(`${url}: could not fetch (${message})\n`);
    }
  }
  if (json) console.log(JSON.stringify(reports, null, 2));
  return exitCode;
}

main(process.argv).then((code) => process.exit(code));
