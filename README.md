# header-audit

A command-line tool that checks a website's HTTP security headers and cookie flags, explains each problem in plain language, and gives the site a grade from A to F.

Written in TypeScript with no runtime dependencies (it uses Node's built-in `fetch`).

> Only scan sites you own or have permission to test.

## What it checks

| Check | Why it matters | Points |
| --- | --- | --- |
| HTTPS and `Strict-Transport-Security` | Stops downgrade to HTTP and SSL-stripping attacks | 20 |
| `Content-Security-Policy` | Limits where scripts load from; flags `unsafe-inline`, `unsafe-eval` and wildcards | 25 |
| `X-Content-Type-Options: nosniff` | Stops browsers guessing file types | 10 |
| `X-Frame-Options` or CSP `frame-ancestors` | Protects against clickjacking | 10 |
| `Referrer-Policy` | Avoids leaking full URLs to other sites | 5 |
| `Permissions-Policy` | Restricts camera, microphone, location and other browser features | 5 |
| Version disclosure (`Server`, `X-Powered-By`) | Version numbers help attackers look up known bugs | 5 |
| Cookie flags (`Secure`, `HttpOnly`, `SameSite`) | Protects session cookies from theft and CSRF | up to 15 |

The score starts at 100 and loses points per problem. 90+ is A, 80+ B, 70+ C, 60+ D, otherwise F.

## Example output

```
$ header-audit http://localhost:3000
http://localhost:3000/  (HTTP 200)
Grade: F   Score: 20/100

[FAIL] Content-Security-Policy  (-25)
       Header missing. Nothing limits where scripts can load from, which makes XSS easier to exploit.
       Fix: Start with: Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'self'
[WARN] Version disclosure  (-5)
       Reveals software details that help attackers find known bugs (Server: Apache/2.4.1).
       Fix: Remove X-Powered-By and version numbers from the Server header.
...
```

## How to run

```bash
npm install
npm run audit -- example.com              # https:// is added if you leave it out
npm run audit -- example.com other.com --json
npm run audit -- example.com --min-grade B   # exits with code 2 if the grade is below B
```

Or build it and use it as a command:

```bash
npm run build
npm link
header-audit example.com
```

`--min-grade` makes it usable in a CI pipeline to stop a deploy that removes a security header.

Run the tests:

```bash
npm test
```

The tests cover each check on its own and also run the tool against a small local HTTP server.

## Tech stack

TypeScript, Node.js 20+ (built-in `fetch`), Vitest.

## Project structure

```
src/checks.ts   one pure function per check, plus scoring
src/audit.ts    fetches a URL and runs the checks
src/format.ts   terminal output
src/cli.ts      argument parsing and exit codes
```

## Screenshots

_Add a screenshot of a terminal run here._

## Possible next steps

- Check TLS version and certificate expiry
- Follow and report each redirect in the chain
- HTML report output

## License

MIT
