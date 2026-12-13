# react-sast

Static Application Security Testing (SAST) study on an **intentionally vulnerable** React + Express application.
The repository seeds known weaknesses (with a ground-truth catalog), scans them with several open-source tools,
normalizes and triages the results, and automates everything in GitHub Actions with a security gate.

> ⚠️ **Do not deploy this code.** It contains deliberate vulnerabilities and fake credentials for educational purposes.

## What is in here

| Path | Purpose |
|---|---|
| [apps/client](apps/client) | React 19 + Vite + TypeScript UI with 10 seeded client-side vulnerabilities |
| [apps/server](apps/server) | Express 4 + TypeScript API with 10 seeded server-side vulnerabilities |
| [ground-truth/vulns.yaml](ground-truth/vulns.yaml) | Catalog of 23 seeded vulnerabilities (`VULN-XX`) and 6 safe decoys (`SAFE-XX`) |
| [tools/report](tools/report) | CLI that normalizes SARIF/JSON, matches findings to the ground truth, computes metrics, and runs the gate |
| [triage/triage.yaml](triage/triage.yaml) | Manual verdicts for findings outside the ground truth |
| [.semgrep](.semgrep), [eslint.config.mjs](eslint.config.mjs), [.gitleaks.toml](.gitleaks.toml) | Scanner configuration |
| [.github/workflows/security.yml](.github/workflows/security.yml) | CI pipeline |
| [docs](docs) | Architecture, generated vulnerability catalog and generated findings report |

Each seeded location carries a `// VULN-XX` or `// SAFE-XX` comment on the line above it.

## Quick start

Requires Node 24 (`.nvmrc`).

```bash
npm install
npm run dev          # API on :3001, client on :5173
npm run typecheck
npm test             # unit tests of the report tool
```

## Running the scans locally

Install the scanners once (macOS):

```bash
brew install gitleaks
pip3 install --user semgrep     # or: brew install semgrep
```

```bash
npm run scan:all     # semgrep + eslint + gitleaks + npm audit -> reports/*.sarif|json
npm run report       # normalize -> classify -> metrics -> docs/*.md -> gate
```

Individual scans: `scan:semgrep`, `scan:eslint`, `scan:secrets`, `scan:deps`.

Useful environment variables for `npm run report`:

| Variable | Meaning |
|---|---|
| `REQUIRED_TOOLS` | Comma-separated tools whose output must exist (CI sets all four) |
| `GATE_MODE` | `warn` (default, never fails) or `enforce` (exit 1 on blocking findings) |
| `GATE_BASELINE` | Path to a baseline `findings.json`; only findings *not* in it can block |

## Results (baseline)

Generated into [docs/midterm-findings.md](docs/midterm-findings.md): per-tool counts, precision, recall,
a coverage matrix over all seeded vulnerabilities, the false positives on safe decoys, and triage notes.
The committed baseline snapshot lives in [reports/snapshots/baseline](reports/snapshots/baseline).

## CI/CD

`security.yml` runs on every push to `main` and every pull request:
Gitleaks (full history), Semgrep, ESLint security rules and `npm audit` run in parallel, SARIF is published to the
GitHub **Security** tab (one category per tool), then the `gate` job normalizes everything and applies the security gate.
See [docs/architecture.md](docs/architecture.md).

## Publishing checklist (manual, one-time)

1. Push `main` and make the repository **public** (Code Scanning / SARIF upload is free only for public repos).
2. Settings, Code security: enable Code scanning; leave Dependabot *version* updates off (the pinned vulnerable
   dependencies are intentional).
3. Settings, Branches: protect `main` and require the `Report and security gate` check.
4. Open a demo PR that adds a new vulnerability (for example an `eval` of user input) to see the gate block it.

## Roadmap

Implemented now: seeded app, ground truth, four scanners, report tool, CI with SARIF + gate.
Planned for the final stage: remediation branch and re-scan, CodeQL, OSV-Scanner, CycloneDX SBOM and license check,
Dockerfile scanning (Hadolint/Trivy), optional OWASP ZAP baseline and SonarQube, final report.
