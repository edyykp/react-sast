# react-sast

Static Application Security Testing (SAST) study on a React + Express application. The repository seeds known
weaknesses (a ground-truth catalog), scans them with nine open-source tools, normalizes and triages the results,
fixes everything, re-scans, and automates it all in GitHub Actions with a security gate.

> ⚠️ **The vulnerable state is for education only.** Tag [`baseline-v2`](../../tree/baseline-v2) contains 28
> deliberate vulnerabilities and fake credentials. The default branch contains the remediated code.
> Tag `baseline-v1` is the smaller stage 1 baseline (5 tools, 23 vulnerabilities).

## Where to start

| Document | Content |
|---|---|
| [docs/final-report.md](docs/final-report.md) | Method, baseline results, remediation, before/after, tool evaluation, conclusions |
| [docs/remediation-results.md](docs/remediation-results.md) | Generated before/after comparison (findings, per vulnerability, images, ZAP, SonarQube) |
| [docs/baseline-findings.md](docs/baseline-findings.md) | Generated baseline report with the coverage matrix (vulnerable state) |
| [docs/architecture.md](docs/architecture.md) | Pipeline diagram, data flow, design decisions |
| [docs/vulnerability-catalog.md](docs/vulnerability-catalog.md) | The 28 seeded vulnerabilities and 6 decoys with their fixes |
| [docs/secret-rotation.md](docs/secret-rotation.md) | Why seeded secrets still show up in history |

## What is in here

| Path | Purpose |
|---|---|
| [apps/client](apps/client) | React 19 + Vite + TypeScript UI, nginx image with security headers |
| [apps/server](apps/server) | Express 4 + TypeScript API (Helmet, rate limiting), multi-stage non-root image |
| [ground-truth/vulns.yaml](ground-truth/vulns.yaml) | Catalog of 28 seeded vulnerabilities (`VULN-XX`) and 6 safe decoys (`SAFE-XX`), each with its fix |
| [tools/report](tools/report) | CLI that normalizes SARIF/JSON, matches findings to the ground truth, computes metrics, runs the gate and the before/after comparison |
| [triage/triage.yaml](triage/triage.yaml) | Manual verdicts (`tp`, `fp`, `accepted`) for findings outside the ground truth |
| [reports/snapshots](reports/snapshots) | `baseline` (vulnerable), `after` (remediated), `current` (what the gate compares against) |
| [.semgrep](.semgrep), [eslint.config.mjs](eslint.config.mjs), [.gitleaks.toml](.gitleaks.toml) | Scanner configuration |
| [scripts](scripts) | `dast.sh` (OWASP ZAP baseline against the images), `sonar.sh` (local SonarQube) |
| [.github/workflows/security.yml](.github/workflows/security.yml) | CI pipeline |

Each seeded location carries a `// VULN-XX` comment on the line above it in the vulnerable state, and
`// FIXED VULN-XX` after remediation (`SAFE-XX` for decoys).

## Quick start

Requires Node 24 (`.nvmrc`).

```bash
npm install
npm run dev          # API on :3001, client on :5173
npm run typecheck
npm test             # client, server (attacks the running app) and report tool tests
```

Containers (build context is the repository root):

```bash
docker build -f apps/server/Dockerfile -t react-sast-server .
docker build -f apps/client/Dockerfile -t react-sast-client .
docker run -e JWT_SECRET="$(openssl rand -hex 32)" -p 3001:3001 react-sast-server
```

Server configuration is read from the environment, see [apps/server/.env.example](apps/server/.env.example).

## Running the scans locally

Install the scanners once (macOS):

```bash
brew install gitleaks hadolint trivy osv-scanner jq
pip3 install --user semgrep     # or: brew install semgrep
```

```bash
npm run scan:all     # semgrep, eslint, gitleaks, npm audit, osv-scanner, hadolint, trivy config -> reports/
npm run report       # normalize -> classify -> metrics -> docs/*.md -> gate
npm run sbom         # CycloneDX SBOM (reports/sbom.cdx.json)
npm run licenses     # license allowlist check (fails on a disallowed license)
```

CodeQL runs in CI only. Individual scans: `scan:semgrep`, `scan:eslint`, `scan:secrets`, `scan:deps`, `scan:osv`,
`scan:hadolint`, `scan:trivy`.

Dynamic and platform scans (need Docker):

```bash
./scripts/dast.sh react-sast-server react-sast-client                       # OWASP ZAP baseline -> reports/zap-*.json
SONAR_PASSWORD='choose-a-local-password' ./scripts/sonar.sh . my-key reports/sonar.json   # SonarQube CE
```

Useful environment variables for `npm run report`:

| Variable | Meaning |
|---|---|
| `REQUIRED_TOOLS` | Comma-separated tools whose output must exist (CI sets all eight) |
| `GATE_MODE` | `warn` (default, never fails) or `enforce` (exit 1 on blocking findings) |
| `GATE_BASELINE` | Path to a baseline `findings.json`; only findings *not* in it can block |
| `REPORTS_DIR` | Where scan outputs are read from (default `reports`) |

Other report commands: `tsx tools/report/src/cli.ts snapshot <name>`, `compare <before> <after>`, `triage-check`.

## Results

Baseline (vulnerable state): all 28 seeded vulnerabilities found by at least one of the nine result sets, 63
High/Critical findings. After remediation: 0 High/Critical, 30 findings left and every one triaged. Container images
went from 600 and 76 HIGH/CRITICAL CVEs to 3 and 9. Details, per-tool precision and recall and the tool evaluation are in
[docs/final-report.md](docs/final-report.md).

## CI/CD

`security.yml` runs on every push to `main`, every pull request and on demand. Scans run in parallel (Gitleaks on the
full history, Semgrep, ESLint, CodeQL, npm audit, OSV-Scanner, Hadolint + Trivy config); a container job builds both
images, scans them with Trivy and runs the ZAP baseline against the running containers; a supply-chain job produces the
SBOM and checks licenses; a tests job runs typecheck and tests. SARIF is published to the GitHub **Security** tab (one
category per tool), then the `gate` job normalizes everything and applies the security gate. On pull requests the gate
compares against the snapshot on the base branch and fails on new High/Critical findings. See
[docs/architecture.md](docs/architecture.md).

## Repository settings that the pipeline relies on

1. The repository must be **public** (Code Scanning / SARIF upload is free only for public repos).
2. Enable Code scanning. Dependabot alerts are useful next to `npm audit` and OSV-Scanner; Dependabot security
   updates should only be enabled after the remediation is merged (on the vulnerable baseline the old versions are
   intentional).
3. Protect `main` and require the `Report and security gate` check.
4. After merging a remediation, refresh the gate baseline from the CI artifacts so `main` becomes the new reference:
   download `security-report`, `trivy-image` and `zap`, then run
   `REPORTS_DIR=<dir> npx tsx tools/report/src/cli.ts snapshot current`.
