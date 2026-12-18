# Final report: SAST study on a seeded React + Express application

Project: *Static Application Security Testing (SAST) for vulnerability identification* (Security course, stage 2).
Everything below is reproducible from this repository; numbers come from the committed snapshots in
`reports/snapshots/` and the CI runs of pull request #1.

## 1. Summary

| | Result |
|---|---|
| Target | Own React 19 + Express 4 monorepo with **28 intentionally seeded vulnerabilities** and **6 safe decoys** (ground truth) |
| Tools | 9 result sets from 9 open-source tools (Semgrep registry + custom rules, CodeQL, ESLint security plugins, Gitleaks, npm audit, OSV-Scanner, Hadolint, Trivy) + CycloneDX SBOM, license check, Trivy image scan, OWASP ZAP, SonarQube CE |
| Baseline | 137 findings across the tools; 63 High/Critical; **all 28 seeded vulnerabilities found by at least one tool** |
| Remediation | All 28 fixed in one PR; 30 findings remain, **0 High/Critical**, every one triaged (23 false positives, 5 accepted secrets that live in Git history, 2 real dev-tool advisories) |
| Containers | Server image 5 critical + 595 high CVEs -> 0 + 3; client image 1 + 75 -> 0 + 9 |
| DAST (ZAP) | Client 2 medium + 8 low -> 0 medium + 1 low; server 3 low -> 0 |
| SonarQube | 11 vulnerabilities, security rating E -> 2 vulnerabilities, rating B |
| Automation | One GitHub Actions workflow: 11 jobs, SARIF in the Security tab, a gate that blocks new High/Critical findings |

## 2. Method

1. **Ground truth.** [`ground-truth/vulns.yaml`](../ground-truth/vulns.yaml) lists each seeded weakness with CWE,
   OWASP Top 10 (2021) category, severity and location. The source carries a `// VULN-XX` comment (or `# VULN-XX` in
   Dockerfiles) on the line above. Six look-alikes that are actually safe (`SAFE-01..06`, for example
   `dangerouslySetInnerHTML` with DOMPurify, a constant `eval`, parameterized SQL) measure false positives.
   The full list is in [vulnerability-catalog.md](vulnerability-catalog.md).
2. **Scanning.** Each tool produces SARIF or JSON ([architecture.md](architecture.md)). Versions are pinned and
   binaries are checksum-verified in CI.
3. **Normalization.** [`tools/report`](../tools/report) converts every output to one finding model
   (tool, rule, file, line, severity, CWE, OWASP, stable fingerprint).
4. **Matching.** A finding in the same file within +/-3 lines of a marker is attributed to that entry; a CWE match
   breaks ties. A hit on a `VULN` is a true positive, a hit on a `SAFE` decoy is a false positive. Secrets in history,
   `.env` and dependencies are matched per file or per package.
5. **Triage.** Findings outside the ground truth get a manual verdict with a justification in
   [`triage/triage.yaml`](../triage/triage.yaml): `tp`, `fp`, or `accepted` (a real issue consciously left in place).
   CI warns about triage rules that no longer match anything.
6. **Metrics.** *Precision* = true / (true + false positives). *Recall* = seeded vulnerabilities found / seeded
   vulnerabilities in the tool's scope (for example Gitleaks is only measured on secrets).
7. **Re-scan after remediation** with the same configuration, then a before/after comparison
   ([remediation-results.md](remediation-results.md), generated).

### Threats to validity

- Seeded vulnerabilities are known to the author, and the custom Semgrep rules were written *after* the ground
  truth, so `semgrep-custom` recall is optimistic. It is reported separately from registry-only Semgrep.
- One small application is not a benchmark: recall and false-positive rates describe this code, not the tools in general.
- Recall is *per seeded vulnerability*, while precision is *per finding*; a tool that reports one issue many times
  (npm audit lists 25 axios advisories) is not "better" for it.
- Dependency findings are all counted against one catalog entry (VULN-23), so SCA recall is trivially 1/1.
- ZAP and Trivy image numbers measure the images built from the two code states, on the day of the scan; new CVEs
  appear continuously, so these numbers drift.

## 3. Baseline results (vulnerable state)

Generated table: [baseline-findings.md](baseline-findings.md) (all 9 tools, coverage matrix).

| Tool | Findings | True pos. | FP on decoys | Precision | Seeded vulns found (its scope) | Recall |
|---|---:|---:|---:|---:|---:|---:|
| Semgrep (registry rules) | 11 | 9 | 2 | 82% | 8/23 | 35% |
| Semgrep (custom rules) | 6 | 6 | 0 | 100% | 6/19 | 32% (optimistic) |
| CodeQL (security-extended) | 18 | 17 | 1 | 94% | 13/19 | 68% |
| ESLint (security, react, no-unsanitized) | 13 | 11 | 2 | 85% | 7/19 | 37% |
| Gitleaks | 5 | 5 | 0 | 100% | 4/4 | 100% |
| npm audit | 34 | 34 | 0 | 100% | 1/1 | 100% |
| OSV-Scanner | 34 | 34 | 0 | 100% | 1/1 | 100% |
| Hadolint | 7 | 7 | 0 | 100% | 3/4 | 75% |
| Trivy (config) | 9 | 9 | 0 | 100% | 4/4 | 100% |
| **All combined** | | | | | **28/28** | **100%** |

What the comparison shows:

- **No single SAST tool is enough.** The best (CodeQL, 68%) still misses a third of the application-code
  vulnerabilities; registry-only Semgrep and ESLint find about a third each. The union finds everything.
- **Stage 1 (5 tools) missed two vulnerabilities completely:** an unvalidated `href` (VULN-02, XSS through
  `javascript:` URLs) and SSRF (VULN-14). CodeQL's data-flow (taint) analysis found both. This is the clearest argument
  for adding a taint-tracking engine next to pattern-based ones.
- **Pattern tools are strong on "bad API" issues** (`eval`, `new Function`, `innerHTML`, hardcoded secrets, weak
  randomness) and weak on flow issues (SSRF, injection through several variables, missing origin checks).
- **Different tools find different things.** Only ESLint found the `dangerouslySetInnerHTML` XSS (VULN-01), `eval`
  (VULN-04) and `new Function` (VULN-05). Only CodeQL found SSRF (VULN-14) and `javascript:` URLs (VULN-02). The SQL
  injection through Node's built-in `node:sqlite` (VULN-11) and the `localStorage` token (VULN-07) were found only by
  the custom Semgrep rules: neither registry Semgrep nor CodeQL models that database API. Express open redirect and the
  hardcoded JWT secret were found by both Semgrep and CodeQL.
- **False positives are real but moderate here.** Semgrep and ESLint flagged 2 of the 6 decoys each, CodeQL flagged 1
  (a "missing rate limiting" finding on the constant-command route). Nobody flagged the parameterized query.
  Decoys are hard for any tool because a sanitizer or a constant is not visible to a rule.
- **Secrets:** Gitleaks found the secret that was committed and later deleted (VULN-21), which no source scanner
  can see. Registry Semgrep also flagged the harmless placeholder `YOUR_API_KEY_HERE` (decoy SAFE-06); Gitleaks did not.
- **SCA tools agree.** npm audit and OSV-Scanner both reported 34 advisories on the same lockfile; GitHub Dependabot
  reported a different number (58 alerts at the time) because its database and counting differ.
- **Container and IaC scanners overlap.** Hadolint and Trivy both flagged the `latest` tag, the `ENV` secret and
  `ADD`; only Trivy reported the missing `USER` (root container). Hadolint is a linter, so its severity is capped at
  medium in the pipeline.

## 4. Remediation

All fixes are in PR #1; each entry in the catalog has a `fix` description and `status: fixed`.
Selected changes (full list in [remediation-results.md](remediation-results.md)):

| Area | Fix |
|---|---|
| XSS (VULN-01, 06) | Comments rendered as text; HTML previews go through `DOMPurify.sanitize` + `DOMParser` + `replaceChildren` |
| `eval` / `new Function` (VULN-04, 05) | A small arithmetic parser; a fixed list of named transforms |
| URLs and redirects (VULN-02, 03, 15) | `safeHref`, `sameOriginTarget`, `safeRedirectTarget` (http(s) only, same-origin paths only) |
| Session (VULN-07, 16, 20) | `HttpOnly` + `SameSite=Strict` cookie instead of `localStorage`; JWT secret from the environment, HS256 pinned, 1 h expiry |
| Injection (VULN-11, 12, 13) | Parameterized SQL; `execFile` with validated host; resolved path must stay inside the directory |
| SSRF (VULN-14) | http(s) only, hostname allowlist, no redirects, timeout and size limit |
| Config (VULN-17, 18, 19) | CORS allowlist; settings accept only a fixed schema (no dynamic property writes); linear-time regex |
| Hardening | Helmet with a strict JSON-API CSP, `Permissions-Policy`, `no-store`, JSON 404, rate limiting |
| Secrets (VULN-08, 21, 22) | Removed from code and tree; `.env.example`; rotation note ([secret-rotation.md](secret-rotation.md)) |
| Dependencies (VULN-23) | axios and jsonwebtoken upgraded; lodash removed from the server and the formatter's exact `lodash@4.17.15` pin overridden |
| Containers (VULN-24..28) | Pinned bases, multi-stage builds, non-root, `HEALTHCHECK`, no baked secrets, no npm in the runtime image, nginx with security headers |

Each fix has a test: 14 server tests run the real app and attack it (SQL injection, command injection, traversal,
SSRF, forged `alg: none` token, CORS, headers on 404s, prototype pollution, ReDoS timing); 5 client tests cover the
parser and the URL helpers.

## 5. Results after remediation

Source: [remediation-results.md](remediation-results.md).

| | Before | After |
|---|---:|---:|
| Findings (all tools) | 137 | 30 |
| High/Critical (not triaged as false positive) | 63 | 0 |
| Seeded vulnerabilities with no residual finding | 0/28 | 19/28 |
| Seeded vulnerabilities fixed | 0/28 | 28/28 |

The 9 vulnerabilities that scanners still report are not unfixed; the scanners cannot see the fix, or the finding is
history:

| Why a finding remains | Count | Examples |
|---|---:|---|
| Known decoys flagged (they are safe by design) | 4 | `dangerouslySetInnerHTML` + DOMPurify, constant `eval`, allowlisted redirect, placeholder key |
| Scanner cannot see the mitigation (false positive) | 6 | CodeQL still reports SSRF and redirect because it does not model a hostname allowlist or a helper that checks `startsWith("/")`; Semgrep's `express-res-sendfile` fires on any `sendFile`; the custom `postMessage` rule cannot see the origin check inside the handler |
| Noise on the code added by the fixes | 13 | ESLint and Semgrep report "timing attack" on `===` between operator tokens, "unsafe regex" and "object injection" in the arithmetic parser (11); two Helmet-configuration rules (2) |
| Secrets in immutable Git history (accepted) | 5 | The deleted `.env`, `legacy-config.ts`, the old client key and the old Dockerfile `ENV`; rotated, history not rewritten |
| Real but out of scope | 2 | The `glob` advisory in a dev-only transitive dependency, reported by npm audit and OSV-Scanner |

Two points worth stating plainly:

- **Raw finding counts barely move for pattern tools** (Semgrep 11 -> 10, ESLint 13 -> 10), because the fixes remove
  real findings but also add new code that triggers generic rules; all 10 remaining Semgrep findings and all 10
  ESLint findings are false positives. A raw count is a poor success metric; the number of High/Critical findings
  after triage, and the per-vulnerability status, are better.
- **Fixing one thing can expose another.** Express' built-in 404 page replaces Helmet's CSP with a weaker one (ZAP
  caught it, nothing static did); the fix was a JSON 404 handler.

### Containers and runtime

| | Before | After |
|---|---|---|
| Server image (Trivy, HIGH/CRITICAL) | 5 critical, 595 high | 0 critical, 3 high |
| Client image | 1 critical, 75 high | 0 critical, 9 high |
| ZAP client | 2 medium (no CSP, no anti-clickjacking), 8 low | 0 medium, 1 low (`eval` in the SAFE-02 decoy) |
| ZAP server | 3 low (`X-Powered-By`, no `nosniff`, no Permissions-Policy) | 0 low |
| SonarQube | 11 vulnerabilities, rating E | 2 vulnerabilities (PATH lookup of `ping`/`uptime`), rating B |

Pinning a base image tag helps reproducibility but the CVE count rises again as the tag ages: the first pinned
`node:24.18.0-alpine` still had 1 critical and 50 high CVEs six months later, and a newer pinned tag plus removing npm
from the runtime image brought it to 3. Pin *and* update (Dependabot or Renovate for Docker).

## 6. Tool evaluation

CI times are per job on `ubuntu-latest` from the final run (including checkout and setup).

| Tool | Role | Precision / recall on this app | CI time | Integration effort | Notes |
|---|---|---|---:|---|---|
| Semgrep CE | Pattern SAST | 82% / 35% (registry) | 35 s | Low: one container, `--sarif`, no account | Easy to write custom rules, but a YAML syntax error produced an *empty, successful* run (exit 0), so the report tool fails on scanner errors |
| CodeQL | Taint-tracking SAST | 94% / 68% | 59 s | Medium: `init` + `analyze`, results under `tool.extensions` in SARIF (a parser pitfall) | Best recall; only engine that found SSRF and `javascript:` URLs; free on public repos |
| ESLint + plugins | Linter-based SAST | 85% / 37% | 18 s | Low if you already use ESLint | Fast feedback in the editor; many low-confidence rules (`detect-object-injection`) |
| Gitleaks | Secrets, incl. history | 100% / 100% | 13 s | Low | `--redact` is needed to keep secrets out of reports; its generic rule also flagged GHSA IDs and a test JWT |
| npm audit | SCA | 100% / 100% | 10 s | Very low | Counts every advisory; no SARIF (converted by the report tool) |
| OSV-Scanner | SCA | 100% / 100% | 17 s | Low: single binary, SARIF out | Agrees with npm audit (34 vs 34); aliases CVE/GHSA |
| Hadolint | Dockerfile lint | 100% / 75% | 26 s (with Trivy config) | Very low | Lint, not security: severity capped |
| Trivy | IaC + image | 100% / 100% (config) | 26 s (config), part of 147 s (image + ZAP) | Low | Image scans find hundreds of CVEs; a separate summary keeps them out of the gate |
| OWASP ZAP baseline | Passive DAST | n/a | part of 147 s | Medium: needs running containers | Found the weak 404 CSP and missing headers that no static tool reports |
| SonarQube CE | Platform / dashboard | n/a (11 vulnerabilities before, 2 after) | local only | High: server, token, scanner, API | Good UI and ratings; needs a running server, so it is kept out of CI |
| CycloneDX + license-checker | SBOM and licenses | n/a | 21 s | Low | 106 production components in the SBOM; 409 packages checked, all permissive licenses |

## 7. Pipeline

See [architecture.md](architecture.md). One workflow, [`security.yml`](../.github/workflows/security.yml), runs on
every push to `main`, every pull request and on demand:

- Scans in parallel: Gitleaks, Semgrep, ESLint, CodeQL, npm audit, OSV-Scanner, Hadolint + Trivy config.
- Container job: build both images, Trivy image scan, ZAP baseline against the running containers.
- Supply chain job: CycloneDX SBOM, license allowlist (fails on a disallowed license).
- Tests job: typecheck and unit/integration tests.
- Gate job: normalize, classify, render, **security gate**. On pull requests it compares against the snapshot on the
  *base branch* and fails on any new High/Critical finding that is not a triaged false positive or an accepted risk.
  On pushes to `main` it only reports.
- Results appear in the Security tab with one category per tool (`semgrep`, `eslint`, `gitleaks`, `codeql`,
  `osv`, `hadolint`, `trivy-config`, `trivy-image-*`, `npm-audit`).

The gate did its job during this work. It stopped the PR several times: for unreviewed CodeQL findings on the new code,
for a JWT-shaped literal in a test, for credentials in a helper script, and for a new Helmet rule finding. Most of
those were mistakes introduced while fixing, which is the case a delta-based gate is for.

## 8. Lessons and recommendations

1. **Combine engines.** Pattern, taint-tracking, secret, SCA and IaC tools cover different weaknesses; budget for
   triage, because each adds its own false positives.
2. **Measure with a ground truth.** Without seeded issues the "missed by every stage 1 tool" cases would have been
   invisible.
3. **Gate on the delta, not the total.** A baseline snapshot (read from the target branch) lets a repository with
   existing debt still block *new* High/Critical findings.
4. **Triage is part of the tool.** A verdict with a written reason, plus a check for stale rules, keeps suppressions
   honest. A distinct `accepted` verdict avoids calling a real, consciously accepted risk a false positive.
5. **Verify the scanner itself.** Two silent failures were found by checking results against known facts: an invalid
   Semgrep rule file that exits 0, and CodeQL rule metadata in an unexpected SARIF location that made every finding
   "medium". Test the parsers with real output.
6. **Scan the runtime, not only the source.** Static tools passed the API's CSP; ZAP showed Express replacing it on 404
   responses.
7. **Rotate secrets; do not rely on deleting them.** Gitleaks keeps finding history, which is correct.
8. **Pin and update container bases.**

## 9. Reproducing

```bash
npm ci
npm test && npm run typecheck                 # 47 tests (5 client, 14 server, 28 report tool)
npm run scan:all && npm run report            # local scans (CodeQL runs in CI only)
npm run sbom && npm run licenses              # SBOM and license check
./scripts/dast.sh <server-image> <client-image>
SONAR_PASSWORD='...' ./scripts/sonar.sh . react-sast-after reports/sonar.json
npm run report:compare                        # reports/snapshots/baseline vs after
```

Baseline is tag `baseline-v2` (`baseline-v1` is the 5-tool stage 1 state). Image and ZAP numbers for the baseline were
measured locally from images built at that tag with the same `scripts/dast.sh`; the *after* numbers come from CI.

## 10. Coverage of the stage 1 plan

| Plan item | Where |
|---|---|
| Codebase | Own React + Express app, 28 seeded vulnerabilities |
| At least two SAST tools | Semgrep, ESLint, CodeQL (+ SonarQube CE) |
| Classification by CWE / OWASP, severity, confidence, manual false-positive review | `ground-truth/vulns.yaml`, `tools/report`, `triage/triage.yaml` |
| Fixes and re-scan | PR #1, [remediation-results.md](remediation-results.md) |
| CI/CD on push and PR: secrets, SAST, dependencies, SBOM, Docker/IaC, security gate | `.github/workflows/security.yml` |
| SARIF in the Security tab | `upload-sarif`, one category per tool |
| Tool evaluation | Section 6 |
| Optional: CodeQL, ZAP baseline, SonarQube | Implemented (SonarQube is local only) |
