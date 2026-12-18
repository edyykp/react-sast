# Architecture

## Pipeline

```mermaid
flowchart LR
    subgraph Trigger
        P[push to main] --> W
        PR[pull request] --> W
        M[manual dispatch] --> W
    end
    W[GitHub Actions: security.yml]

    W --> G[Gitleaks<br/>full Git history]
    W --> S[Semgrep<br/>registry + custom rules]
    W --> CQ[CodeQL<br/>security-extended]
    W --> E[ESLint<br/>security + react plugins]
    W --> D[npm audit]
    W --> O[OSV-Scanner]
    W --> I[Hadolint + Trivy config]
    W --> C[Container job<br/>build images]
    W --> SC[SBOM + license check]
    W --> T[Typecheck + tests]

    C --> TI[Trivy image scan]
    C --> Z[OWASP ZAP baseline<br/>running containers]

    G -- SARIF upload --> SEC[(Security tab<br/>one category per tool)]
    S -- SARIF upload --> SEC
    CQ -- SARIF upload --> SEC
    E -- SARIF upload --> SEC
    O -- SARIF upload --> SEC
    I -- SARIF upload --> SEC
    TI -- SARIF upload --> SEC

    G -- artifact --> R
    S -- artifact --> R
    CQ -- artifact --> R
    E -- artifact --> R
    D -- JSON artifact --> R
    O -- artifact --> R
    I -- artifact --> R

    R[gate job: tools/report<br/>normalize -> analyze -> triage-check -> render] -- npm-audit SARIF upload --> SEC
    GT[(ground-truth/vulns.yaml<br/>triage/triage.yaml)] --> R
    BL[(snapshot on the base branch<br/>reports/snapshots/current)] --> R
    R --> GATE{Security gate<br/>High/Critical, not FP or accepted,<br/>new vs baseline}
    GATE -- PR: enforce --> FAIL[fail check, block merge]
    GATE -- push to main: warn --> OK[summary only]
```

The container job (Trivy image scan, ZAP), the SBOM/license job and the tests job report on their own and do not
feed the findings gate: image CVEs and ZAP alerts are outside the ground truth, so they are summarised and
uploaded, and `sbom` and `licenses` fail their own job when a license is not allowed.

## Data flow in `tools/report`

1. **normalize**: parse every tool's SARIF or JSON into one `Finding` model (tool, rule, file, line, severity, CWE,
   OWASP). Semgrep results are split into `semgrep` (registry rules) and `semgrep-custom` (rules in `.semgrep/`).
   CodeQL, Trivy and Hadolint share a generic SARIF parser (severity from `security-severity` when a rule has one;
   CodeQL keeps its rule metadata under `tool.extensions`). OSV and npm audit findings are keyed by package and
   advisory, Gitleaks findings by commit (history findings have no stable working-tree line). The tools that ran are
   recorded in `tools.json`, so a tool that ran and found nothing is still reported. npm audit is also converted to
   SARIF for the Security tab.
2. **analyze**: each finding is matched to the ground truth: same file and within +/-3 lines of a `VULN-XX` marker is a
   true positive, a `SAFE-XX` marker a false positive, file/package-level entries cover secrets and dependencies. For
   a catalog entry marked `status: fixed`, a match is a *residual* finding. Everything else is triaged through
   `triage/triage.yaml` (`tp`, `fp`, `accepted`; a rule can re-attribute a finding to a catalog entry).
   Outputs per-tool precision, recall and a coverage matrix.
3. **triage-check**: warns about triage rules that match no finding (stale rules would silently mask a future finding).
4. **render**: writes `docs/vulnerability-catalog.md` and `docs/scan-findings.md`.
5. **gate**: counts High/Critical findings that are not false positives or accepted risks and, when `GATE_BASELINE` is
   set (always in CI), are not in the baseline snapshot. `GATE_MODE=enforce` (pull requests) exits 1 on any such
   finding; `warn` (pushes to `main`) only prints the summary. On pull requests the baseline is read from the
   *base branch*, so a PR cannot edit its own baseline.
6. **snapshot / compare** (run by hand after a CI run): `snapshot <name>` stores the normalized results plus image
   CVE counts, ZAP alerts and SonarQube numbers; `compare <before> <after>` generates `docs/remediation-results.md`.

SARIF upload is skipped for pull requests from forks (their token cannot write `security-events`); scanning and the
gate still run.

## Design decisions

| Decision | Rationale |
|---|---|
| Own seeded app instead of an existing repository | Known ground truth makes precision, recall and false-positive rates measurable |
| Markers in source (`// VULN-XX`, `// FIXED VULN-XX`) + +/-3 line window | Survives line shifts; resolved by the tool, not hardcoded in the catalog |
| Findings fingerprinted by rule + file + trimmed source line (Gitleaks: by commit; SCA: by package + advisory) | Stable across line shifts, so the baseline comparison does not break on unrelated edits |
| Gate compares against the snapshot on the **base branch** on PRs | A vulnerable `main` still lets PRs through unless they add *new* High/Critical findings, and a PR cannot edit its own baseline |
| Scan jobs never fail the build; the `gate` job decides | Every scanner always produces output and SARIF, even when findings exist |
| Fail on scanner execution errors | Semgrep exits 0 with an invalid rule file; the normalizer turns that into a hard error |
| `accepted` triage verdict next to `tp` and `fp` | A real risk that is consciously left in place (a rotated secret in history) is neither a false positive nor a blocker |
| Hadolint severity capped at medium | It is a linter, not a vulnerability scanner |
| Image CVEs and ZAP alerts reported separately, not gated | They have no ground truth entry and the CVE count of a base image is dominated by the base, not by this code |
| SonarQube kept out of CI | Needs a server, a token and a scanner; run locally with `scripts/sonar.sh` |
| CycloneDX and license-checker run with pinned `npx` versions | Adding them as dev dependencies pulled vulnerable transitive packages (`tar`, `minimatch`) into the lockfile that the SCA tools then reported |
| Actions pinned by commit SHA, scoped permissions | Supply-chain hardening; only jobs that upload SARIF get `security-events: write` |
| `node:sqlite` (built into Node 24) instead of `better-sqlite3` | No native build step, same SQL injection surface |
| ESLint 9 | `eslint-plugin-react` does not support ESLint 10 yet |

## Limitations to mention when interpreting results

- `semgrep-custom` rules were written after the ground truth was known, so its recall is optimistic.
- Triage rules and the catalog are read from the PR's own checkout, so a PR could still edit them to hide a finding.
  The baseline is protected (read from the base branch); protect `triage/` and `ground-truth/` with CODEOWNERS or
  required review if the gate is used for real.
- Semgrep and ESLint cannot see Git history; a secret that was committed and deleted (VULN-21) is only visible to Gitleaks.
- Registry rule updates can introduce new findings relative to the baseline; refresh the snapshot deliberately.
- Gitleaks' `generic-api-key` rule mistakes advisory IDs (`GHSA-xxxx-xxxx-xxxx`) in the committed snapshots for secrets
  (a real false positive), so `reports/snapshots/` is the only allowlisted path in `.gitleaks.toml`.
  Gitleaks also runs with `--redact` so secret values never appear in reports. It scans history too, so a secret or a
  JWT-shaped literal committed to a PR branch is reported even if a later commit removes it.
- The baseline ZAP and image numbers were measured locally from images built at tag `baseline-v2`; later runs come from CI.
