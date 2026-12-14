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
    W --> E[ESLint<br/>security + react plugins]
    W --> D[npm audit]

    G -- SARIF upload --> SEC[(Security tab<br/>categories: gitleaks, semgrep,<br/>eslint, npm-audit)]
    S -- SARIF upload --> SEC
    E -- SARIF upload --> SEC

    G -- artifact --> R
    S -- artifact --> R
    E -- artifact --> R
    D -- JSON artifact --> R

    R[gate job: tools/report<br/>normalize -> analyze -> render] -- npm-audit SARIF upload --> SEC
    GT[(ground-truth/vulns.yaml<br/>triage/triage.yaml)] --> R
    BL[(baseline snapshot)] --> R
    R --> GATE{Security gate<br/>High/Critical, not FP,<br/>new vs baseline}
    GATE -- PR: enforce --> FAIL[fail check, block merge]
    GATE -- push to main: warn --> OK[summary only]
```

## Data flow in `tools/report`

1. **normalize**: parse Semgrep/ESLint/Gitleaks SARIF and `npm audit` JSON into one `Finding` model
   (tool, rule, file, line, severity, CWE, OWASP). Semgrep results are split into `semgrep` (registry rules)
   and `semgrep-custom` (rules in `.semgrep/`). npm audit is also converted to SARIF for the Security tab.
2. **analyze**: each finding is matched to the ground truth: same file and within +/-3 lines of a `VULN-XX` marker is a
   true positive, a `SAFE-XX` marker a false positive, file/package-level entries cover secrets and dependencies.
   The rest is triaged through `triage/triage.yaml`. Outputs per-tool precision, recall and a coverage matrix.
3. **render**: writes `docs/vulnerability-catalog.md` and `docs/midterm-findings.md`.
4. **gate**: counts High/Critical findings that are not false positives and, when `GATE_BASELINE` is set (always in CI),
   are not in the baseline snapshot. `GATE_MODE=enforce` (pull requests) exits 1 on any such finding; `warn` (pushes to
   `main`) only prints the summary.

SARIF upload is skipped for pull requests from forks (their token cannot write `security-events`); scanning and the
gate still run.

## Design decisions

| Decision | Rationale |
|---|---|
| Own seeded app instead of an existing repository | Known ground truth makes precision, recall and false-positive rates measurable |
| Markers in source (`// VULN-XX`) + +/-3 line window | Survives line shifts; resolved by the tool, not hardcoded in the catalog |
| Findings fingerprinted by rule + file + trimmed source line | Stable across line shifts, so the baseline comparison does not break on unrelated edits |
| Gate compares against a committed baseline on PRs | `main` is vulnerable by design; only newly introduced High/Critical findings block a PR, push to `main` only warns |
| Scan jobs never fail the build; the `gate` job decides | Every scanner always produces output and SARIF, even when findings exist |
| Fail on scanner execution errors | Semgrep exits 0 with an invalid rule file; the normalizer turns that into a hard error |
| Actions pinned by commit SHA, scoped permissions | Supply-chain hardening; only jobs that upload SARIF get `security-events: write` |
| `node:sqlite` (built into Node 24) instead of `better-sqlite3` | No native build step, same SQL injection surface |
| ESLint 9 | `eslint-plugin-react` does not support ESLint 10 yet |

## Limitations to mention when interpreting results

- `semgrep-custom` rules were written after the ground truth was known, so its recall is optimistic.
- The baseline snapshot and `triage/triage.yaml` are read from the PR's own checkout, so a PR could edit them to bypass
  the gate. Protect them with CODEOWNERS or required review if the gate is used for real.
- Semgrep and ESLint cannot see Git history; a secret that was committed and deleted (VULN-21) is only visible to Gitleaks.
- Registry rule updates can introduce new findings relative to the baseline; refresh the baseline deliberately
  (`npx tsx tools/report/src/cli.ts snapshot baseline`).
- Gitleaks' `generic-api-key` rule mistakes advisory IDs (`GHSA-xxxx-xxxx-xxxx`) in the committed snapshots for secrets
  (a real false positive), so `reports/snapshots/` is the only allowlisted path in `.gitleaks.toml`.
  Gitleaks also runs with `--redact` so secret values never appear in reports.
