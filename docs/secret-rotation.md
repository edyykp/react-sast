# Secret rotation and history

Two seeded secrets remain in Git history even though they are gone from the current tree:

| Catalog | What | Where it was |
|---|---|---|
| VULN-21 | Service token committed, then deleted in the next commit | `apps/server/src/legacy-config.ts` |
| VULN-22 | `.env` with database URL and keys | `apps/server/.env` |

All values are fake and exist only to give Gitleaks something to find. For a real repository the procedure is:

1. **Rotate first.** Revoke and re-issue every credential that was ever committed. Deleting a file does not
   un-leak a secret: anyone who cloned or forked the repository still has it.
2. **Remove from the tree and prevent a repeat.** `.env` is git-ignored, `apps/server/.env.example` documents the
   variables with empty or placeholder values, and secrets are injected at runtime (`JWT_SECRET`, container
   `-e` flags), never baked into an image.
3. **Decide about history.** Rewriting history (`git filter-repo --path apps/server/.env --invert-paths`) removes the
   data from new clones but breaks every existing clone and PR and does not help against copies that already exist.
   It is only worth doing together with rotation, so rotation is the real fix.
4. **Keep detection on.** Gitleaks scans the full history in CI, push protection blocks new secrets, and the
   security gate fails a pull request that adds a High finding.

In this project history is intentionally **not** rewritten, so Gitleaks keeps reporting VULN-21 and VULN-22 after
remediation. Those findings are recorded in `triage/triage.yaml` as accepted risk, and they appear in the
remediation report as "fixed, scanner still reports it".
