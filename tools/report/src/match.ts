import type {
  CatalogEntry,
  ClassifiedFinding,
  Finding,
  MatchKind,
  TriageRule,
} from './types.js';

export const LINE_WINDOW = 3;

const cweNumbers = (cwe: string[]) => new Set(cwe.map((c) => c.replace(/^CWE-/, '')));

function sharesCwe(finding: Finding, entry: CatalogEntry): boolean {
  const mine = cweNumbers(finding.cwe);
  return [...cweNumbers(entry.cwe)].some((c) => mine.has(c));
}

export function matchFinding(
  finding: Finding,
  catalog: CatalogEntry[],
): { kind: MatchKind; entry?: CatalogEntry } {
  const kindFor = (entry: CatalogEntry): MatchKind =>
    entry.type === 'safe' ? 'fp-decoy' : entry.status === 'fixed' ? 'residual' : 'tp';

  // 1. File-level / package-level entries (secrets in history, .env, vulnerable dependencies, client image).
  for (const entry of catalog) {
    if (entry.marker !== false) continue;
    const byPackage = entry.packages && finding.package !== undefined && entry.packages.includes(finding.package);
    const byFile = !entry.packages && finding.file === entry.file;
    if (byPackage || byFile) return { kind: kindFor(entry), entry };
  }

  // 2. Marker entries: same file, within +/- LINE_WINDOW lines of a marker.
  const candidates = catalog
    .filter((e) => e.marker !== false && e.file === finding.file)
    .map((entry) => ({
      entry,
      distance: Math.min(...entry.markerLines.map((m) => Math.abs(m - finding.line)), Infinity),
    }))
    .filter((c) => c.distance <= LINE_WINDOW);

  if (candidates.length === 0) return { kind: 'unmatched' };

  // Prefer entries sharing a CWE, then the closest marker.
  candidates.sort((a, b) => {
    const cwe = Number(sharesCwe(finding, b.entry)) - Number(sharesCwe(finding, a.entry));
    return cwe !== 0 ? cwe : a.distance - b.distance;
  });
  const best = candidates[0].entry;
  return { kind: kindFor(best), entry: best };
}

export function triageMatches(finding: Finding, t: TriageRule): boolean {
  return (
    t.tool === finding.tool &&
    t.rule === finding.ruleId &&
    (t.file === undefined || t.file === finding.file) &&
    (t.line === undefined || t.line === finding.line)
  );
}

function findTriage(finding: Finding, triage: TriageRule[]): TriageRule | undefined {
  return triage.find((t) => triageMatches(finding, t));
}

export function classify(
  findings: Finding[],
  catalog: CatalogEntry[],
  triage: TriageRule[],
  baselineIds?: Set<string>,
): ClassifiedFinding[] {
  return findings.map((finding) => {
    const { kind, entry } = matchFinding(finding, catalog);
    const base: ClassifiedFinding = {
      ...finding,
      match: kind,
      entryId: entry?.id,
      verdict: 'unreviewed',
      isNew: baselineIds ? !baselineIds.has(finding.id) : undefined,
    };

    if (kind === 'tp') return { ...base, verdict: 'tp' };
    if (kind === 'fp-decoy') return { ...base, verdict: 'fp' };

    // Unmatched and residual findings need a manual verdict from triage.yaml.
    const rule = findTriage(finding, triage);
    if (!rule) return base;
    const reattributed = rule.entry ? { match: 'residual' as const, entryId: rule.entry } : {};
    return {
      ...base,
      ...reattributed,
      verdict: rule.verdict === 'tp' ? 'tp-extra' : rule.verdict === 'accepted' ? 'accepted' : 'fp',
      triageNote: rule.note,
    };
  });
}
