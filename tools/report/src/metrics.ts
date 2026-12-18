import type { CatalogEntry, Category, ClassifiedFinding, Severity, Tool } from './types.js';
import { ALL_TOOLS, SEVERITY_ORDER } from './types.js';

// Which seeded-vulnerability categories each tool is designed to cover (denominator of its recall).
export const TOOL_SCOPE: Record<Tool, Category[]> = {
  semgrep: ['client', 'server', 'secret'],
  'semgrep-custom': ['client', 'server'],
  codeql: ['client', 'server'],
  eslint: ['client', 'server'],
  gitleaks: ['secret'],
  'npm-audit': ['dep'],
  osv: ['dep'],
  hadolint: ['iac'],
  trivy: ['iac'],
};

export interface ToolMetrics {
  tool: Tool;
  total: number;
  tp: number;
  tpExtra: number;
  fpDecoy: number;
  fpOther: number;
  // Findings on locations of vulnerabilities that were fixed (only after remediation).
  residual: number;
  unreviewed: number;
  bySeverity: Record<Severity, number>;
  detected: string[];
  missed: string[];
  scopeTotal: number;
  recall: number | null;
  precision: number | null;
}

export interface Analysis {
  // Tools that actually ran (their output file was present), even when they found nothing.
  tools: Tool[];
  perTool: ToolMetrics[];
  combined: { detected: string[]; missed: string[]; recall: number; total: number };
  // For each catalog id, which tools detected it.
  coverage: Record<string, Tool[]>;
  decoyHits: Record<string, Tool[]>;
}

const ratio = (num: number, den: number): number | null => (den === 0 ? null : num / den);

export function computeAnalysis(
  findings: ClassifiedFinding[],
  catalog: CatalogEntry[],
  tools: Tool[] = ALL_TOOLS.filter((t) => findings.some((f) => f.tool === t)),
): Analysis {
  // Recall only makes sense for vulnerabilities that are still open in this catalog.
  const vulns = catalog.filter((e) => e.type === 'vuln' && e.status !== 'fixed');
  const coverage: Record<string, Tool[]> = {};
  const decoyHits: Record<string, Tool[]> = {};
  for (const e of catalog) (e.type === 'vuln' ? coverage : decoyHits)[e.id] = [];

  for (const f of findings) {
    if (!f.entryId || (f.match !== 'tp' && f.match !== 'fp-decoy')) continue;
    const target = f.match === 'tp' ? coverage : decoyHits;
    const list = target[f.entryId];
    if (list && !list.includes(f.tool)) list.push(f.tool);
  }

  const perTool = ALL_TOOLS.filter((t) => tools.includes(t)).map((tool): ToolMetrics => {
    const mine = findings.filter((f) => f.tool === tool);
    const count = (pred: (f: ClassifiedFinding) => boolean) => mine.filter(pred).length;

    const bySeverity = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, count((f) => f.severity === s)])) as Record<
      Severity,
      number
    >;

    const scope = vulns.filter((v) => TOOL_SCOPE[tool].includes(v.category));
    const detected = scope.filter((v) => coverage[v.id].includes(tool)).map((v) => v.id);
    const missed = scope.filter((v) => !coverage[v.id].includes(tool)).map((v) => v.id);

    const tp = count((f) => f.verdict === 'tp');
    const tpExtra = count((f) => f.verdict === 'tp-extra' || f.verdict === 'accepted');
    const fpDecoy = count((f) => f.verdict === 'fp' && f.match === 'fp-decoy');
    const fpOther = count((f) => f.verdict === 'fp' && (f.match === 'unmatched' || f.match === 'residual'));
    const residual = count((f) => f.match === 'residual');
    const unreviewed = count((f) => f.verdict === 'unreviewed');

    return {
      tool,
      total: mine.length,
      tp,
      tpExtra,
      fpDecoy,
      fpOther,
      residual,
      unreviewed,
      bySeverity,
      detected,
      missed,
      scopeTotal: scope.length,
      recall: ratio(detected.length, scope.length),
      precision: ratio(tp + tpExtra, tp + tpExtra + fpDecoy + fpOther),
    };
  });

  const detected = vulns.filter((v) => coverage[v.id].length > 0).map((v) => v.id);
  const missed = vulns.filter((v) => coverage[v.id].length === 0).map((v) => v.id);

  return {
    tools,
    perTool,
    combined: {
      detected,
      missed,
      recall: vulns.length === 0 ? 0 : detected.length / vulns.length,
      total: vulns.length,
    },
    coverage,
    decoyHits,
  };
}
