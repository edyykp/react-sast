import type { CatalogEntry, Category, ClassifiedFinding, Severity, Tool } from './types.js';
import { ALL_TOOLS, SEVERITY_ORDER } from './types.js';

// Which seeded-vulnerability categories each tool is designed to cover (denominator of its recall).
export const TOOL_SCOPE: Record<Tool, Category[]> = {
  semgrep: ['client', 'server', 'secret'],
  'semgrep-custom': ['client', 'server'],
  eslint: ['client', 'server'],
  gitleaks: ['secret'],
  'npm-audit': ['dep'],
};

export interface ToolMetrics {
  tool: Tool;
  total: number;
  tp: number;
  tpExtra: number;
  fpDecoy: number;
  fpOther: number;
  unreviewed: number;
  bySeverity: Record<Severity, number>;
  detected: string[];
  missed: string[];
  scopeTotal: number;
  recall: number | null;
  precision: number | null;
}

export interface Analysis {
  perTool: ToolMetrics[];
  combined: { detected: string[]; missed: string[]; recall: number; total: number };
  // For each catalog id, which tools detected it.
  coverage: Record<string, Tool[]>;
  decoyHits: Record<string, Tool[]>;
}

const ratio = (num: number, den: number): number | null => (den === 0 ? null : num / den);

export function computeAnalysis(findings: ClassifiedFinding[], catalog: CatalogEntry[]): Analysis {
  const vulns = catalog.filter((e) => e.type === 'vuln');
  const coverage: Record<string, Tool[]> = {};
  const decoyHits: Record<string, Tool[]> = {};
  for (const e of catalog) (e.type === 'vuln' ? coverage : decoyHits)[e.id] = [];

  for (const f of findings) {
    if (!f.entryId) continue;
    const target = f.match === 'tp' ? coverage : decoyHits;
    const list = target[f.entryId];
    if (list && !list.includes(f.tool)) list.push(f.tool);
  }

  const perTool = ALL_TOOLS.map((tool): ToolMetrics => {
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
    const tpExtra = count((f) => f.verdict === 'tp-extra');
    const fpDecoy = count((f) => f.verdict === 'fp' && f.match === 'fp-decoy');
    const fpOther = count((f) => f.verdict === 'fp' && f.match === 'unmatched');
    const unreviewed = count((f) => f.verdict === 'unreviewed');

    return {
      tool,
      total: mine.length,
      tp,
      tpExtra,
      fpDecoy,
      fpOther,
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
    perTool,
    combined: { detected, missed, recall: detected.length / vulns.length, total: vulns.length },
    coverage,
    decoyHits,
  };
}
