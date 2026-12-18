import type { ClassifiedFinding, Severity } from './types.js';

export type GateMode = 'enforce' | 'warn';

export interface GateResult {
  mode: GateMode;
  failed: boolean;
  blocking: ClassifiedFinding[];
  baselineCompare: boolean;
}

const BLOCKING: Severity[] = ['high', 'critical'];

// A finding blocks when it is High/Critical and not triaged as a false positive.
// With a baseline, only findings absent from the baseline block (so a vulnerable `main`
// does not make every PR fail, but newly introduced issues do).
export function evaluateGate(
  findings: ClassifiedFinding[],
  mode: GateMode,
  baselineCompare: boolean,
): GateResult {
  const blocking = findings.filter(
    (f) =>
      BLOCKING.includes(f.severity) &&
      f.verdict !== 'fp' &&
      f.verdict !== 'accepted' &&
      (!baselineCompare || f.isNew === true),
  );
  return { mode, blocking, baselineCompare, failed: mode === 'enforce' && blocking.length > 0 };
}

export function gateSummary(result: GateResult): string {
  const header = result.blocking.length === 0 ? '✅ Security gate passed' : `${result.failed ? '❌' : '⚠️'} Security gate: ${result.blocking.length} High/Critical finding(s)`;
  const scope = result.baselineCompare ? 'new findings vs baseline' : 'all findings';
  const lines = [
    `### ${header}`,
    '',
    `Mode: \`${result.mode}\` (${scope})`,
    '',
  ];
  if (result.blocking.length > 0) {
    lines.push('| Severity | Tool | Rule | Location |', '|---|---|---|---|');
    for (const f of result.blocking) {
      lines.push(`| ${f.severity} | ${f.tool} | \`${f.ruleId}\` | ${f.file}:${f.line} |`);
    }
  }
  return lines.join('\n');
}
