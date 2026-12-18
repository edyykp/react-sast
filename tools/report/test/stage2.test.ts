import { describe, expect, it } from 'vitest';
import { compareSnapshots } from '../src/compare';
import { evaluateGate } from '../src/gate';
import { summarizeTrivyImage } from '../src/images';
import { summarizeZap } from '../src/dast';
import { classify, matchFinding } from '../src/match';
import { computeAnalysis } from '../src/metrics';
import { parseCodeql, parseGitleaks, parseHadolint, parseOsv, parseTrivy } from '../src/normalize';
import type { CatalogEntry, Finding } from '../src/types';

const ROOT = '/repo';

const sarif = (rules: unknown[], results: unknown[]) => ({ runs: [{ tool: { driver: { rules } }, results }] });
const at = (uri: string, startLine?: number) => ({
  physicalLocation: { artifactLocation: { uri }, ...(startLine ? { region: { startLine } } : {}) },
});

describe('parsers for the stage 2 scanners', () => {
  it('identifies Gitleaks findings by commit so history findings stay stable across working-tree edits', () => {
    const result = (commit: string) => ({
      ruleId: 'generic-api-key',
      message: { text: 'm' },
      locations: [at('apps/a.env', 3)],
      partialFingerprints: { commitSha: commit },
    });
    const [a] = parseGitleaks(sarif([], [result('aaaa')]), ROOT);
    const [a2] = parseGitleaks(sarif([], [result('aaaa')]), ROOT);
    const [b] = parseGitleaks(sarif([], [result('bbbb')]), ROOT);
    expect(a.id).toBe(a2.id);
    expect(a.id).not.toBe(b.id);
  });

  it('maps CodeQL security-severity to severity and extracts CWE ids from tags', () => {
    const out = parseCodeql(
      sarif(
        [
          { id: 'js/sql-injection', properties: { 'security-severity': '8.8', precision: 'high', tags: ['security', 'external/cwe/cwe-089'] } },
          { id: 'js/weak-crypto', properties: { 'security-severity': '9.1', tags: ['external/cwe/cwe-338'] } },
        ],
        [
          { ruleId: 'js/sql-injection', message: { text: 'm' }, locations: [at('apps/a.ts', 3)] },
          { ruleId: 'js/weak-crypto', message: { text: 'm' }, locations: [at('apps/b.ts', 4)] },
        ],
      ),
      ROOT,
    );
    expect(out[0]).toMatchObject({ tool: 'codeql', severity: 'high', confidence: 'high', cwe: ['CWE-89'] });
    expect(out[1]).toMatchObject({ severity: 'critical', cwe: ['CWE-338'] });
  });

  it('reads CodeQL rule metadata from tool.extensions (not only tool.driver)', () => {
    const out = parseCodeql(
      {
        runs: [
          {
            tool: {
              driver: { name: 'CodeQL' },
              extensions: [
                {
                  name: 'codeql/javascript-queries',
                  rules: [{ id: 'js/command-line-injection', properties: { 'security-severity': '9.8', tags: ['external/cwe/cwe-078'] } }],
                },
              ],
            },
            results: [{ ruleId: 'js/command-line-injection', message: { text: 'm' }, locations: [at('apps/a.ts', 3)] }],
          },
        ],
      },
      ROOT,
    );
    expect(out[0]).toMatchObject({ severity: 'critical', cwe: ['CWE-78'] });
  });

  it('caps Hadolint severity at medium because it is a linter', () => {
    const out = parseHadolint(
      sarif([], [
        { ruleId: 'DL3020', level: 'error', message: { text: 'Use COPY' }, locations: [at('apps/server/Dockerfile', 14)] },
        { ruleId: 'DL3015', level: 'note', message: { text: 'x' }, locations: [at('apps/server/Dockerfile', 13)] },
      ]),
      ROOT,
    );
    expect(out.map((f) => f.severity)).toEqual(['medium', 'low']);
  });

  it('uses the Trivy message line and score-based severity', () => {
    const out = parseTrivy(
      sarif(
        [{ id: 'DS-0002', properties: { 'security-severity': '8.0', precision: 'very-high' } }],
        [{ ruleId: 'DS-0002', message: { text: 'Artifact: a\nType: dockerfile\nSeverity: HIGH\nMessage: Specify at least 1 USER command\nLink: x' }, locations: [at('apps/server/Dockerfile', 1)] }],
      ),
      ROOT,
    );
    expect(out[0]).toMatchObject({ severity: 'high', message: 'Specify at least 1 USER command', confidence: 'high' });
  });

  it('parses OSV results: package from the message, deduplicated, scoped packages supported', () => {
    const result = (text: string) => ({ ruleId: 'CVE-1', message: { text }, locations: [at('file:///repo/package-lock.json')] });
    const out = parseOsv(
      sarif([{ id: 'CVE-1', properties: { 'security-severity': '7.4' } }], [
        result("Package 'lodash@4.17.15' is vulnerable to 'CVE-1' (also known as 'GHSA-x')"),
        result("Package 'lodash@4.17.15' is vulnerable to 'CVE-1' (also known as 'GHSA-x')"),
        result("Package '@scope/pkg@1.0.0' is vulnerable to 'CVE-1'"),
      ]),
    );
    expect(out).toHaveLength(2);
    expect(out.map((f) => f.package)).toEqual(['lodash', '@scope/pkg']);
    expect(out[0]).toMatchObject({ tool: 'osv', severity: 'high', id: 'osv:lodash:CVE-1' });
  });
});

describe('remediated catalog entries', () => {
  const fixed: CatalogEntry = {
    id: 'VULN-01',
    type: 'vuln',
    title: 't',
    file: 'a.ts',
    cwe: ['CWE-79'],
    category: 'client',
    status: 'fixed',
    markerLines: [10],
  };
  const finding = (over: Partial<Finding> = {}): Finding => ({
    id: 'f',
    tool: 'eslint',
    ruleId: 'react/no-danger',
    message: 'm',
    file: 'a.ts',
    line: 11,
    severity: 'high',
    cwe: [],
    owasp: [],
    ...over,
  });

  it('reports findings on fixed locations as residual, never as true positives', () => {
    expect(matchFinding(finding(), [fixed]).kind).toBe('residual');
  });

  it('applies triage to residual findings and lets the gate ignore triaged false positives', () => {
    const triage = [{ tool: 'eslint' as const, rule: 'react/no-danger', file: 'a.ts', verdict: 'fp' as const, note: 'sanitized' }];
    const [fp] = classify([finding()], [fixed], triage);
    expect(fp).toMatchObject({ match: 'residual', verdict: 'fp', triageNote: 'sanitized' });
    expect(evaluateGate([fp], 'enforce', false).failed).toBe(false);

    const [open] = classify([finding()], [fixed], []);
    expect(open.verdict).toBe('unreviewed');
    expect(evaluateGate([open], 'enforce', false).failed).toBe(true);
  });

  it('does not let an accepted finding block the gate', () => {
    const triage = [{ tool: 'eslint' as const, rule: 'react/no-danger', file: 'a.ts', verdict: 'accepted' as const, note: 'rotated' }];
    const [accepted] = classify([finding()], [fixed], triage);
    expect(accepted.verdict).toBe('accepted');
    expect(evaluateGate([accepted], 'enforce', false).failed).toBe(false);
  });

  it('lets a triage rule re-attribute a finding to a catalog entry as residual', () => {
    const triage = [
      { tool: 'eslint' as const, rule: 'react/no-danger', file: 'a.ts', verdict: 'fp' as const, note: 'n', entry: 'VULN-77' },
    ];
    const [moved] = classify([finding({ line: 99 })], [fixed], triage);
    expect(moved).toMatchObject({ match: 'residual', entryId: 'VULN-77', verdict: 'fp' });
  });

  it('matches package-level entries for any tool that reports a package (osv and npm-audit)', () => {
    const dep: CatalogEntry = { ...fixed, id: 'VULN-23', file: 'package-lock.json', marker: false, packages: ['lodash'], category: 'dep', markerLines: [] };
    expect(matchFinding(finding({ tool: 'osv', package: 'lodash', file: 'package-lock.json' }), [dep]).kind).toBe('residual');
    expect(matchFinding(finding({ tool: 'osv', package: 'vite', file: 'package-lock.json' }), [dep]).kind).toBe('unmatched');
  });

  it('computes no recall for fixed vulnerabilities and tracks the tools that ran', () => {
    const analysis = computeAnalysis(classify([finding()], [fixed], []), [fixed], ['eslint', 'hadolint']);
    expect(analysis.tools).toEqual(['eslint', 'hadolint']);
    expect(analysis.perTool.map((m) => m.tool)).toEqual(['eslint', 'hadolint']);
    expect(analysis.perTool[0]).toMatchObject({ residual: 1, tp: 0 });
    expect(analysis.combined).toMatchObject({ total: 0, recall: 0 });
  });
});

describe('summarizeZap', () => {
  it('maps riskcode to risk levels, counts distinct alerts and sorts by risk', () => {
    const report = {
      site: [
        {
          alerts: [
            { name: 'B info', riskcode: '0', count: '2' },
            { name: 'A medium', riskcode: '2', count: '1' },
            { name: 'C low', riskcode: '1', count: '4' },
          ],
        },
      ],
    };
    const summary = summarizeZap(report);
    expect(summary).toMatchObject({ high: 0, medium: 1, low: 1, info: 1 });
    expect(summary.alerts.map((a) => a.name)).toEqual(['A medium', 'C low', 'B info']);
    expect(summarizeZap({})).toMatchObject({ high: 0, medium: 0, low: 0, info: 0, alerts: [] });
  });
});

describe('summarizeTrivyImage', () => {
  it('counts HIGH/CRITICAL vulnerabilities across results and how many have a fix', () => {
    const report = {
      Results: [
        { Vulnerabilities: [{ Severity: 'CRITICAL', FixedVersion: '1.2' }, { Severity: 'HIGH' }] },
        { Vulnerabilities: [{ Severity: 'HIGH', FixedVersion: '3' }] },
        { Target: 'no vulnerabilities key' },
      ],
    };
    expect(summarizeTrivyImage(report)).toEqual({ critical: 1, high: 2, fixable: 2 });
    expect(summarizeTrivyImage({})).toEqual({ critical: 0, high: 0, fixable: 0 });
  });
});

describe('compareSnapshots', () => {
  it('classifies each vulnerability as fixed, still flagged or open and counts blocking findings', () => {
    const entry = (id: string, status?: 'fixed'): CatalogEntry => ({
      id, type: 'vuln', title: id, file: `${id}.ts`, cwe: [], category: 'client', status, markerLines: [1],
    });
    const catalog = [entry('VULN-01', 'fixed'), entry('VULN-02', 'fixed'), entry('VULN-03')];
    const base = (over: Partial<Finding>): Finding => ({
      id: 'x', tool: 'eslint', ruleId: 'r', message: '', file: 'f.ts', line: 1, severity: 'high', cwe: [], owasp: [], ...over,
    });

    const beforeFindings = catalog.map((e) => base({ id: e.id, file: e.file }));
    const before = classify(beforeFindings, catalog.map((e) => ({ ...e, status: undefined })), []);
    const after = classify(
      [base({ id: 'rest', file: 'VULN-02.ts' }), base({ id: 'brand-new', file: 'other.ts', severity: 'medium' })],
      catalog,
      [],
    );

    const result = compareSnapshots(
      { classified: before, analysis: computeAnalysis(before, catalog.map((e) => ({ ...e, status: undefined })), ['eslint']) },
      { classified: after, analysis: computeAnalysis(after, catalog, ['eslint']) },
      catalog,
    );

    expect(result.fixed.map((v) => v.entry.id)).toEqual(['VULN-01']);
    expect(result.stillFlagged.map((v) => v.entry.id)).toEqual(['VULN-02']);
    expect(result.open.map((v) => v.entry.id)).toEqual(['VULN-03']);
    expect(result.totals).toMatchObject({ before: 3, after: 2, blockingBefore: 3, blockingAfter: 1 });
    expect(result.newFindings.map((f) => f.id)).toEqual(['brand-new']);
  });
});
