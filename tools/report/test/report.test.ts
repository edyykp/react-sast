import { describe, expect, it } from 'vitest';
import { evaluateGate } from '../src/gate';
import { classify, matchFinding } from '../src/match';
import { parseEslint, parseNpmAudit, parseSemgrep, toRelativePath } from '../src/normalize';
import type { CatalogEntry, Finding } from '../src/types';

const ROOT = '/repo';

const entry = (over: Partial<CatalogEntry>): CatalogEntry => ({
  id: 'VULN-01',
  type: 'vuln',
  title: 't',
  file: 'a.ts',
  cwe: ['CWE-79'],
  category: 'client',
  markerLines: [10],
  ...over,
});

const finding = (over: Partial<Finding>): Finding => ({
  id: 'x',
  tool: 'eslint',
  ruleId: 'r',
  message: 'm',
  file: 'a.ts',
  line: 11,
  severity: 'high',
  cwe: [],
  owasp: [],
  ...over,
});

describe('normalize', () => {
  it('converts file URIs to repo-relative paths', () => {
    expect(toRelativePath('file:///repo/apps/a.ts', ROOT)).toBe('apps/a.ts');
    expect(toRelativePath('./apps/a.ts', ROOT)).toBe('apps/a.ts');
  });

  it('maps Semgrep SARIF: CWE tags, rule level and custom vs registry tool', () => {
    const sarif = {
      runs: [
        {
          tool: {
            driver: {
              rules: [
                {
                  id: 'javascript.x.hardcoded',
                  defaultConfiguration: { level: 'error' },
                  properties: { tags: ['CWE-798: Use of Hard-coded Credentials', 'HIGH CONFIDENCE', 'OWASP-A07:2021 - Auth'] },
                },
                { id: 'semgrep.react-sast-custom', defaultConfiguration: { level: 'warning' }, properties: { tags: [] } },
              ],
            },
          },
          results: [
            { ruleId: 'javascript.x.hardcoded', message: { text: 'm' }, locations: [{ physicalLocation: { artifactLocation: { uri: 'apps/a.ts' }, region: { startLine: 3 } } }] },
            { ruleId: 'semgrep.react-sast-custom', message: { text: 'm' }, locations: [{ physicalLocation: { artifactLocation: { uri: 'apps/b.ts' }, region: { startLine: 4 } } }] },
          ],
        },
      ],
    };
    const [a, b] = parseSemgrep(sarif, ROOT);
    expect(a).toMatchObject({ tool: 'semgrep', severity: 'high', cwe: ['CWE-798'], confidence: 'high', owasp: ['A07:2021 - Auth'] });
    expect(b).toMatchObject({ tool: 'semgrep-custom', severity: 'medium' });
  });

  it('fails loudly when Semgrep reports execution errors', () => {
    const sarif = { runs: [{ invocations: [{ toolExecutionNotifications: [{ level: 'error', message: { text: 'bad rule' } }] }] }] };
    expect(() => parseSemgrep(sarif, ROOT)).toThrow(/bad rule/);
  });

  it('maps ESLint rules to CWE and severity, ignoring parse errors without a rule', () => {
    const sarif = {
      runs: [
        {
          results: [
            { ruleId: 'no-eval', message: { text: 'eval' }, locations: [{ physicalLocation: { artifactLocation: { uri: 'file:///repo/apps/a.ts' }, region: { startLine: 5 } } }] },
            { message: { text: 'Parsing error' }, locations: [] },
          ],
        },
      ],
    };
    const out = parseEslint(sarif, ROOT);
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ file: 'apps/a.ts', line: 5, severity: 'high', cwe: ['CWE-95'] });
  });

  it('turns npm audit advisories into findings and skips string pointers', () => {
    const audit = {
      vulnerabilities: {
        axios: { via: [{ source: 1, name: 'axios', title: 'SSRF', url: 'https://github.com/advisories/GHSA-1', severity: 'moderate', cwe: ['CWE-918'], range: '<1' }] },
        wrapper: { via: ['axios'] },
      },
    };
    const out = parseNpmAudit(audit);
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ package: 'axios', ruleId: 'GHSA-1', severity: 'medium', cwe: ['CWE-918'] });
  });
});

describe('matchFinding', () => {
  it('matches within +/-3 lines of a marker and rejects farther findings', () => {
    const catalog = [entry({})];
    expect(matchFinding(finding({ line: 13 }), catalog).kind).toBe('tp');
    expect(matchFinding(finding({ line: 14 }), catalog).kind).toBe('unmatched');
    expect(matchFinding(finding({ file: 'other.ts' }), catalog).kind).toBe('unmatched');
  });

  it('classifies findings on safe decoys as false positives', () => {
    const catalog = [entry({ id: 'SAFE-01', type: 'safe' })];
    expect(matchFinding(finding({}), catalog)).toMatchObject({ kind: 'fp-decoy' });
  });

  it('prefers the candidate sharing a CWE over a closer one', () => {
    const catalog = [
      entry({ id: 'VULN-20', cwe: ['CWE-614'], markerLines: [11] }),
      entry({ id: 'VULN-16', cwe: ['CWE-798'], markerLines: [9] }),
    ];
    const m = matchFinding(finding({ line: 11, cwe: ['CWE-798'] }), catalog);
    expect(m.entry?.id).toBe('VULN-16');
  });

  it('matches file-level and package-level entries', () => {
    const catalog = [
      entry({ id: 'VULN-22', file: '.env', marker: false, markerLines: [] }),
      entry({ id: 'VULN-23', file: 'package-lock.json', marker: false, packages: ['lodash'], markerLines: [] }),
    ];
    expect(matchFinding(finding({ tool: 'gitleaks', file: '.env', line: 99 }), catalog).entry?.id).toBe('VULN-22');
    expect(matchFinding(finding({ tool: 'npm-audit', file: 'package-lock.json', line: 0, package: 'lodash' }), catalog).entry?.id).toBe('VULN-23');
    expect(matchFinding(finding({ tool: 'npm-audit', file: 'package-lock.json', line: 0, package: 'vite' }), catalog).kind).toBe('unmatched');
  });
});

describe('classify + gate', () => {
  const catalog = [entry({})];

  it('applies triage verdicts only to findings outside the ground truth', () => {
    const f = finding({ file: 'z.ts', ruleId: 'noisy' });
    const [fp] = classify([f], catalog, [{ tool: 'eslint', rule: 'noisy', verdict: 'fp', note: 'n' }]);
    const [tp] = classify([f], catalog, [{ tool: 'eslint', rule: 'noisy', verdict: 'tp', note: 'n' }]);
    const [open] = classify([f], catalog, []);
    expect([fp.verdict, tp.verdict, open.verdict]).toEqual(['fp', 'tp-extra', 'unreviewed']);
  });

  it('blocks on High/Critical findings in enforce mode but not in warn mode', () => {
    const findings = classify([finding({ severity: 'critical' })], catalog, []);
    expect(evaluateGate(findings, 'enforce', false).failed).toBe(true);
    expect(evaluateGate(findings, 'warn', false).failed).toBe(false);
  });

  it('ignores triaged false positives, decoys and medium findings', () => {
    const findings = classify(
      [finding({ file: 'z.ts', ruleId: 'noisy' }), finding({ severity: 'medium', file: 'z.ts', ruleId: 'other' })],
      catalog,
      [{ tool: 'eslint', rule: 'noisy', verdict: 'fp', note: 'n' }],
    );
    expect(evaluateGate(findings, 'enforce', false).failed).toBe(false);
  });

  it('in baseline mode only blocks findings that are not in the baseline', () => {
    const old = finding({ id: 'old' });
    const added = finding({ id: 'new', file: 'z.ts' });
    const findings = classify([old, added], catalog, [], new Set(['old']));
    const result = evaluateGate(findings, 'enforce', true);
    expect(result.blocking.map((f) => f.id)).toEqual(['new']);
  });
});
