import path from 'node:path';
import cweMap from './cwe-map.json' with { type: 'json' };
import { fingerprint } from './catalog.js';
import type { Confidence, Finding, Severity } from './types.js';

/* eslint-disable @typescript-eslint/no-explicit-any */
type Json = any;

export function toRelativePath(uri: string, root: string): string {
  let p = uri.replace(/^file:\/\//, '');
  p = decodeURIComponent(p);
  if (path.isAbsolute(p)) p = path.relative(root, p);
  return p.replace(/^\.\//, '');
}

function cweIds(tags: string[]): string[] {
  const ids = tags.map((t) => /^CWE-(\d+)/.exec(t)?.[0]).filter((x): x is string => Boolean(x));
  return [...new Set(ids)];
}

function levelToSeverity(level: string | undefined): Severity {
  switch (level) {
    case 'error':
      return 'high';
    case 'warning':
      return 'medium';
    case 'note':
      return 'low';
    default:
      return 'medium';
  }
}

function region(result: Json): { uri: string; line: number } {
  const loc = result.locations?.[0]?.physicalLocation;
  return { uri: loc?.artifactLocation?.uri ?? '', line: loc?.region?.startLine ?? 0 };
}

export function parseSemgrep(sarif: Json, root: string): Finding[] {
  const run = sarif.runs?.[0];
  const errors = (run?.invocations?.[0]?.toolExecutionNotifications ?? []).filter(
    (n: Json) => n.level === 'error',
  );
  // Semgrep exits 0 even with broken rules, so surface execution errors explicitly.
  if (errors.length > 0) {
    throw new Error(`Semgrep reported errors: ${errors.map((e: Json) => e.message?.text).join(' | ')}`);
  }

  const rules = new Map<string, Json>((run?.tool?.driver?.rules ?? []).map((r: Json) => [r.id, r]));

  return (run?.results ?? []).map((result: Json): Finding => {
    const rule = rules.get(result.ruleId) ?? {};
    const tags: string[] = rule.properties?.tags ?? [];
    const { uri, line } = region(result);
    const file = toRelativePath(uri, root);
    const confTag = tags.find((t) => /CONFIDENCE$/.test(t));
    const confidence = confTag?.split(' ')[0].toLowerCase() as Confidence | undefined;
    const owasp = tags.filter((t) => t.startsWith('OWASP-') && t.includes(':2021')).map((t) => t.slice(6));

    return {
      id: fingerprint(root, 'semgrep', result.ruleId, file, line),
      tool: result.ruleId.includes('react-sast-') ? 'semgrep-custom' : 'semgrep',
      ruleId: result.ruleId,
      message: result.message?.text ?? '',
      file,
      line,
      severity: levelToSeverity(result.level ?? rule.defaultConfiguration?.level),
      confidence,
      cwe: cweIds(tags),
      owasp,
    };
  });
}

export function parseEslint(sarif: Json, root: string): Finding[] {
  const run = sarif.runs?.[0];
  const map = cweMap.eslint as Record<
    string,
    { cwe: string[]; owasp: string[]; severity: Severity; confidence: Confidence }
  >;

  return (run?.results ?? [])
    .filter((r: Json) => r.ruleId)
    .map((result: Json): Finding => {
      const { uri, line } = region(result);
      const file = toRelativePath(uri, root);
      const meta = map[result.ruleId];
      return {
        id: fingerprint(root, 'eslint', result.ruleId, file, line),
        tool: 'eslint',
        ruleId: result.ruleId,
        message: result.message?.text ?? '',
        file,
        line,
        severity: meta?.severity ?? 'low',
        confidence: meta?.confidence,
        cwe: meta?.cwe ?? [],
        owasp: meta?.owasp ?? [],
      };
    });
}

export function parseGitleaks(sarif: Json, root: string): Finding[] {
  const run = sarif.runs?.[0];
  return (run?.results ?? []).map((result: Json): Finding => {
    const { uri, line } = region(result);
    const file = toRelativePath(uri, root);
    return {
      id: fingerprint(root, 'gitleaks', result.ruleId, file, line),
      tool: 'gitleaks',
      ruleId: result.ruleId,
      message: result.message?.text ?? '',
      file,
      line,
      severity: 'high',
      confidence: 'high',
      cwe: ['CWE-798'],
      owasp: ['A07:2021-Identification and Authentication Failures'],
    };
  });
}

function npmSeverity(s: string): Severity {
  if (s === 'moderate') return 'medium';
  if (s === 'critical' || s === 'high' || s === 'low') return s;
  return 'info';
}

export function parseNpmAudit(audit: Json): Finding[] {
  const findings = new Map<string, Finding>();

  for (const vuln of Object.values<Json>(audit.vulnerabilities ?? {})) {
    for (const via of vuln.via ?? []) {
      // String entries only point at another vulnerable package; the advisory lives on that entry.
      if (typeof via === 'string') continue;
      const advisory = String(via.url ?? '').split('/').pop() || String(via.source ?? via.title);
      const key = `${via.name}:${advisory}`;
      if (findings.has(key)) continue;
      findings.set(key, {
        id: `npm-audit:${key}`,
        tool: 'npm-audit',
        ruleId: advisory,
        message: `${via.name}: ${via.title} (${via.range ?? 'n/a'})`,
        file: 'package-lock.json',
        line: 0,
        severity: npmSeverity(via.severity),
        confidence: 'high',
        cwe: (via.cwe ?? []) as string[],
        owasp: ['A06:2021-Vulnerable and Outdated Components'],
        package: via.name,
      });
    }
  }
  return [...findings.values()];
}

// Minimal SARIF so npm audit results can also be shown in the GitHub Security tab.
export function toSarif(findings: Finding[], toolName: string): Json {
  const rules = [...new Set(findings.map((f) => f.ruleId))].map((id) => ({ id, name: id }));
  const level = (s: Severity) => (s === 'critical' || s === 'high' ? 'error' : s === 'medium' ? 'warning' : 'note');
  return {
    version: '2.1.0',
    $schema: 'https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json',
    runs: [
      {
        tool: { driver: { name: toolName, rules } },
        results: findings.map((f) => ({
          ruleId: f.ruleId,
          level: level(f.severity),
          message: { text: f.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: Math.max(f.line, 1) },
              },
            },
          ],
          partialFingerprints: { primaryLocationLineHash: f.id },
        })),
      },
    ],
  };
}
