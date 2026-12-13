import { appendFileSync, copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadCatalog, loadTriage } from './catalog.js';
import { evaluateGate, gateSummary, type GateMode } from './gate.js';
import { classify } from './match.js';
import { computeAnalysis } from './metrics.js';
import { parseEslint, parseGitleaks, parseNpmAudit, parseSemgrep, toSarif } from './normalize.js';
import { renderCatalog, renderFindings } from './render.js';
import type { ClassifiedFinding, Finding } from './types.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const REPORTS = path.resolve(ROOT, process.env.REPORTS_DIR ?? 'reports');
const required = new Set((process.env.REQUIRED_TOOLS ?? '').split(',').filter(Boolean));

const readJson = <T>(file: string): T => JSON.parse(readFileSync(file, 'utf8')) as T;
const writeJson = (file: string, data: unknown) => {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, JSON.stringify(data, null, 2) + '\n');
};

function loadIfPresent(name: string, tool: string): unknown | undefined {
  const file = path.join(REPORTS, name);
  if (existsSync(file)) return readJson(file);
  if (required.has(tool)) throw new Error(`Required scan output missing: ${file}`);
  console.warn(`! ${name} not found, skipping ${tool}`);
  return undefined;
}

function normalize(): Finding[] {
  const findings: Finding[] = [];

  const semgrep = loadIfPresent('semgrep.sarif', 'semgrep');
  if (semgrep) findings.push(...parseSemgrep(semgrep, ROOT));

  const eslint = loadIfPresent('eslint.sarif', 'eslint');
  if (eslint) findings.push(...parseEslint(eslint, ROOT));

  const gitleaks = loadIfPresent('gitleaks.sarif', 'gitleaks');
  if (gitleaks) findings.push(...parseGitleaks(gitleaks, ROOT));

  const audit = loadIfPresent('npm-audit.json', 'npm-audit');
  if (audit) {
    const npm = parseNpmAudit(audit);
    writeJson(path.join(REPORTS, 'npm-audit.sarif'), toSarif(npm, 'npm-audit'));
    findings.push(...npm);
  }

  writeJson(path.join(REPORTS, 'findings.json'), findings);
  console.log(`normalized ${findings.length} findings`);
  return findings;
}

function baselineIds(): Set<string> | undefined {
  const file = process.env.GATE_BASELINE;
  if (!file) return undefined;
  const abs = path.resolve(ROOT, file);
  if (!existsSync(abs)) throw new Error(`GATE_BASELINE not found: ${abs}`);
  return new Set(readJson<Finding[]>(abs).map((f) => f.id));
}

function analyze(findings: Finding[]): ClassifiedFinding[] {
  const catalog = loadCatalog(ROOT);
  const classified = classify(findings, catalog, loadTriage(ROOT), baselineIds());
  const analysis = computeAnalysis(classified, catalog);
  writeJson(path.join(REPORTS, 'classified.json'), classified);
  writeJson(path.join(REPORTS, 'analysis.json'), analysis);

  console.table(
    analysis.perTool.map((m) => ({
      tool: m.tool,
      findings: m.total,
      tp: m.tp + m.tpExtra,
      fpDecoy: m.fpDecoy,
      fpOther: m.fpOther,
      unreviewed: m.unreviewed,
      found: `${m.detected.length}/${m.scopeTotal}`,
    })),
  );
  console.log(
    `combined: ${analysis.combined.detected.length}/${analysis.combined.total} seeded vulnerabilities detected`,
  );
  return classified;
}

function render(classified: ClassifiedFinding[]): void {
  const catalog = loadCatalog(ROOT);
  const analysis = computeAnalysis(classified, catalog);
  mkdirSync(path.join(ROOT, 'docs'), { recursive: true });
  writeFileSync(path.join(ROOT, 'docs/vulnerability-catalog.md'), renderCatalog(catalog));
  writeFileSync(path.join(ROOT, 'docs/midterm-findings.md'), renderFindings(analysis, classified, catalog));
  console.log('rendered docs/vulnerability-catalog.md and docs/midterm-findings.md');
}

function gate(classified: ClassifiedFinding[]): void {
  const mode = (process.env.GATE_MODE ?? 'warn') as GateMode;
  const result = evaluateGate(classified, mode, Boolean(process.env.GATE_BASELINE));
  const summary = gateSummary(result);
  console.log(summary);
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary + '\n');
  if (result.failed) process.exit(1);
}

function snapshot(name: string): void {
  const dir = path.join(ROOT, 'reports/snapshots', name);
  mkdirSync(dir, { recursive: true });
  for (const f of ['findings.json', 'classified.json', 'analysis.json']) {
    copyFileSync(path.join(REPORTS, f), path.join(dir, f));
  }
  console.log(`snapshot written to ${path.relative(ROOT, dir)}`);
}

const loadClassified = () => readJson<ClassifiedFinding[]>(path.join(REPORTS, 'classified.json'));

const command = process.argv[2];
switch (command) {
  case 'normalize':
    normalize();
    break;
  case 'analyze':
    analyze(readJson<Finding[]>(path.join(REPORTS, 'findings.json')));
    break;
  case 'render':
    render(loadClassified());
    break;
  case 'gate':
    gate(loadClassified());
    break;
  case 'snapshot':
    snapshot(process.argv[3] ?? 'baseline');
    break;
  case 'all': {
    const classified = analyze(normalize());
    render(classified);
    gate(classified);
    break;
  }
  default:
    console.error('usage: cli.ts <normalize|analyze|render|gate|snapshot [name]|all>');
    process.exit(2);
}
