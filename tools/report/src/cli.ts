import { appendFileSync, copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadCatalog, loadTriage } from './catalog.js';
import { evaluateGate, gateSummary, type GateMode } from './gate.js';
import { classify, triageMatches } from './match.js';
import { computeAnalysis, type Analysis } from './metrics.js';
import { parseCodeql, parseEslint, parseGitleaks, parseHadolint, parseNpmAudit, parseOsv, parseSemgrep, parseTrivy, toSarif } from './normalize.js';
import { renderCatalog, renderComparison, renderFindings } from './render.js';
import { compareSnapshots } from './compare.js';
import { summarizeTrivyImage, type ImageSummary } from './images.js';
import { summarizeZap, type DastSummary } from './dast.js';
import type { SonarSummary } from './sonar.js';
import type { ClassifiedFinding, Finding, Tool } from './types.js';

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
  // A tool counts as having run when its output file exists, even if it reported nothing.
  const ran: Tool[] = [];

  const run = (file: string, tool: Tool, parse: (data: any) => Finding[], extra: Tool[] = []) => {
    const data = loadIfPresent(file, tool);
    if (!data) return;
    ran.push(tool, ...extra);
    findings.push(...parse(data));
  };

  // Semgrep results are split into registry rules and our own custom rules.
  run('semgrep.sarif', 'semgrep', (d) => parseSemgrep(d, ROOT), ['semgrep-custom']);
  run('codeql.sarif', 'codeql', (d) => parseCodeql(d, ROOT));
  run('eslint.sarif', 'eslint', (d) => parseEslint(d, ROOT));
  run('gitleaks.sarif', 'gitleaks', (d) => parseGitleaks(d, ROOT));
  run('npm-audit.json', 'npm-audit', (d) => {
    const npm = parseNpmAudit(d);
    writeJson(path.join(REPORTS, 'npm-audit.sarif'), toSarif(npm, 'npm-audit'));
    return npm;
  });
  run('osv.sarif', 'osv', (d) => parseOsv(d));
  run('hadolint.sarif', 'hadolint', (d) => parseHadolint(d, ROOT));
  run('trivy.sarif', 'trivy', (d) => parseTrivy(d, ROOT));

  writeJson(path.join(REPORTS, 'findings.json'), findings);
  writeJson(path.join(REPORTS, 'tools.json'), ran);
  console.log(`normalized ${findings.length} findings from ${ran.filter((t) => t !== 'semgrep-custom').join(', ')}`);
  return findings;
}

function loadTools(findings: Finding[]): Tool[] {
  const file = path.join(REPORTS, 'tools.json');
  if (existsSync(file)) return readJson<Tool[]>(file);
  return [...new Set(findings.map((f) => f.tool))];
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
  const analysis = computeAnalysis(classified, catalog, loadTools(findings));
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
  const analysis = computeAnalysis(classified, catalog, loadTools(classified));
  const findingsDoc = process.env.FINDINGS_DOC ?? 'docs/scan-findings.md';
  mkdirSync(path.join(ROOT, 'docs'), { recursive: true });
  writeFileSync(path.join(ROOT, 'docs/vulnerability-catalog.md'), renderCatalog(catalog));
  writeFileSync(path.join(ROOT, findingsDoc), renderFindings(analysis, classified, catalog));
  console.log(`rendered docs/vulnerability-catalog.md and ${findingsDoc}`);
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
  for (const f of ['findings.json', 'classified.json', 'analysis.json', 'tools.json']) {
    copyFileSync(path.join(REPORTS, f), path.join(dir, f));
  }
  // Container image CVE counts are not findings (they do not feed the gate); keep them next to the snapshot.
  const images: Record<string, ImageSummary> = {};
  for (const image of ['server', 'client']) {
    const file = path.join(REPORTS, `trivy-image-${image}.json`);
    if (existsSync(file)) images[image] = summarizeTrivyImage(readJson(file));
  }
  if (Object.keys(images).length > 0) writeJson(path.join(dir, 'images.json'), images);
  // Same for the passive ZAP scan of the running containers.
  const dast: Record<string, DastSummary> = {};
  for (const target of ['server', 'client']) {
    const file = path.join(REPORTS, `zap-${target}.json`);
    if (existsSync(file)) dast[target] = summarizeZap(readJson(file));
  }
  if (Object.keys(dast).length > 0) writeJson(path.join(dir, 'dast.json'), dast);
  // SonarQube is run locally with scripts/sonar.sh and writes reports/sonar.json.
  const sonarFile = path.join(REPORTS, 'sonar.json');
  if (existsSync(sonarFile)) copyFileSync(sonarFile, path.join(dir, 'sonar.json'));
  console.log(`snapshot written to ${path.relative(ROOT, dir)}`);
}

function compare(beforeName: string, afterName: string): void {
  const load = (name: string) => {
    const dir = path.join(ROOT, 'reports/snapshots', name);
    const imagesFile = path.join(dir, 'images.json');
    const dastFile = path.join(dir, 'dast.json');
    const sonarFile = path.join(dir, 'sonar.json');
    return {
      classified: readJson<ClassifiedFinding[]>(path.join(dir, 'classified.json')),
      analysis: readJson<Analysis>(path.join(dir, 'analysis.json')),
      images: existsSync(imagesFile) ? readJson<Record<string, ImageSummary>>(imagesFile) : undefined,
      dast: existsSync(dastFile) ? readJson<Record<string, DastSummary>>(dastFile) : undefined,
      sonar: existsSync(sonarFile) ? readJson<SonarSummary>(sonarFile) : undefined,
    };
  };
  const result = compareSnapshots(load(beforeName), load(afterName), loadCatalog(ROOT));
  const out = process.env.COMPARE_DOC ?? 'docs/remediation-results.md';
  writeFileSync(path.join(ROOT, out), renderComparison(result, beforeName, afterName));
  console.log(`rendered ${out}`);
  console.table(
    result.perTool.map((t) => ({
      tool: t.tool,
      before: t.before,
      after: t.after,
      'high+crit before': t.blockingBefore,
      'high+crit after': t.blockingAfter,
    })),
  );
  console.log(
    `seeded vulnerabilities: ${result.fixed.length}/${result.vulnTotal} with no residual findings, ` +
      `${result.stillFlagged.length} still flagged by a scanner`,
  );
}

// Triage rules that match no finding are stale: they would silently mask a future finding with the same rule.
function triageCheck(): void {
  const findings = readJson<Finding[]>(path.join(REPORTS, 'findings.json'));
  const unused = loadTriage(ROOT).filter((rule) => !findings.some((f) => triageMatches(f, rule)));
  for (const rule of unused) {
    const where = rule.file ? ` in ${rule.file}` : '';
    const message = `Unused triage rule: ${rule.tool} ${rule.rule}${where}`;
    console.log(process.env.GITHUB_ACTIONS ? `::warning file=triage/triage.yaml::${message}` : message);
  }
  console.log(unused.length === 0 ? 'all triage rules are in use' : `${unused.length} unused triage rule(s)`);
}

const loadClassified = () => readJson<ClassifiedFinding[]>(path.join(REPORTS, 'classified.json'));

const command = process.argv[2];
switch (command) {
  case 'normalize':
    normalize();
    break;
  case 'triage-check':
    triageCheck();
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
  case 'compare':
    compare(process.argv[3] ?? 'baseline', process.argv[4] ?? 'after');
    break;
  case 'all': {
    const classified = analyze(normalize());
    render(classified);
    gate(classified);
    break;
  }
  default:
    console.error('usage: cli.ts <normalize|analyze|render|gate|snapshot [name]|compare [before] [after]|all>');
    process.exit(2);
}
