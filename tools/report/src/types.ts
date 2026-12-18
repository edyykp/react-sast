export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Confidence = 'high' | 'medium' | 'low';

// semgrep-custom = rules from .semgrep/ (written by us); semgrep = registry rulesets only.
export type Tool =
  | 'semgrep'
  | 'semgrep-custom'
  | 'codeql'
  | 'eslint'
  | 'gitleaks'
  | 'npm-audit'
  | 'osv'
  | 'hadolint'
  | 'trivy';

export const ALL_TOOLS: Tool[] = [
  'semgrep',
  'semgrep-custom',
  'codeql',
  'eslint',
  'gitleaks',
  'npm-audit',
  'osv',
  'hadolint',
  'trivy',
];

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export interface Finding {
  id: string;
  tool: Tool;
  ruleId: string;
  message: string;
  file: string;
  line: number;
  severity: Severity;
  confidence?: Confidence;
  cwe: string[];
  owasp: string[];
  // npm-audit only: the vulnerable package name.
  package?: string;
}

export type Category = 'client' | 'server' | 'secret' | 'dep' | 'iac';

export interface CatalogEntry {
  id: string;
  type: 'vuln' | 'safe';
  title: string;
  file: string;
  marker?: boolean;
  packages?: string[];
  cwe: string[];
  owasp?: string;
  severity?: Severity;
  category: Category;
  // `fixed` after remediation: findings that still hit the location are reported as residual.
  status?: 'open' | 'fixed';
  fix?: string;
  // Filled by the loader: 1-based lines containing the `VULN-XX` / `SAFE-XX` marker.
  markerLines: number[];
}

// Where a finding landed relative to the ground truth.
// residual = location of a vulnerability that has been fixed but a scanner still reports.
export type MatchKind = 'tp' | 'fp-decoy' | 'residual' | 'unmatched';

export type TriageVerdict = 'tp' | 'fp' | 'accepted';

export interface TriageRule {
  tool: Tool;
  rule: string;
  file?: string;
  line?: number;
  verdict: TriageVerdict;
  note: string;
  // Re-attribute the finding to this catalog entry (marks it as residual on that fixed vulnerability).
  entry?: string;
}

// Final classification after ground truth + manual triage.
// accepted = a real issue that is consciously left in place (e.g. a rotated secret in immutable Git history).
export type FinalVerdict = 'tp' | 'tp-extra' | 'fp' | 'accepted' | 'unreviewed';

export interface ClassifiedFinding extends Finding {
  match: MatchKind;
  entryId?: string;
  verdict: FinalVerdict;
  triageNote?: string;
  // True when the finding is absent from the baseline snapshot (used by the PR gate).
  isNew?: boolean;
}
