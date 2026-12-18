import type { Analysis } from './metrics.js';
import type { DastSummary } from './dast.js';
import type { ImageSummary } from './images.js';
import type { SonarSummary } from './sonar.js';
import type { CatalogEntry, ClassifiedFinding, Tool } from './types.js';

interface Snapshot {
  classified: ClassifiedFinding[];
  analysis: Analysis;
  images?: Record<string, ImageSummary>;
  dast?: Record<string, DastSummary>;
  sonar?: SonarSummary;
}

export interface DastDelta {
  target: string;
  before?: DastSummary;
  after?: DastSummary;
}

export interface ImageDelta {
  image: string;
  before?: ImageSummary;
  after?: ImageSummary;
}

export interface ToolDelta {
  tool: Tool;
  before: number;
  after: number;
  blockingBefore: number;
  blockingAfter: number;
}

export type VulnState = 'fixed' | 'fixed-still-flagged' | 'open';

export interface VulnDelta {
  entry: CatalogEntry;
  detectedBy: Tool[];
  residual: ClassifiedFinding[];
  state: VulnState;
}

export interface Comparison {
  perTool: ToolDelta[];
  totals: { before: number; after: number; blockingBefore: number; blockingAfter: number };
  vulns: VulnDelta[];
  vulnTotal: number;
  fixed: VulnDelta[];
  stillFlagged: VulnDelta[];
  open: VulnDelta[];
  // After-scan findings outside the ground truth that were not in the baseline (code added by the fixes).
  newFindings: ClassifiedFinding[];
  unreviewed: number;
  // Container image CVE counts (Trivy image scan), when both snapshots have them.
  images: ImageDelta[];
  // Passive DAST (ZAP baseline) alerts of the running containers.
  dast: DastDelta[];
  // SonarQube Community analysis (local run), when both snapshots have it.
  sonar?: { before: SonarSummary; after: SonarSummary };
}

const isBlocking = (f: ClassifiedFinding) =>
  (f.severity === 'high' || f.severity === 'critical') && f.verdict !== 'fp' && f.verdict !== 'accepted';

export function compareSnapshots(before: Snapshot, after: Snapshot, catalog: CatalogEntry[]): Comparison {
  const tools = [...new Set([...before.analysis.tools, ...after.analysis.tools])];
  const count = (s: Snapshot, tool: Tool, pred: (f: ClassifiedFinding) => boolean = () => true) =>
    s.classified.filter((f) => f.tool === tool && pred(f)).length;

  const perTool = tools.map((tool): ToolDelta => ({
    tool,
    before: count(before, tool),
    after: count(after, tool),
    blockingBefore: count(before, tool, isBlocking),
    blockingAfter: count(after, tool, isBlocking),
  }));

  const vulns = catalog
    .filter((e) => e.type === 'vuln')
    .map((entry): VulnDelta => {
      const residual = after.classified.filter((f) => f.entryId === entry.id && f.match === 'residual');
      const state: VulnState =
        entry.status !== 'fixed' ? 'open' : residual.length === 0 ? 'fixed' : 'fixed-still-flagged';
      return { entry, detectedBy: before.analysis.coverage[entry.id] ?? [], residual, state };
    });

  const beforeIds = new Set(before.classified.map((f) => f.id));

  return {
    perTool,
    totals: {
      before: before.classified.length,
      after: after.classified.length,
      blockingBefore: before.classified.filter(isBlocking).length,
      blockingAfter: after.classified.filter(isBlocking).length,
    },
    vulns,
    vulnTotal: vulns.length,
    fixed: vulns.filter((v) => v.state === 'fixed'),
    stillFlagged: vulns.filter((v) => v.state === 'fixed-still-flagged'),
    open: vulns.filter((v) => v.state === 'open'),
    newFindings: after.classified.filter((f) => f.match === 'unmatched' && !beforeIds.has(f.id)),
    unreviewed: after.classified.filter((f) => f.verdict === 'unreviewed').length,
    images: [...new Set([...Object.keys(before.images ?? {}), ...Object.keys(after.images ?? {})])].map((image) => ({
      image,
      before: before.images?.[image],
      after: after.images?.[image],
    })),
    dast: [...new Set([...Object.keys(before.dast ?? {}), ...Object.keys(after.dast ?? {})])].map((target) => ({
      target,
      before: before.dast?.[target],
      after: after.dast?.[target],
    })),
    sonar: before.sonar && after.sonar ? { before: before.sonar, after: after.sonar } : undefined,
  };
}
