import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { parse } from 'yaml';
import type { CatalogEntry, TriageRule } from './types.js';

export function loadCatalog(root: string): CatalogEntry[] {
  const raw = parse(readFileSync(path.join(root, 'ground-truth/vulns.yaml'), 'utf8')) as Omit<
    CatalogEntry,
    'markerLines'
  >[];

  return raw.map((entry) => ({ ...entry, markerLines: findMarkerLines(root, entry) }));
}

function findMarkerLines(root: string, entry: Omit<CatalogEntry, 'markerLines'>): number[] {
  if (entry.marker === false) return [];
  const file = path.join(root, entry.file);
  if (!existsSync(file)) return [];
  const lines: number[] = [];
  readFileSync(file, 'utf8')
    .split('\n')
    .forEach((text, index) => {
      if (new RegExp(`\\b${entry.id}\\b`).test(text)) lines.push(index + 1);
    });
  return lines;
}

export function loadTriage(root: string): TriageRule[] {
  const file = path.join(root, 'triage/triage.yaml');
  if (!existsSync(file)) return [];
  return (parse(readFileSync(file, 'utf8')) as TriageRule[] | null) ?? [];
}

// Line-shift tolerant fingerprint: based on rule, file and the trimmed source line.
export function fingerprint(root: string, tool: string, ruleId: string, file: string, line: number): string {
  let text = `L${line}`;
  const abs = path.join(root, file);
  if (line > 0 && existsSync(abs)) {
    const source = readFileSync(abs, 'utf8').split('\n')[line - 1];
    if (source !== undefined) text = source.trim();
  }
  return createHash('sha1').update([tool, ruleId, file, text].join('\u0000')).digest('hex').slice(0, 16);
}
