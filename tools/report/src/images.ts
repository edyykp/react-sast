export interface ImageSummary {
  critical: number;
  high: number;
  fixable: number;
}

type Json = any; // eslint-disable-line @typescript-eslint/no-explicit-any

// Counts HIGH/CRITICAL vulnerabilities in a `trivy image --format json` report.
export function summarizeTrivyImage(report: Json): ImageSummary {
  const vulns: Json[] = (report.Results ?? []).flatMap((r: Json) => r.Vulnerabilities ?? []);
  return {
    critical: vulns.filter((v) => v.Severity === 'CRITICAL').length,
    high: vulns.filter((v) => v.Severity === 'HIGH').length,
    fixable: vulns.filter((v) => v.FixedVersion).length,
  };
}
