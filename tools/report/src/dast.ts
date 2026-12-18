type Json = any; // eslint-disable-line @typescript-eslint/no-explicit-any

export interface DastAlert {
  name: string;
  risk: 'high' | 'medium' | 'low' | 'info';
  count: number;
}

export interface DastSummary {
  high: number;
  medium: number;
  low: number;
  info: number;
  alerts: DastAlert[];
}

const RISK = ['info', 'low', 'medium', 'high'] as const;

// Summarises a ZAP baseline JSON report (riskcode 0 = informational ... 3 = high).
export function summarizeZap(report: Json): DastSummary {
  const alerts: DastAlert[] = (report.site ?? [])
    .flatMap((site: Json) => site.alerts ?? [])
    .map((a: Json): DastAlert => ({
      name: String(a.name),
      risk: RISK[Number(a.riskcode)] ?? 'info',
      count: Number(a.count ?? 1),
    }))
    .sort((a: DastAlert, b: DastAlert) => RISK.indexOf(b.risk) - RISK.indexOf(a.risk) || a.name.localeCompare(b.name));

  const total = (risk: DastAlert['risk']) => alerts.filter((a) => a.risk === risk).length;
  return { high: total('high'), medium: total('medium'), low: total('low'), info: total('info'), alerts };
}
