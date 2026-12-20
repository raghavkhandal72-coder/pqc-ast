export interface Finding {
  algorithm: string; classification: string; column?: number; file: string;
  guidance: string; language: string; line: number; matched_text?: string;
  parameter?: string; rule_id: string; severity: string; snippet?: string;
}
export interface ScanReport { findings: Finding[]; filesScanned?: number }
export type SeverityName = "error" | "warning" | "information" | "hint";
export function severityName(sev: string): SeverityName {
  switch (sev.toLowerCase()) {
    case "critical": case "high": return "error";
    case "medium": return "warning";
    case "low": return "information";
    default: return "hint";
  }
}
export interface MappedDiagnostic {
  file: string; line: number; column: number; length: number;
  severity: SeverityName; message: string; code: string; source: string;
  hoverMarkdown: string;
}
export function mapFinding(f: Finding): MappedDiagnostic {
  const line = Math.max(0, (f.line ?? 1) - 1);
  const column = Math.max(0, (f.column ?? 1) - 1);
  const length = Math.max(1, f.matched_text?.length ?? 1);
  const label = f.parameter ? `${f.algorithm} (${f.parameter})` : f.algorithm;
  return {
    file: f.file, line, column, length,
    severity: severityName(f.severity),
    message: `${label} — ${f.classification}. ${f.guidance}`,
    code: f.rule_id, source: "pqc-ast",
    hoverMarkdown: [
      `**${label}** · \`${f.rule_id}\``, ``,
      `Classification: **${f.classification}** · Severity: **${f.severity}** · Language: ${f.language}`, ``,
      f.guidance,
    ].join("\n"),
  };
}
export function parseReport(stdout: string): ScanReport {
  const parsed = JSON.parse(stdout) as ScanReport;
  if (!Array.isArray(parsed.findings)) throw new Error("pqc-ast JSON missing findings[]");
  return parsed;
}
export function groupByFile(findings: Finding[]): Map<string, MappedDiagnostic[]> {
  const map = new Map<string, MappedDiagnostic[]>();
  for (const f of findings) {
    const d = mapFinding(f);
    const arr = map.get(d.file) ?? []; arr.push(d); map.set(d.file, arr);
  }
  return map;
}
export function summary(findings: Finding[]): string {
  if (findings.length === 0) return "pqc-ast: ✓ no findings";
  const crit = findings.filter(f => ["critical","high"].includes(f.severity.toLowerCase())).length;
  return `pqc-ast: ${findings.length} finding${findings.length === 1 ? "" : "s"} (${crit} high+)`;
}
