import { Badge } from "../ui/badge";
import { Card } from "../ui/card";
import { Table, TableRow } from "../ui/table";
import type { FindingRecord } from "../../services/api/scans";

export function CriticalFindingsTable({ findings }: { findings: FindingRecord[] }) {
  return <Card className="overflow-hidden"><div className="border-b border-line p-5 sm:p-6"><p className="text-base font-semibold">Recent Critical Findings</p><p className="mt-1 text-sm text-muted">Persisted critical and high-severity findings</p></div>{findings.length === 0 ? <p className="p-6 text-sm text-muted">No critical or high-severity findings have been recorded.</p> : <div className="overflow-x-auto"><Table className="min-w-[680px]"><thead className="bg-slate-950/25 text-xs uppercase tracking-wide text-muted"><tr>{["Severity", "Endpoint", "Vulnerability", "Risk Score", "API"].map(label => <th key={label} className="px-5 py-3 text-left font-medium">{label}</th>)}</tr></thead><tbody>{findings.map(finding => <TableRow key={finding.id}><td className="px-5 py-4"><Badge className={finding.severity.toLowerCase() === "critical" ? "bg-rose-400/10 text-rose-300" : "bg-amber-400/10 text-amber-300"}>{finding.severity}</Badge></td><td className="px-5 py-4 font-mono text-xs text-slate-300">{finding.endpoint}</td><td className="px-5 py-4 text-slate-200">{finding.vulnerability_type}</td><td className="px-5 py-4 font-semibold text-slate-100">{finding.risk_assessment?.risk_score ?? 0}/100</td><td className="px-5 py-4 text-sm text-slate-300">{finding.target_api_name}</td></TableRow>)}</tbody></Table></div>}</Card>;
}
