import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";

import { Card } from "../ui/card";

const colors = { Critical: "#fb7185", High: "#f59e0b", Medium: "#8b5cf6", Low: "#38bdf8" };

export function SeverityChart({ severityBreakdown, totalFindings, criticalFindings }: {
  severityBreakdown: Record<"Critical" | "High" | "Medium" | "Low", number>;
  totalFindings: number;
  criticalFindings: number;
}) {
  const severityData = Object.entries(severityBreakdown).map(([name, value]) => ({
    name,
    value,
    color: colors[name as keyof typeof colors]
  }));
  const hasFindings = severityData.some(item => item.value > 0);
  return <Card className="min-h-[360px] p-5 sm:p-6"><div><p className="text-base font-semibold">Severity Distribution</p><p className="mt-1 text-sm text-muted">Findings grouped by impact level</p></div>{!hasFindings ? <p className="mt-8 text-sm text-muted">No severity-classified findings are available yet.</p> : <div className="mt-2 flex h-56 items-center"><ResponsiveContainer width="58%" height="100%"><PieChart><Pie data={severityData} dataKey="value" nameKey="name" innerRadius={58} outerRadius={82} paddingAngle={4} stroke="none">{severityData.map(item => <Cell key={item.name} fill={item.color} />)}</Pie><Tooltip contentStyle={{ background: "#111720", border: "1px solid #263142", borderRadius: 12 }} /></PieChart></ResponsiveContainer><div className="space-y-3">{severityData.map(item => <div key={item.name} className="flex min-w-28 items-center justify-between gap-5 text-sm"><span className="flex items-center gap-2 text-slate-300"><i className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: item.color }} />{item.name}</span><span className="font-medium text-white">{item.value}</span></div>)}</div></div>}<div className="border-t border-line pt-4 text-sm text-muted"><span className="font-medium text-slate-100">{totalFindings} total findings</span><span className="mx-2">·</span>{criticalFindings} critical</div></Card>;
}
