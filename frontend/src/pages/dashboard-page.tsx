import { useEffect, useState } from "react";

import { CriticalFindingsTable } from "../components/dashboard/critical-findings-table";
import { KpiCard } from "../components/dashboard/kpi-card";
import { PipelineStatusCard } from "../components/dashboard/pipeline-status-card";
import { RecentScansTable } from "../components/dashboard/recent-scans-table";
import { RiskTrendChart } from "../components/dashboard/risk-trend-chart";
import { SeverityChart } from "../components/dashboard/severity-chart";
import { DashboardLayout } from "../layouts/dashboard-layout";
import { fetchDashboardSummary, type DashboardSummary } from "../services/api/scans";
import type { KpiMetric } from "../types/dashboard";

export function DashboardPage() {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    fetchDashboardSummary()
      .then(data => {
        if (active) setSummary(data);
      })
      .catch(reason => {
        if (active) setError(reason instanceof Error ? reason.message : "Could not load dashboard data.");
      });
    return () => { active = false; };
  }, []);

  if (error) {
    return <DashboardLayout><p role="alert" className="rounded-xl border border-rose-400/20 bg-rose-400/5 p-5 text-sm text-rose-200">{error}</p></DashboardLayout>;
  }
  if (!summary) {
    return <DashboardLayout><p role="status" className="py-8 text-sm text-muted">Loading dashboard data...</p></DashboardLayout>;
  }

  const kpiMetrics: KpiMetric[] = [
    { label: "APIs Scanned", value: String(summary.apis_scanned), trend: "Persisted scans", tone: "emerald" },
    { label: "Total Findings", value: String(summary.total_findings), trend: "Across completed scans", tone: "violet" },
    { label: "Critical Findings", value: String(summary.critical_findings), trend: "Persisted critical findings", tone: "rose" },
    { label: "Average Risk Score", value: String(summary.average_risk_score), trend: "Across completed scans", tone: "amber" }
  ];

  return <DashboardLayout><div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">{kpiMetrics.map(metric => <KpiCard key={metric.label} metric={metric} />)}</div><div className="mt-4 grid gap-4 xl:grid-cols-[1.35fr_0.9fr]"><SeverityChart severityBreakdown={summary.severity_breakdown} totalFindings={summary.total_findings} criticalFindings={summary.critical_findings} /><RiskTrendChart riskTrend={summary.risk_trend} /></div><div className="mt-4"><RecentScansTable scans={summary.recent_scans} /></div><div className="mt-4 grid gap-4 xl:grid-cols-[1.35fr_0.9fr]"><CriticalFindingsTable findings={summary.recent_findings} /><PipelineStatusCard /></div></DashboardLayout>;
}
