import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";

import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Card } from "../components/ui/card";
import { PageHeader } from "../components/shared/page-header";
import { DashboardLayout } from "../layouts/dashboard-layout";
import {
  fetchScanReport,
  getReportDownloadUrl,
  getScanDetail,
  listScans,
  type ScanDetail,
  type ScanRecord,
  type ScanReport,
} from "../services/api/scans";

const CONTROLLED_TEST_NOTICE = "TEST EVIDENCE — NOT A VULNERABILITY VERDICT";

function isControlledTestEvidence(vulnerabilityType: string): boolean {
  return vulnerabilityType.toLowerCase().includes("controlled bola test evidence");
}

function riskBadgeClass(score: number): string {
  if (score > 70) return "bg-rose-400/10 text-rose-300";
  if (score > 0) return "bg-emerald-400/10 text-emerald-300";
  return "bg-slate-400/10 text-slate-300";
}

export function ReportsPage() {
  const navigate = useNavigate();
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const [scansLoading, setScansLoading] = useState(true);
  const [scansError, setScansError] = useState<string | null>(null);
  const [detail, setDetail] = useState<ScanDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [showReport, setShowReport] = useState(false);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [reportLoading, setReportLoading] = useState(false);
  const [reportError, setReportError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    listScans()
      .then(data => {
        if (!active) return;
        setScans(data);
        setSelectedScanId(data[0]?.id ?? null);
      })
      .catch(reason => {
        if (active) setScansError(reason instanceof Error ? reason.message : "Could not load scans.");
      })
      .finally(() => {
        if (active) setScansLoading(false);
      });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    if (!selectedScanId) {
      setDetail(null);
      return;
    }
    let active = true;
    setDetail(null);
    setDetailLoading(true);
    setDetailError(null);
    getScanDetail(selectedScanId)
      .then(data => {
        if (active) setDetail(data);
      })
      .catch(reason => {
        if (active) setDetailError(reason instanceof Error ? reason.message : "Could not load scan details.");
      })
      .finally(() => {
        if (active) setDetailLoading(false);
      });
    return () => { active = false; };
  }, [selectedScanId]);

  useEffect(() => {
    if (!showReport || !selectedScanId) return;
    let active = true;
    setReport(null);
    setReportError(null);
    setReportLoading(true);
    fetchScanReport(selectedScanId)
      .then(data => {
        if (active) setReport(data);
      })
      .catch(reason => {
        if (active) setReportError(reason instanceof Error ? reason.message : "Could not load the report.");
      })
      .finally(() => {
        if (active) setReportLoading(false);
      });
    return () => { active = false; };
  }, [selectedScanId, showReport]);

  const selectedScan = scans.find(scan => scan.id === selectedScanId) ?? null;
  const advisoryCount = detail?.findings.reduce(
    (count, finding) => count + (finding.risk_assessment?.advisories.length ?? 0),
    0,
  ) ?? 0;
  const hasControlledTestEvidence = detail?.findings.some(finding =>
    isControlledTestEvidence(finding.vulnerability_type),
  ) ?? false;

  return <DashboardLayout>
    <PageHeader title="Security Reports" description="Review persisted scan evidence and download report deliverables." />
    {scansError && <p role="alert" className="mb-4 rounded-xl border border-rose-400/20 bg-rose-400/5 p-4 text-sm text-rose-200">{scansError}</p>}
    {scansLoading ? <p role="status" className="py-8 text-sm text-muted">Loading persisted scans...</p> : scans.length === 0 ? <Card className="p-8 text-center">
      <h2 className="text-lg font-semibold">No reports yet</h2>
      <p className="mt-2 text-sm text-muted">Run a scan to create a persisted report and downloadable deliverables.</p>
      <Button className="mt-5" onClick={() => navigate("/new-scan")}>Start a New Scan</Button>
    </Card> : <div className="grid gap-4 xl:grid-cols-[0.8fr_1.2fr]">
      <div className="space-y-3">
        {scans.map(scan => <button
          key={scan.id}
          onClick={() => {
            setShowReport(false);
            setSelectedScanId(scan.id);
          }}
          className={`w-full rounded-2xl border p-5 text-left transition-colors ${selectedScanId === scan.id ? "border-emerald-400/50 bg-emerald-400/[0.06]" : "border-line bg-panel hover:bg-slate-800/70"}`}
        >
          <p className="font-medium">{scan.target_api_name}</p>
          <p className="mt-2 text-sm text-muted">{new Date(scan.scanned_at).toLocaleString()}</p>
          <div className="mt-3 flex items-center justify-between gap-2 text-sm">
            <span className="text-muted">{scan.target_api_type}</span>
            <Badge className={riskBadgeClass(scan.max_risk_score)}>Risk {scan.max_risk_score}/100</Badge>
          </div>
        </button>)}
      </div>
      <Card className="p-6">
        {selectedScan && <>
          <p className="text-xs font-medium uppercase tracking-[0.18em] text-accent">Selected scan</p>
          <h2 className="mt-2 text-xl font-semibold">{selectedScan.target_api_name}</h2>
          <p className="mt-2 text-sm text-muted">{selectedScan.target_api_type} · {new Date(selectedScan.scanned_at).toLocaleString()}</p>
          {detailLoading && <p role="status" className="mt-6 text-sm text-muted">Loading scan details...</p>}
          {detailError && <p role="alert" className="mt-6 text-sm text-rose-200">{detailError}</p>}
          {detail && <div className="mt-7">
            {hasControlledTestEvidence && <p className="mb-5 rounded-xl border border-sky-400/30 bg-sky-400/5 p-4 text-sm text-sky-100">
              <strong className="block">{CONTROLLED_TEST_NOTICE}</strong>
              <span className="mt-1 block">Captured HTTP responses are informational evidence for manual review, not an automated vulnerability verdict.</span>
            </p>}
            <div className="grid gap-3 sm:grid-cols-3">
              <div className="rounded-xl border border-line bg-slate-900/50 p-4"><p className="text-xs text-muted">Findings</p><p className="mt-2 text-2xl font-semibold">{detail.total_findings}</p></div>
              <div className="rounded-xl border border-line bg-slate-900/50 p-4"><p className="text-xs text-muted">Risk Score</p><p className="mt-2 text-2xl font-semibold">{detail.max_risk_score}/100</p></div>
              <div className="rounded-xl border border-line bg-slate-900/50 p-4"><p className="text-xs text-muted">Advisories</p><p className="mt-2 text-2xl font-semibold">{advisoryCount}</p></div>
            </div>
          </div>}
          <div className="mt-7 flex flex-wrap gap-3">
            <Button onClick={() => setShowReport(value => !value)} disabled={detailLoading || Boolean(detailError)}>
              {showReport ? "Hide Report" : "View Report"}
            </Button>
            <a className="inline-flex h-10 items-center justify-center rounded-lg border border-line px-4 text-sm font-medium text-slate-200 transition-colors hover:bg-slate-800" href={getReportDownloadUrl(selectedScan.id, "json")} download>
              Download JSON
            </a>
            <a className="inline-flex h-10 items-center justify-center rounded-lg border border-line px-4 text-sm font-medium text-slate-200 transition-colors hover:bg-slate-800" href={getReportDownloadUrl(selectedScan.id, "markdown")} download>
              Download Markdown
            </a>
          </div>
          {showReport && <div className="mt-7 border-t border-line pt-6">
            <h3 className="text-lg font-semibold">Structured report preview</h3>
            {reportLoading && <p role="status" className="mt-4 text-sm text-muted">Loading report...</p>}
            {reportError && <p role="alert" className="mt-4 text-sm text-rose-200">{reportError}</p>}
            {report?.scan_id === selectedScan.id && <div className="mt-4 space-y-5">
              <p className="text-sm text-muted">{report.disclaimer}</p>
              <p className="text-xs text-muted">Generated {new Date(report.generated_at).toLocaleString()} · {report.summary.recorded_items} recorded items</p>
              {report.findings.length === 0 ? <p className="text-sm text-muted">No findings or controlled test evidence are attached to this scan.</p> : report.findings.map((finding, index) => <section key={`${finding.vulnerability_type}-${finding.endpoint}-${index}`} className="rounded-xl border border-line bg-slate-900/40 p-4">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge className={finding.severity.toLowerCase() === "info" ? "bg-sky-400/10 text-sky-300" : "bg-amber-400/10 text-amber-300"}>{finding.severity}</Badge>
                  <h4 className="font-medium">{finding.vulnerability_type}</h4>
                </div>
                {isControlledTestEvidence(finding.vulnerability_type) && <p className="mt-3 rounded-lg border border-sky-400/30 bg-sky-400/5 p-3 text-sm font-semibold text-sky-100">{CONTROLLED_TEST_NOTICE} — captured evidence for manual review only.</p>}
                <p className="mt-3 font-mono text-xs text-slate-300">{finding.endpoint}</p>
                <p className="mt-2 text-sm text-muted">{finding.remediation}</p>
                <h5 className="mt-4 text-xs font-semibold uppercase tracking-wide text-muted">Captured evidence</h5>
                <pre className="mt-2 max-h-80 overflow-auto rounded-md bg-slate-950/60 p-3 text-xs text-slate-300">{JSON.stringify(finding.evidence, null, 2)}</pre>
                {finding.risk_assessment && <div className="mt-4 space-y-3 text-sm">
                  <p>Risk assessment: {finding.risk_assessment.risk_level} ({finding.risk_assessment.risk_score}/100)</p>
                  {finding.risk_assessment.cloud_recommendations.length > 0 && <div>
                    <h5 className="font-medium">Cloud recommendations</h5>
                    <ul className="mt-2 list-inside list-disc text-muted">{finding.risk_assessment.cloud_recommendations.map((item, itemIndex) => <li key={`${item.provider}-${item.service_name}-${itemIndex}`}>{item.provider} / {item.service_name}: {item.recommendation}</li>)}</ul>
                  </div>}
                  {finding.risk_assessment.advisories.length > 0 && <div>
                    <h5 className="font-medium">Advisories</h5>
                    <ul className="mt-2 space-y-2 text-muted">{finding.risk_assessment.advisories.map((item, itemIndex) => <li key={`${item.provider}-${itemIndex}`}><strong className="text-slate-200">{item.provider}: {item.recommendation}</strong><p>Rationale: {item.rationale}</p><p>Implementation: {item.implementation_guidance}</p><p>Expected benefit: {item.expected_security_benefit}</p></li>)}</ul>
                  </div>}
                </div>}
              </section>)}
            </div>}
          </div>}
        </>}
      </Card>
    </div>}
  </DashboardLayout>;
}
