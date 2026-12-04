import { useEffect, useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";

import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Card } from "../components/ui/card";
import { Input } from "../components/ui/input";
import { Table, TableRow } from "../components/ui/table";
import { PageHeader } from "../components/shared/page-header";
import { DashboardLayout } from "../layouts/dashboard-layout";
import { deleteScan, getScanDetail, listScans, type ScanDetail, type ScanRecord } from "../services/api/scans";

export function ScanHistoryPage() {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [query, setQuery] = useState("");
  const [apiType, setApiType] = useState("All API types");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [detail, setDetail] = useState<ScanDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const requestedScanId = searchParams.get("scan");

  useEffect(() => {
    let active = true;
    listScans()
      .then(data => {
        if (active) setScans(data);
      })
      .catch(reason => {
        if (active) setError(reason instanceof Error ? reason.message : "Could not load scans.");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    if (!requestedScanId || !scans.some(scan => scan.id === requestedScanId)) return;
    let active = true;
    setDetailLoading(true);
    setDetailError(null);
    getScanDetail(requestedScanId)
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
  }, [requestedScanId, scans]);

  const rows = useMemo(() => scans.filter(scan => {
    const matchesName = scan.target_api_name.toLowerCase().includes(query.trim().toLowerCase());
    const matchesType = apiType === "All API types" || scan.target_api_type.toLowerCase() === apiType.toLowerCase();
    return matchesName && matchesType;
  }), [scans, query, apiType]);

  function viewScan(scanId: string) {
    setSearchParams({ scan: scanId });
  }

  function closeDetail() {
    setDetail(null);
    setDetailError(null);
    setSearchParams({});
  }

  async function removeScan(scan: ScanRecord) {
    setDeletingId(scan.id);
    setError(null);
    try {
      await deleteScan(scan.id);
      setScans(current => current.filter(item => item.id !== scan.id));
      if (requestedScanId === scan.id) closeDetail();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not delete the scan.");
    } finally {
      setDeletingId(null);
    }
  }

  return <DashboardLayout>
    <PageHeader title="Scan History" description="Review persisted scans and captured test evidence." action={<Button onClick={() => navigate("/new-scan")}>New Scan</Button>} />
    {error && <p role="alert" className="mb-4 rounded-xl border border-rose-400/20 bg-rose-400/5 p-4 text-sm text-rose-200">{error}</p>}
    {(detailLoading || detail || detailError) && <Card className="mb-4 p-5">
      <div className="mb-4 flex items-center justify-between gap-3">
        <h3 className="text-base font-semibold">{detail?.target_api_name ?? "Scan details"}</h3>
        <Button variant="outline" className="h-8 px-3 text-xs" onClick={closeDetail}>Close</Button>
      </div>
      {detailLoading && <p role="status" className="text-sm text-muted">Loading scan details...</p>}
      {detailError && <p role="alert" className="text-sm text-rose-200">{detailError}</p>}
      {detail && <div>
        <p className="mb-4 text-sm text-muted">{detail.target_api_type} · {new Date(detail.scanned_at).toLocaleString()} · {detail.total_findings} findings · max risk {detail.max_risk_score}/100</p>
        {detail.findings.length === 0 ? <p className="text-sm text-muted">No findings or controlled test evidence are attached to this scan.</p> : <div className="space-y-4">
          {detail.findings.map(finding => <section key={finding.id} className="rounded-lg border border-line p-4">
            <div className="flex flex-wrap items-center gap-2"><Badge className={finding.severity.toLowerCase() === "info" ? "bg-sky-400/10 text-sky-300" : "bg-amber-400/10 text-amber-300"}>{finding.severity}</Badge><h4 className="font-medium">{finding.vulnerability_type}</h4></div>
            <p className="mt-2 font-mono text-xs text-slate-300">{finding.endpoint}</p>
            <p className="mt-2 text-sm text-muted">{finding.remediation}</p>
            <h5 className="mt-4 text-xs font-semibold uppercase tracking-wide text-muted">Captured evidence</h5>
            <pre className="mt-2 max-h-80 overflow-auto rounded-md bg-slate-950/60 p-3 text-xs text-slate-300">{JSON.stringify(finding.evidence, null, 2)}</pre>
            {finding.risk_assessment && <div className="mt-3 text-sm text-muted">
              <p>Risk assessment: {finding.risk_assessment.risk_level} ({finding.risk_assessment.risk_score}/100)</p>
              {finding.risk_assessment.advisories.length > 0 && <ul className="mt-2 list-inside list-disc">{finding.risk_assessment.advisories.map((advisory, index) => <li key={`${advisory.provider}-${index}`}>{advisory.provider}: {advisory.recommendation}</li>)}</ul>}
            </div>}
          </section>)}
        </div>}
      </div>}
    </Card>}
    <Card className="overflow-hidden">
      <div className="flex flex-wrap gap-3 border-b border-line p-5">
        <Input value={query} onChange={event => setQuery(event.target.value)} placeholder="Search scan name..." className="max-w-sm" />
        <select aria-label="Filter by API type" value={apiType} onChange={event => setApiType(event.target.value)} className="h-10 rounded-lg border border-line bg-slate-900 px-3 text-sm text-slate-300">
          <option>All API types</option><option>REST</option><option>GraphQL</option>
        </select>
      </div>
      {loading ? <p role="status" className="p-6 text-sm text-muted">Loading scans...</p> : rows.length === 0 ? <p className="p-6 text-sm text-muted">{scans.length === 0 ? "No scans have been recorded yet." : "No scans match these filters."}</p> : <div className="overflow-x-auto">
        <Table className="min-w-[800px]">
          <thead className="bg-slate-950/25 text-xs uppercase tracking-wide text-muted"><tr>{["Scan Name", "Date", "API Type", "Risk Score", "Critical Findings", "Status", "Actions"].map(title => <th key={title} className="px-5 py-3 text-left font-medium">{title}</th>)}</tr></thead>
          <tbody>{rows.map(scan => <TableRow key={scan.id}>
            <td className="px-5 py-4 font-medium">{scan.target_api_name}</td>
            <td className="px-5 py-4 text-muted">{new Date(scan.scanned_at).toLocaleString()}</td>
            <td className="px-5 py-4">{scan.target_api_type}</td>
            <td className="px-5 py-4"><Badge className={scan.max_risk_score > 70 ? "bg-rose-400/10 text-rose-300" : scan.max_risk_score > 0 ? "bg-emerald-400/10 text-emerald-300" : "bg-slate-400/10 text-slate-300"}>{scan.max_risk_score}/100</Badge></td>
            <td className="px-5 py-4">{scan.critical_findings}</td>
            <td className="px-5 py-4"><span className="text-accent">●</span> <span className="text-slate-300">{scan.status}</span></td>
            <td className="px-5 py-4"><div className="flex gap-2"><Button variant="outline" className="h-8 px-3 text-xs" onClick={() => viewScan(scan.id)}>View</Button><Button variant="ghost" className="h-8 px-3 text-xs text-rose-300" disabled={deletingId === scan.id} onClick={() => void removeScan(scan)}>{deletingId === scan.id ? "Deleting..." : "Delete"}</Button></div></td>
          </TableRow>)}</tbody>
        </Table>
      </div>}
      {!loading && scans.length > 0 && <div className="border-t border-line p-4 text-sm text-muted">Showing {rows.length} of {scans.length} scans</div>}
    </Card>
  </DashboardLayout>;
}
