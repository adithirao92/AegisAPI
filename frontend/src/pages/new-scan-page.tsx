import { useEffect, useMemo, useState } from "react";

import { PageHeader } from "../components/shared/page-header";
import { Button } from "../components/ui/button";
import { Card } from "../components/ui/card";
import { Input } from "../components/ui/input";
import { useControlledAiTest } from "../hooks/use-controlled-ai-test";
import { useDiscovery } from "../hooks/use-discovery";
import { DashboardLayout } from "../layouts/dashboard-layout";
import { listAuthProfiles, type AuthenticationProfileResponse } from "../services/api/auth";
import type { DiscoveryFormat, DiscoveredEndpoint } from "../services/api/discovery";

const formats = ["OpenAPI JSON", "OpenAPI YAML", "Swagger", "GraphQL SDL", "GraphQL Introspection"];

function bolaParameters(endpoint: DiscoveredEndpoint | null) {
  if (!endpoint || endpoint.endpoint_type !== "rest" || endpoint.method !== "GET" || !endpoint.path) return [];
  const path = [...endpoint.path.matchAll(/\{([^}]+)\}/g)].map(match => ({ name: match[1], location: "path" as const }));
  const query = endpoint.parameters
    .filter(parameter => parameter.location === "query" && (parameter.name === "id" || parameter.name.endsWith("_id")))
    .map(parameter => ({ name: parameter.name, location: "query" as const }));
  return [...path, ...query];
}

export function NewScanPage() {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [sourceUrl, setSourceUrl] = useState("");
  const [rawSpecification, setRawSpecification] = useState("");
  const [formatHint, setFormatHint] = useState<DiscoveryFormat>("openapi_json");
  const [source, setSource] = useState<"file" | "url" | "text">("file");
  const [inputError, setInputError] = useState<string | null>(null);
  const [selectedEndpointId, setSelectedEndpointId] = useState<string | null>(null);
  const [selectedTargetId, setSelectedTargetId] = useState("");
  const [parameterName, setParameterName] = useState("");
  const [parameterLocation, setParameterLocation] = useState<"path" | "query">("path");
  const [originalValue, setOriginalValue] = useState("");
  const [testValue, setTestValue] = useState("");
  const [authProfiles, setAuthProfiles] = useState<AuthenticationProfileResponse[]>([]);
  const [authProfilesLoading, setAuthProfilesLoading] = useState(true);
  const [authProfilesError, setAuthProfilesError] = useState<string | null>(null);
  const [selectedAuthProfileId, setSelectedAuthProfileId] = useState("");
  const { discover, endpoints, discoveryId, targets, stage: discoveryStage, error: discoveryError } = useDiscovery();
  const { preparedTest, result, stage: aiStage, error: aiError, prepare, execute } = useControlledAiTest();
  const selectedEndpoint = endpoints.find(endpoint => endpoint.id === selectedEndpointId) ?? null;
  const eligibleParameters = useMemo(() => bolaParameters(selectedEndpoint), [selectedEndpoint]);

  useEffect(() => {
    let active = true;
    listAuthProfiles()
      .then(profiles => {
        if (active) setAuthProfiles(profiles);
      })
      .catch(caught => {
        if (active) {
          setAuthProfilesError(caught instanceof Error ? caught.message : "Unable to load authentication profiles.");
        }
      })
      .finally(() => {
        if (active) setAuthProfilesLoading(false);
      });

    return () => {
      active = false;
    };
  }, []);

  const runDiscovery = async () => {
    setInputError(null);
    setSelectedEndpointId(null);
    setSelectedTargetId("");
    setParameterName("");
    if (source === "file") {
      if (!selectedFile) return setInputError("Choose an API specification file to continue.");
      await discover({ content: await selectedFile.text(), filename: selectedFile.name, format_hint: formatHint });
      return;
    }
    if (source === "url") {
      if (!sourceUrl.trim()) return setInputError("Enter an API specification URL to continue.");
      await discover({ source_url: sourceUrl.trim(), format_hint: formatHint });
      return;
    }
    if (!rawSpecification.trim()) return setInputError("Paste an API specification to continue.");
    const extension = formatHint === "openapi_yaml" ? "yaml" : formatHint === "graphql_sdl" ? "graphql" : "json";
    await discover({ content: rawSpecification, filename: `specification.${extension}`, format_hint: formatHint });
  };

  const selectEndpoint = (endpoint: DiscoveredEndpoint) => {
    setSelectedEndpointId(endpoint.id);
    const first = bolaParameters(endpoint)[0];
    setParameterName(first?.name ?? "");
    setParameterLocation(first?.location ?? "path");
  };

  const prepareTest = async () => {
    setInputError(null);
    if (!discoveryId || !selectedEndpoint || !selectedTargetId || !parameterName || !originalValue || !testValue) {
      setInputError("Select an endpoint and target, then provide the original and candidate identifier values.");
      return;
    }
    await prepare({
      discoveryId,
      endpointId: selectedEndpoint.id,
      targetId: selectedTargetId,
      authProfileId: selectedAuthProfileId || undefined,
      values: {
        parameter_name: parameterName,
        parameter_location: parameterLocation,
        original_value: originalValue,
        candidate_test_values: [testValue]
      }
    });
  };

  const displayError = inputError ?? discoveryError ?? aiError ?? authProfilesError;
  const busyStage = discoveryStage ?? aiStage;

  return (
    <DashboardLayout>
      <PageHeader title="Create a new scan" description="Discover endpoints, prepare one controlled BOLA test, then review its evidence." action={<Button onClick={runDiscovery} disabled={Boolean(busyStage)}>{discoveryStage ?? "Discover Endpoints"}</Button>} />
      <div className="grid gap-4 xl:grid-cols-[1.35fr_0.9fr]">
        <div className="space-y-4">
          <Card className="p-5 sm:p-6"><p className="font-semibold">Upload API Specification</p><p className="mt-1 text-sm text-muted">Supported: {formats.join(" · ")}</p><label className="mt-5 flex min-h-44 cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed border-emerald-400/40 bg-emerald-400/[0.03] p-6 text-center transition-colors hover:bg-emerald-400/[0.08]"><span className="text-sm font-medium text-accent">{selectedFile?.name ?? "Drop a specification file here"}</span><span className="mt-2 text-xs text-muted">or click to browse from your device</span><input className="sr-only" type="file" accept=".json,.yaml,.yml,.graphql,.gql" onChange={event => { setSelectedFile(event.target.files?.[0] ?? null); setSource("file"); }} /></label></Card>
          <Card className="p-5 sm:p-6"><p className="font-semibold">Paste API URL</p><Input value={sourceUrl} onFocus={() => setSource("url")} onChange={event => { setSourceUrl(event.target.value); setSource("url"); }} className="mt-4" placeholder="https://api.example.com/openapi.json" /></Card>
          <Card className="p-5 sm:p-6"><p className="font-semibold">Paste API specification text</p><textarea value={rawSpecification} onFocus={() => setSource("text")} onChange={event => { setRawSpecification(event.target.value); setSource("text"); }} className="mt-4 min-h-40 w-full rounded-xl border border-line bg-slate-900/70 p-3 text-sm outline-none placeholder:text-slate-500 focus:border-emerald-400/60" placeholder="Paste OpenAPI, Swagger, or GraphQL schema text..." /></Card>
        </div>
        <Card className="h-fit p-5 sm:p-6"><p className="font-semibold">Discovery Configuration</p><p className="mt-1 text-sm text-muted">Controlled testing is limited to approved REST GET targets.</p><div className="mt-5 space-y-5"><label className="block text-sm text-slate-300">Specification format<select value={formatHint} onChange={event => setFormatHint(event.target.value as DiscoveryFormat)} className="mt-2 h-10 w-full rounded-lg border border-line bg-slate-900 px-3 text-sm"><option value="openapi_json">OpenAPI / Swagger JSON</option><option value="openapi_yaml">OpenAPI / Swagger YAML</option><option value="graphql_sdl">GraphQL SDL</option><option value="graphql_introspection">GraphQL Introspection</option></select></label><div><p className="text-sm text-slate-300">Authentication options</p><div className="mt-2 rounded-xl border border-line bg-slate-900/50 p-3 text-sm text-muted">Resolved server-side only; credentials are never sent from this page.</div></div><Button onClick={runDiscovery} disabled={Boolean(busyStage)} className="w-full">{discoveryStage ?? "Discover Endpoints"}</Button></div></Card>
      </div>
      {busyStage && <p className="mt-4 rounded-xl border border-emerald-400/30 bg-emerald-400/5 p-4 text-sm text-accent">{busyStage}</p>}
      {displayError && <p role="alert" className="mt-4 rounded-xl border border-rose-400/30 bg-rose-400/5 p-4 text-sm text-rose-200">{displayError}</p>}
      {endpoints.length > 0 && <Card className="mt-4 overflow-hidden"><div className="border-b border-line p-5 sm:p-6"><p className="font-semibold">Discovered Endpoints</p><p className="mt-1 text-sm text-muted">Select an eligible REST GET endpoint to prepare one controlled BOLA test.</p></div><div className="overflow-x-auto"><table className="min-w-[900px] w-full text-left text-sm"><thead className="bg-slate-950/25 text-xs uppercase tracking-wide text-muted"><tr>{["Endpoint", "Method", "Authentication Required", "Sensitivity", "Resource Group", "Parameters"].map(label => <th key={label} className="px-5 py-3 font-medium">{label}</th>)}</tr></thead><tbody>{endpoints.map(endpoint => <tr key={endpoint.id} onClick={() => selectEndpoint(endpoint)} className={`cursor-pointer border-b border-line/80 transition-colors last:border-0 hover:bg-slate-800/40 ${endpoint.id === selectedEndpointId ? "bg-emerald-400/10" : ""}`}><td className="px-5 py-4 font-mono text-xs text-slate-200">{endpoint.path ?? endpoint.name ?? endpoint.id}</td><td className="px-5 py-4"><span className="rounded bg-slate-800 px-2 py-1 text-xs font-medium">{endpoint.method ?? endpoint.operation_type ?? "QUERY"}</span></td><td className="px-5 py-4 text-slate-300">{endpoint.enrichment.auth_required ? "Yes" : "No"}</td><td className="px-5 py-4 capitalize text-slate-300">{endpoint.enrichment.sensitivity}</td><td className="px-5 py-4 text-slate-300">{endpoint.enrichment.resource_group ?? "—"}</td><td className="px-5 py-4 text-xs text-muted">{[...endpoint.parameters.map(parameter => `${parameter.location}: ${parameter.name}`), ...endpoint.arguments.map(argument => argument.name)].join(", ") || "None"}</td></tr>)}</tbody></table></div></Card>}
      {selectedEndpoint && <Card className="mt-4 p-5 sm:p-6"><p className="font-semibold">Prepare Controlled AI BOLA Test</p><p className="mt-1 text-sm text-muted">The server builds the request and resolves authentication. This form never sends URLs, headers, or credentials.</p><label className="mt-5 block text-sm text-slate-300">Authentication profile<select value={selectedAuthProfileId} onChange={event => setSelectedAuthProfileId(event.target.value)} className="mt-2 h-10 w-full rounded-lg border border-line bg-slate-900 px-3 text-sm" disabled={authProfilesLoading}><option value="">Auto-resolve by endpoint requirement</option>{authProfiles.map(profile => <option key={profile.id} value={profile.id}>{profile.name} ({profile.id}) · {profile.auth_type}</option>)}</select></label>{authProfilesLoading && <p role="status" className="mt-2 text-xs text-muted">Loading authentication profiles...</p>}{targets.length === 0 ? <p className="mt-4 rounded-lg border border-amber-400/30 bg-amber-400/5 p-3 text-sm text-amber-100">No approved target was found in this specification. Add the target to the server-controlled allowlist before preparing a test.</p> : <div className="mt-5 grid gap-4 md:grid-cols-2"><label className="text-sm text-slate-300">Approved target<select value={selectedTargetId} onChange={event => setSelectedTargetId(event.target.value)} className="mt-2 h-10 w-full rounded-lg border border-line bg-slate-900 px-3 text-sm"><option value="">Select target</option>{targets.map(target => <option key={target.id} value={target.id}>{target.label}</option>)}</select></label><label className="text-sm text-slate-300">Identifier parameter<select value={`${parameterLocation}:${parameterName}`} onChange={event => { const [location, name] = event.target.value.split(":"); setParameterLocation(location as "path" | "query"); setParameterName(name); }} className="mt-2 h-10 w-full rounded-lg border border-line bg-slate-900 px-3 text-sm"><option value=":">Select identifier</option>{eligibleParameters.map(parameter => <option key={`${parameter.location}:${parameter.name}`} value={`${parameter.location}:${parameter.name}`}>{parameter.location}: {parameter.name}</option>)}</select></label><label className="text-sm text-slate-300">Original identifier<Input value={originalValue} onChange={event => setOriginalValue(event.target.value)} className="mt-2" placeholder="123" /></label><label className="text-sm text-slate-300">Candidate test identifier<Input value={testValue} onChange={event => setTestValue(event.target.value)} className="mt-2" placeholder="124" /></label><div className="md:col-span-2"><Button onClick={prepareTest} disabled={Boolean(busyStage) || eligibleParameters.length === 0}>{aiStage ?? "Prepare AI Test"}</Button></div></div>}</Card>}
      {preparedTest && <Card className="mt-4 border-emerald-400/30 p-5 sm:p-6"><p className="font-semibold text-accent">Review Proposed AI Test</p><p className="mt-1 text-sm text-muted">Hypothesis only. Confirm before AegisAPI sends the controlled request.</p><dl className="mt-5 grid gap-3 text-sm sm:grid-cols-2"><div><dt className="text-muted">Endpoint</dt><dd className="mt-1 font-mono">{preparedTest.attack_plan.method} {preparedTest.attack_plan.endpoint}</dd></div><div><dt className="text-muted">Parameter</dt><dd className="mt-1">{preparedTest.attack_plan.parameter_location}: {preparedTest.attack_plan.parameter_name}</dd></div><div><dt className="text-muted">Values</dt><dd className="mt-1">{preparedTest.attack_plan.original_value} → {preparedTest.attack_plan.test_value}</dd></div><div><dt className="text-muted">Authentication</dt><dd className="mt-1 capitalize">{preparedTest.authentication.required ? "Required — " : "Not required — "}{preparedTest.authentication.status}</dd></div>{preparedTest.authentication.profile_id && <div><dt className="text-muted">Authentication Profile</dt><dd className="mt-1 break-all font-mono text-xs">{preparedTest.authentication.profile_id}</dd></div>}<div className="sm:col-span-2"><dt className="text-muted">Rationale</dt><dd className="mt-1">{preparedTest.attack_plan.rationale}</dd></div></dl><Button className="mt-5" onClick={execute} disabled={Boolean(busyStage)}>{aiStage ?? "Run AI Test"}</Button></Card>}
      {result && <Card className="mt-4 border-sky-400/30 p-5 sm:p-6"><p className="font-semibold text-sky-200">TEST EVIDENCE — NOT A VULNERABILITY VERDICT</p><p className="mt-1 text-sm text-muted">The controlled request completed with status: <span className="capitalize text-slate-200">{result.execution_status}</span></p><div className="mt-5 grid gap-4 md:grid-cols-2"><div><p className="text-sm text-muted">HTTP status</p><p className="mt-1 text-lg font-semibold">{result.execution_response.status_code ?? "No response"}</p></div><div><p className="text-sm text-muted">Evidence indicators</p><p className="mt-1">{result.evidence.indicators.join(", ") || "None"}</p></div></div><div className="mt-5"><p className="text-sm text-muted">Response body</p><pre className="mt-2 max-h-72 overflow-auto rounded-xl border border-line bg-slate-950/70 p-4 text-xs text-slate-200">{JSON.stringify(result.execution_response.response_body, null, 2) ?? "No response body"}</pre></div><div className="mt-4"><p className="text-sm text-muted">Relevant response headers</p><pre className="mt-2 max-h-48 overflow-auto rounded-xl border border-line bg-slate-950/70 p-4 text-xs text-slate-200">{JSON.stringify(result.evidence.modified_response_headers, null, 2)}</pre></div></Card>}
    </DashboardLayout>
  );
}
