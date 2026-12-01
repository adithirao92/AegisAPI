const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "http://localhost:8000";

export interface AttackPlan {
  attack_type: "bola";
  endpoint: string;
  method: string;
  parameter_name: string;
  parameter_location: "path" | "query";
  original_value: string;
  test_value: string;
  rationale: string;
  evidence_required: boolean;
}

export interface BolaValues {
  parameter_name: string;
  parameter_location: "path" | "query";
  original_value: string;
  candidate_test_values: string[];
}

export interface PreparedTest {
  context_id: string;
  attack_plan: AttackPlan;
  authentication: { required: boolean; status: string; profile_id?: string | null };
}

export interface ControlledTestResult {
  attack_plan: AttackPlan;
  execution_status: string;
  execution_response: {
    status_code: number | null;
    headers: Record<string, string>;
    response_body: unknown;
    response_time_ms: number | null;
    status: string;
    error_details: { code: string; message: string } | null;
  };
  evidence: {
    original_value: string;
    test_value: string;
    modified_response_status: number | null;
    modified_response_body: unknown;
    modified_response_headers: Record<string, string>;
    comparison: string;
    indicators: string[];
  };
}

export class AiTestApiError extends Error {}

async function request<T>(path: string, body: object): Promise<T> {
  try {
    const response = await fetch(`${API_BASE_URL}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body)
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = typeof payload.detail === "string" ? payload.detail : "The controlled AI test request could not be completed.";
      throw new AiTestApiError(detail);
    }
    return payload as T;
  } catch (error) {
    if (error instanceof AiTestApiError) throw error;
    throw new AiTestApiError("The AegisAPI server is unavailable. Please try again.");
  }
}

export function prepareAiTest(input: {
  discovery_id: string;
  endpoint_id: string;
  target_id: string;
  bola_values: BolaValues;
  auth_profile_id?: string;
}) {
  return request<PreparedTest>("/api/v1/ai/prepare-test", input);
}

export function runAiTest(context_id: string) {
  return request<ControlledTestResult>("/api/v1/ai/test", { context_id });
}
