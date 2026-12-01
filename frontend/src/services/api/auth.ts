const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? "http://localhost:8000";

export type AuthenticationType = "api_key" | "bearer_token" | "jwt" | "basic_auth" | "oauth2";

export interface CredentialMetadata {
  key_name?: string | null;
  location?: "header" | "query" | "cookie" | null;
  value?: string | null;
  prefix?: string | null;
  header_name?: string | null;
  token?: string | null;
  issuer?: string | null;
  audience?: string | null;
  claim_name?: string | null;
  username_field?: string | null;
  password_field?: string | null;
  username?: string | null;
  password?: string | null;
  token_url?: string | null;
  authorization_url?: string | null;
  scopes?: string[];
  grant_type?: string | null;
  access_token?: string | null;
  refresh_token?: string | null;
  description?: string | null;
}

export interface AuthenticationProfileResponse {
  id: string;
  name: string;
  auth_type: AuthenticationType;
  credential_metadata: CredentialMetadata | null;
  validation_status: string;
  last_validated_at: string | null;
  is_required: boolean;
  scopes: string[];
  description: string | null;
}

export interface CreateAuthenticationProfilePayload {
  id?: string;
  name: string;
  auth_type: AuthenticationType;
  credential_metadata: CredentialMetadata;
}

export class AuthenticationProfileApiError extends Error {}

async function request<T>(path: string, init: RequestInit): Promise<T> {
  try {
    const response = await fetch(`${API_BASE_URL}${path}`, init);
    if (response.status === 204) return undefined as T;

    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = typeof payload.detail === "string" ? payload.detail : "The authentication profile request could not be completed.";
      throw new AuthenticationProfileApiError(detail);
    }
    return payload as T;
  } catch (error) {
    if (error instanceof AuthenticationProfileApiError) throw error;
    throw new AuthenticationProfileApiError("The AegisAPI server is unavailable. Please try again.");
  }
}

export function listAuthProfiles(): Promise<AuthenticationProfileResponse[]> {
  return request<AuthenticationProfileResponse[]>("/api/v1/auth/profiles", { method: "GET" });
}

export function createAuthProfile(
  payload: CreateAuthenticationProfilePayload
): Promise<AuthenticationProfileResponse> {
  return request<AuthenticationProfileResponse>("/api/v1/auth/profiles", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload)
  });
}

export function deleteAuthProfile(profileId: string): Promise<void> {
  return request<void>(`/api/v1/auth/profiles/${encodeURIComponent(profileId)}`, { method: "DELETE" });
}
