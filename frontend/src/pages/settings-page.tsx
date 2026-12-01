import { useEffect, useState, type FormEvent, type ReactNode } from "react";

import { Card } from "../components/ui/card";
import { Input } from "../components/ui/input";
import { PageHeader } from "../components/shared/page-header";
import { Button } from "../components/ui/button";
import { DashboardLayout } from "../layouts/dashboard-layout";
import {
  createAuthProfile,
  deleteAuthProfile,
  listAuthProfiles,
  type AuthenticationProfileResponse,
  type AuthenticationType,
  type CredentialMetadata
} from "../services/api/auth";

const authenticationTypes: AuthenticationType[] = [
  "api_key",
  "bearer_token",
  "jwt",
  "basic_auth",
  "oauth2"
];

const selectClassName = "mt-2 h-10 w-full rounded-lg border border-line bg-slate-900 px-3 text-sm";

function SettingCard({
  title,
  description,
  children,
  className = ""
}: {
  title: string;
  description: string;
  children: ReactNode;
  className?: string;
}) {
  return (
    <Card className={`p-5 sm:p-6 ${className}`}>
      <p className="font-semibold">{title}</p>
      <p className="mt-1 text-sm text-muted">{description}</p>
      <div className="mt-5">{children}</div>
    </Card>
  );
}

function metadataSummary(profile: AuthenticationProfileResponse): string {
  const metadata = profile.credential_metadata;
  if (!metadata) return "No credential metadata";

  switch (profile.auth_type) {
    case "api_key":
      return `${metadata.key_name ?? "API key"} · ${metadata.location ?? "header"} · ${metadata.value ? "secret configured" : "no secret"}`;
    case "bearer_token":
    case "jwt":
      return `${metadata.header_name ?? "Authorization"} · ${metadata.token ? "token configured" : "no token"}`;
    case "basic_auth":
      return `${metadata.username ? "username configured" : "no username"} · ${metadata.password ? "password configured" : "no password"}`;
    case "oauth2":
      return `${metadata.access_token ? "access token configured" : "no access token"}`;
  }
}

export function SettingsPage() {
  const [profiles, setProfiles] = useState<AuthenticationProfileResponse[]>([]);
  const [profilesLoading, setProfilesLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [deletingProfileId, setDeletingProfileId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [profileId, setProfileId] = useState("");
  const [authType, setAuthType] = useState<AuthenticationType>("api_key");
  const [keyName, setKeyName] = useState("X-API-Key");
  const [keyLocation, setKeyLocation] = useState<"header" | "query" | "cookie">("header");
  const [secretValue, setSecretValue] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");

  useEffect(() => {
    let active = true;
    listAuthProfiles()
      .then(loadedProfiles => {
        if (active) setProfiles(loadedProfiles);
      })
      .catch(caught => {
        if (active) {
          setError(caught instanceof Error ? caught.message : "Unable to load authentication profiles.");
        }
      })
      .finally(() => {
        if (active) setProfilesLoading(false);
      });

    return () => {
      active = false;
    };
  }, []);

  const resetForm = () => {
    setName("");
    setProfileId("");
    setAuthType("api_key");
    setKeyName("X-API-Key");
    setKeyLocation("header");
    setSecretValue("");
    setUsername("");
    setPassword("");
  };

  const changeAuthType = (nextAuthType: AuthenticationType) => {
    setAuthType(nextAuthType);
    setSecretValue("");
    setUsername("");
    setPassword("");
  };

  const submitProfile = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setError(null);
    if (!name.trim()) {
      setError("Profile Name is required.");
      return;
    }
    setSaving(true);

    let credentialMetadata: CredentialMetadata;
    switch (authType) {
      case "api_key":
        credentialMetadata = { key_name: keyName.trim(), location: keyLocation, value: secretValue };
        break;
      case "bearer_token":
      case "jwt":
        credentialMetadata = { token: secretValue };
        break;
      case "basic_auth":
        credentialMetadata = { username, password };
        break;
      case "oauth2":
        credentialMetadata = { access_token: secretValue };
        break;
    }

    try {
      const createdProfile = await createAuthProfile({
        ...(profileId.trim() ? { id: profileId.trim() } : {}),
        name: name.trim(),
        auth_type: authType,
        credential_metadata: credentialMetadata
      });
      setProfiles(currentProfiles => [createdProfile, ...currentProfiles]);
      resetForm();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Unable to create the authentication profile.");
    } finally {
      setSaving(false);
    }
  };

  const removeProfile = async (id: string) => {
    setError(null);
    setDeletingProfileId(id);
    try {
      await deleteAuthProfile(id);
      setProfiles(currentProfiles => currentProfiles.filter(profile => profile.id !== id));
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Unable to delete the authentication profile.");
    } finally {
      setDeletingProfileId(null);
    }
  };

  return (
    <DashboardLayout>
      <PageHeader title="Settings" description="Configure local dashboard preferences and authentication profiles." />
      <div className="grid gap-4 xl:grid-cols-2">
        <SettingCard title="Appearance" description="Dashboard visual preferences.">
          <label className="flex items-center justify-between text-sm text-slate-300">
            <span>Dark appearance</span>
            <input defaultChecked type="checkbox" className="h-4 w-4 accent-emerald-400" />
          </label>
        </SettingCard>
        <SettingCard title="Notifications" description="Mock alert preferences.">
          <div className="space-y-3 text-sm text-slate-300">
            <label className="flex justify-between">
              <span>Critical findings</span>
              <input defaultChecked type="checkbox" className="accent-emerald-400" />
            </label>
            <label className="flex justify-between">
              <span>Scan completion</span>
              <input defaultChecked type="checkbox" className="accent-emerald-400" />
            </label>
          </div>
        </SettingCard>
        <SettingCard title="Database Connection" description="Placeholder; no connection is made.">
          <Input placeholder="sqlite:///./aegisapi.db" />
          <p className="mt-2 text-xs text-muted">Configuration will be connected in a later phase.</p>
        </SettingCard>
        <SettingCard title="Cloud Provider Preferences" description="Select preferred advisory providers.">
          <div className="flex flex-wrap gap-4 text-sm text-slate-300">
            {["AWS", "Azure", "GCP"].map(provider => (
              <label key={provider} className="flex items-center gap-2">
                <input defaultChecked type="checkbox" className="accent-emerald-400" />
                {provider}
              </label>
            ))}
          </div>
        </SettingCard>
        <SettingCard
          title="Authentication Profiles"
          description="Manage credentials used by server-side controlled tests."
          className="xl:col-span-2"
        >
          {error && (
            <p role="alert" className="mb-4 rounded-xl border border-rose-400/30 bg-rose-400/5 p-3 text-sm text-rose-200">
              {error}
            </p>
          )}
          <form onSubmit={submitProfile} className="grid gap-4 rounded-xl border border-line bg-slate-950/20 p-4 md:grid-cols-2">
            <label className="text-sm text-slate-300">
              Profile Name
              <Input value={name} onChange={event => setName(event.target.value)} className="mt-2" required />
            </label>
            <label className="text-sm text-slate-300">
              Custom ID <span className="text-muted">(optional)</span>
              <Input value={profileId} onChange={event => setProfileId(event.target.value)} className="mt-2" />
            </label>
            <label className="text-sm text-slate-300">
              Auth Type
              <select
                value={authType}
                onChange={event => changeAuthType(event.target.value as AuthenticationType)}
                className={selectClassName}
              >
                {authenticationTypes.map(type => (
                  <option key={type} value={type}>{type}</option>
                ))}
              </select>
            </label>

            {authType === "api_key" && (
              <>
                <label className="text-sm text-slate-300">
                  Header / Key Name
                  <Input value={keyName} onChange={event => setKeyName(event.target.value)} className="mt-2" required />
                </label>
                <label className="text-sm text-slate-300">
                  Location
                  <select
                    value={keyLocation}
                    onChange={event => setKeyLocation(event.target.value as typeof keyLocation)}
                    className={selectClassName}
                  >
                    <option value="header">Header</option>
                    <option value="query">Query</option>
                    <option value="cookie">Cookie</option>
                  </select>
                </label>
                <label className="text-sm text-slate-300 md:col-span-2">
                  Secret Value
                  <Input
                    type="password"
                    autoComplete="new-password"
                    value={secretValue}
                    onChange={event => setSecretValue(event.target.value)}
                    className="mt-2"
                    required
                  />
                </label>
              </>
            )}

            {(authType === "bearer_token" || authType === "jwt") && (
              <label className="text-sm text-slate-300 md:col-span-2">
                Token
                <Input
                  type="password"
                  autoComplete="new-password"
                  value={secretValue}
                  onChange={event => setSecretValue(event.target.value)}
                  className="mt-2"
                  required
                />
              </label>
            )}

            {authType === "basic_auth" && (
              <>
                <label className="text-sm text-slate-300">
                  Username
                  <Input value={username} onChange={event => setUsername(event.target.value)} className="mt-2" required />
                </label>
                <label className="text-sm text-slate-300">
                  Password
                  <Input
                    type="password"
                    autoComplete="new-password"
                    value={password}
                    onChange={event => setPassword(event.target.value)}
                    className="mt-2"
                    required
                  />
                </label>
              </>
            )}

            {authType === "oauth2" && (
              <label className="text-sm text-slate-300 md:col-span-2">
                Access Token
                <Input
                  type="password"
                  autoComplete="new-password"
                  value={secretValue}
                  onChange={event => setSecretValue(event.target.value)}
                  className="mt-2"
                  required
                />
              </label>
            )}

            <div className="md:col-span-2">
              <Button type="submit" disabled={saving}>
                {saving ? "Saving profile..." : "Create Profile"}
              </Button>
            </div>
          </form>

          <div className="mt-6">
            <p className="font-medium">Saved Profiles</p>
            {profilesLoading ? (
              <p role="status" className="mt-3 text-sm text-muted">Loading authentication profiles...</p>
            ) : profiles.length === 0 ? (
              <p className="mt-3 text-sm text-muted">No authentication profiles have been saved.</p>
            ) : (
              <ul className="mt-3 space-y-3">
                {profiles.map(profile => (
                  <li
                    key={profile.id}
                    className="flex flex-col gap-4 rounded-xl border border-line bg-slate-950/20 p-4 sm:flex-row sm:items-center sm:justify-between"
                  >
                    <div className="min-w-0">
                      <p className="font-medium">{profile.name}</p>
                      <p className="mt-1 break-all font-mono text-xs text-muted">{profile.id}</p>
                      <p className="mt-2 text-sm text-slate-300">
                        <span className="capitalize">{profile.auth_type.replace("_", " ")}</span>
                        {" · "}
                        <span className="capitalize">{profile.validation_status}</span>
                      </p>
                      <p className="mt-1 text-xs text-muted">{metadataSummary(profile)}</p>
                    </div>
                    <Button
                      type="button"
                      variant="ghost"
                      className="text-rose-300"
                      disabled={deletingProfileId === profile.id}
                      onClick={() => void removeProfile(profile.id)}
                    >
                      {deletingProfileId === profile.id ? "Deleting..." : "Delete"}
                    </Button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </SettingCard>
      </div>
    </DashboardLayout>
  );
}
