const API_BASE = "/api/v1";

export class ApiError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export interface User {
  id: string;
  username: string;
  email: string;
  is_system_admin: boolean;
  disabled?: boolean;
  created_at?: number;
  updated_at?: number;
}

export interface Organization {
  id: string;
  name: string;
  slug: string;
  cidr: string;
  dns_domain: string;
  role?: string;
  topology_mode?: "mesh" | "hub-spoke";
  created_at?: number;
}

export interface FederatedIdentity {
  id: string;
  user_id?: string;
  provider_id: string;
  issuer: string;
  subject: string;
  email?: string;
  created_at?: number;
}

export interface MeResponse {
  user: User;
  organizations: Organization[];
  federated_identities: FederatedIdentity[];
}

export interface SessionInfo {
  id: string;
  user_id?: string;
  ip_address: string;
  user_agent: string;
  created_at: number;
  last_seen_at: number;
  expires_at: number;
  revoked?: boolean;
  current?: boolean;
}

export interface OrgMember {
  user_id?: string;
  id?: string;
  username?: string;
  email?: string;
  role: string;
  created_at?: number;
  user?: {
    id: string;
    username: string;
    email: string;
  };
}

export interface PreAuthKey {
  id: string;
  org_id?: string;
  created_by?: string;
  key_prefix: string;
  reusable: boolean;
  ephemeral: boolean;
  used_count: number;
  tags: string[] | string;
  expires_at: number;
  revoked: boolean;
  created_at?: number;
}

export interface VPNNode {
  id: string;
  org_id?: string;
  user_id?: string | null;
  name: string;
  hostname: string;
  public_key?: string;
  mesh_ip: string;
  endpoint: string;
  listen_port?: number;
  allowed_ips?: string[] | string;
  tags?: string[] | string;
  authorized: boolean;
  is_hub?: boolean;
  hub_node_id?: string;
  is_exit_node?: boolean;
  exit_node_id?: string;
  local_endpoints?: string[];
  relay_port?: number;
  hub_latencies?: Record<string, number>;
  connection_mode?: "direct" | "relayed" | "hub" | string;
  relay_hub_id?: string;
  dns_enabled?: boolean;
  dns_resolvers?: string[];
  interface_ips?: Record<string, string[]>;
  ephemeral?: boolean;
  last_seen_at: number;
  rx_bytes?: number;
  tx_bytes?: number;
  created_at?: number;
}

export interface OIDCProvider {
  id: string;
  name: string;
  issuer_url: string;
  client_id: string;
  client_secret?: string;
  scopes: string;
  allow_jit_provisioning: boolean;
  default_org_id?: string | null;
  enabled: boolean;
  created_at?: number;
}

export interface PublicOIDCProvider {
  id: string;
  name: string;
}

export interface CreatePreAuthKeyPayload {
  reusable: boolean;
  ephemeral: boolean;
  expires_in_hours: number;
  tags: string[];
}

export interface CreateOIDCProviderPayload {
  name: string;
  issuer_url: string;
  client_id: string;
  client_secret: string;
  scopes: string;
  allow_jit_provisioning: boolean;
  enabled: boolean;
}

interface RequestOptions {
  method?: string;
  body?: unknown;
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const headers: Record<string, string> = {
    Accept: "application/json",
    "X-Requested-With": "managed-vpn",
  };

  let body: string | undefined;
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(options.body);
  }

  const response = await fetch(`${API_BASE}${path}`, {
    method: options.method ?? "GET",
    credentials: "include",
    headers,
    body,
  });

  if (!response.ok) {
    let message = `Request failed with status ${response.status}`;
    try {
      const data: unknown = await response.json();
      if (
        data &&
        typeof data === "object" &&
        "error" in data &&
        typeof (data as { error?: unknown }).error === "string"
      ) {
        message = (data as { error: string }).error;
      }
    } catch {
      // Ignore non-JSON error bodies.
    }
    throw new ApiError(message, response.status);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  const text = await response.text();
  if (!text) {
    return undefined as T;
  }
  return JSON.parse(text) as T;
}

function asArray<T>(data: unknown, keys: string[]): T[] {
  if (Array.isArray(data)) {
    return data as T[];
  }
  if (data && typeof data === "object") {
    const record = data as Record<string, unknown>;
    for (const key of keys) {
      if (Array.isArray(record[key])) {
        return record[key] as T[];
      }
    }
  }
  return [];
}

function enc(value: string): string {
  return encodeURIComponent(value);
}

export const api = {
  // Setup
  getSetupStatus: () => request<{ initialized: boolean }>("/setup/status"),
  initSetup: (payload: {
    username: string;
    email: string;
    password: string;
    org_name: string;
  }) =>
    request<{ user: User; organization: Organization }>("/setup/init", {
      method: "POST",
      body: payload,
    }),

  // Authentication
  login: (payload: { identifier: string; password: string }) =>
    request<{ user: User }>("/auth/login", { method: "POST", body: payload }),
  logout: () => request<void>("/auth/logout", { method: "POST" }),
  getMe: () => request<MeResponse>("/auth/me"),
  changePassword: (payload: { current_password: string; new_password: string }) =>
    request<void>("/auth/change-password", { method: "POST", body: payload }),

  listSessions: async (): Promise<SessionInfo[]> => {
    const data = await request<unknown>("/auth/sessions");
    return asArray<SessionInfo>(data, ["sessions"]);
  },
  revokeSession: (sessionId: string) =>
    request<void>(`/auth/sessions/${enc(sessionId)}`, { method: "DELETE" }),

  getPublicOIDCProviders: async (): Promise<PublicOIDCProvider[]> => {
    const data = await request<unknown>("/auth/oidc/providers");
    return asArray<PublicOIDCProvider>(data, ["providers"]);
  },
  unlinkOIDCIdentity: (identityId: string) =>
    request<void>(`/auth/oidc/identities/${enc(identityId)}`, {
      method: "DELETE",
    }),

  // Organizations
  listOrgs: async (): Promise<Organization[]> => {
    const data = await request<unknown>("/orgs");
    return asArray<Organization>(data, ["organizations", "orgs"]);
  },
  createOrg: (payload: { name: string; slug: string; cidr?: string }) =>
    request<Organization>("/orgs", { method: "POST", body: payload }),
  updateOrg: (
    orgId: string,
    payload: { name?: string; topology_mode?: "mesh" | "hub-spoke" },
  ) =>
    request<Organization>(`/orgs/${enc(orgId)}`, {
      method: "PATCH",
      body: payload,
    }),

  // Members
  listMembers: async (orgId: string): Promise<OrgMember[]> => {
    const data = await request<unknown>(`/orgs/${enc(orgId)}/members`);
    return asArray<OrgMember>(data, ["members"]);
  },
  addMember: (
    orgId: string,
    payload: { identifier: string; role: string },
  ) =>
    request<OrgMember>(`/orgs/${enc(orgId)}/members`, {
      method: "POST",
      body: payload,
    }),
  updateMemberRole: (orgId: string, userId: string, role: string) =>
    request<OrgMember>(
      `/orgs/${enc(orgId)}/members/${enc(userId)}`,
      { method: "PATCH", body: { role } },
    ),
  removeMember: (orgId: string, userId: string) =>
    request<void>(`/orgs/${enc(orgId)}/members/${enc(userId)}`, {
      method: "DELETE",
    }),

  // Pre-auth keys
  listKeys: async (orgId: string): Promise<PreAuthKey[]> => {
    const data = await request<unknown>(`/orgs/${enc(orgId)}/keys`);
    return asArray<PreAuthKey>(data, ["keys"]);
  },
  createKey: (orgId: string, payload: CreatePreAuthKeyPayload) =>
    request<{ key: PreAuthKey; raw_key: string }>(
      `/orgs/${enc(orgId)}/keys`,
      { method: "POST", body: payload },
    ),
  revokeKey: (orgId: string, keyId: string) =>
    request<void>(`/orgs/${enc(orgId)}/keys/${enc(keyId)}`, {
      method: "DELETE",
    }),

  // Nodes / VPN clients
  listNodes: async (orgId: string): Promise<VPNNode[]> => {
    const data = await request<unknown>(`/orgs/${enc(orgId)}/nodes`);
    return asArray<VPNNode>(data, ["nodes"]);
  },
  updateNode: (
    orgId: string,
    nodeId: string,
    payload: Partial<{
      name: string;
      authorized: boolean;
      tags: string[];
      allowed_ips: string[];
      is_hub: boolean;
      hub_node_id: string;
      is_exit_node: boolean;
      exit_node_id: string;
      dns_enabled: boolean;
      dns_resolvers: string[];
    }>,
  ) =>
    request<VPNNode>(`/orgs/${enc(orgId)}/nodes/${enc(nodeId)}`, {
      method: "PATCH",
      body: payload,
    }),
  deleteNode: (orgId: string, nodeId: string) =>
    request<void>(`/orgs/${enc(orgId)}/nodes/${enc(nodeId)}`, {
      method: "DELETE",
    }),

  // System admin: OIDC providers
  listOIDCProviders: async (): Promise<OIDCProvider[]> => {
    const data = await request<unknown>("/admin/oidc/providers");
    return asArray<OIDCProvider>(data, ["providers"]);
  },
  createOIDCProvider: (payload: CreateOIDCProviderPayload) =>
    request<OIDCProvider>("/admin/oidc/providers", {
      method: "POST",
      body: payload,
    }),
  deleteOIDCProvider: (providerId: string) =>
    request<void>(`/admin/oidc/providers/${enc(providerId)}`, {
      method: "DELETE",
    }),
};
