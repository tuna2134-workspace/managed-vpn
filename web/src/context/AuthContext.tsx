import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import {
  api,
  ApiError,
  type FederatedIdentity,
  type MeResponse,
  type Organization,
  type User,
} from "../api/client";

interface AuthContextValue {
  user: User | null;
  organizations: Organization[];
  federatedIdentities: FederatedIdentity[];
  activeOrgId: string | null;
  activeOrg: Organization | null;
  initialized: boolean | null;
  loading: boolean;
  setActiveOrgId: (orgId: string | null) => void;
  refresh: () => Promise<MeResponse | null>;
  login: (identifier: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function clearAuthState(
  setUser: (value: User | null) => void,
  setOrganizations: (value: Organization[]) => void,
  setFederatedIdentities: (value: FederatedIdentity[]) => void,
  setActiveOrgId: (value: string | null) => void,
) {
  setUser(null);
  setOrganizations([]);
  setFederatedIdentities([]);
  setActiveOrgId(null);
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [federatedIdentities, setFederatedIdentities] = useState<FederatedIdentity[]>([]);
  const [activeOrgId, setActiveOrgIdState] = useState<string | null>(null);
  const [initialized, setInitialized] = useState<boolean | null>(null);
  const [loading, setLoading] = useState(true);

  const refresh = useCallback(async (): Promise<MeResponse | null> => {
    try {
      const me = await api.getMe();
      let orgs = me.organizations ?? [];
      if (me.user.is_system_admin) {
        try {
          const allOrgs = await api.listOrgs();
          if (allOrgs.length > 0) {
            const merged = new Map<string, Organization>();
            for (const org of orgs) {
              merged.set(org.id, org);
            }
            for (const org of allOrgs) {
              if (!merged.has(org.id)) {
                merged.set(org.id, org);
              }
            }
            orgs = Array.from(merged.values());
          }
        } catch {
          // Fall back to the organizations returned by /auth/me.
        }
      }
      setUser(me.user);
      setInitialized(true);
      setOrganizations(orgs);
      setFederatedIdentities(me.federated_identities ?? []);
      setActiveOrgIdState((previous) => {
        if (previous && orgs.some((org) => org.id === previous)) {
          return previous;
        }
        return orgs[0]?.id ?? null;
      });
      return me;
    } catch (error) {
      if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
        clearAuthState(
          setUser,
          setOrganizations,
          setFederatedIdentities,
          setActiveOrgIdState,
        );
        return null;
      }
      // Network or unexpected errors: treat as signed out so secrets aren't shown.
      clearAuthState(
        setUser,
        setOrganizations,
        setFederatedIdentities,
        setActiveOrgIdState,
      );
      return null;
    }
  }, []);

  useEffect(() => {
    let cancelled = false;

    async function bootstrap() {
      try {
        const status = await api.getSetupStatus();
        if (!cancelled) {
          setInitialized(status.initialized);
        }
      } catch {
        if (!cancelled) {
          setInitialized(true);
        }
      }
      await refresh();
      if (!cancelled) {
        setLoading(false);
      }
    }

    void bootstrap();
    return () => {
      cancelled = true;
    };
  }, [refresh]);

  const login = useCallback(
    async (identifier: string, password: string) => {
      await api.login({ identifier, password });
      const me = await refresh();
      if (!me) {
        throw new Error("Signed in, but failed to load the current session.");
      }
    },
    [refresh],
  );

  const logout = useCallback(async () => {
    try {
      await api.logout();
    } catch {
      // Always clear client state even if the server request fails.
    }
    clearAuthState(setUser, setOrganizations, setFederatedIdentities, setActiveOrgIdState);
  }, []);

  const setActiveOrgId = useCallback((orgId: string | null) => {
    setActiveOrgIdState(orgId);
  }, []);

  const value = useMemo<AuthContextValue>(() => {
    const activeOrg = organizations.find((org) => org.id === activeOrgId) ?? null;
    return {
      user,
      organizations,
      federatedIdentities,
      activeOrgId,
      activeOrg,
      initialized,
      loading,
      setActiveOrgId,
      refresh,
      login,
      logout,
    };
  }, [
    user,
    organizations,
    federatedIdentities,
    activeOrgId,
    initialized,
    loading,
    setActiveOrgId,
    refresh,
    login,
    logout,
  ]);

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error("useAuth must be used within an AuthProvider");
  }
  return context;
}
