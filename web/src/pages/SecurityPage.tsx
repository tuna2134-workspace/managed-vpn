import {
  useCallback,
  useEffect,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import {
  Badge,
  Box,
  Button,
  Flex,
  Heading,
  Spinner,
  Table,
  Text,
  VStack,
} from "@chakra-ui/react";
import { Link2 } from "lucide-react";
import {
  api,
  ApiError,
  type FederatedIdentity,
  type PublicOIDCProvider,
  type SessionInfo,
} from "../api/client";
import { useAuth } from "../context/AuthContext";
import {
  ConfirmDialog,
  ErrorBox,
  PageHeader,
  PasswordLengthIndicator,
  SuccessBox,
  TextField,
  formatTimestamp,
} from "../components/ui";

function Section({
  title,
  description,
  children,
}: {
  title: string;
  description?: string;
  children: ReactNode;
}) {
  return (
    <Box
      as="section"
      pb="8"
      mb="8"
      borderBottomWidth="1px"
      borderColor="border.subtle"
      _last={{ borderBottomWidth: 0, mb: 0 }}
    >
      <Heading as="h2" size="md" fontWeight="semibold">
        {title}
      </Heading>
      {description ? (
        <Text fontSize="sm" color="fg.muted" mt="1" mb="4">
          {description}
        </Text>
      ) : (
        <Box mb="4" />
      )}
      {children}
    </Box>
  );
}

export function SecurityPage() {
  const { federatedIdentities, refresh } = useAuth();

  // Change password state
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [passwordError, setPasswordError] = useState("");
  const [passwordSuccess, setPasswordSuccess] = useState("");
  const [changingPassword, setChangingPassword] = useState(false);

  // Sessions state
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [sessionsLoading, setSessionsLoading] = useState(false);
  const [sessionsError, setSessionsError] = useState("");
  const [sessionToRevoke, setSessionToRevoke] = useState<SessionInfo | null>(null);
  const [revoking, setRevoking] = useState(false);

  // OIDC state
  const [providers, setProviders] = useState<PublicOIDCProvider[]>([]);
  const [oidcError, setOidcError] = useState("");
  const [identityToUnlink, setIdentityToUnlink] = useState<FederatedIdentity | null>(
    null,
  );
  const [unlinking, setUnlinking] = useState(false);

  const loadSessions = useCallback(async () => {
    setSessionsLoading(true);
    setSessionsError("");
    try {
      const list = await api.listSessions();
      setSessions(list);
    } catch (err) {
      setSessionsError(
        err instanceof ApiError ? err.message : "Failed to load active sessions.",
      );
    } finally {
      setSessionsLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSessions();
  }, [loadSessions]);

  useEffect(() => {
    let cancelled = false;
    async function loadProviders() {
      try {
        const list = await api.getPublicOIDCProviders();
        if (!cancelled) {
          setProviders(list);
        }
      } catch {
        if (!cancelled) {
          setProviders([]);
        }
      }
    }
    void loadProviders();
    return () => {
      cancelled = true;
    };
  }, []);

  async function handleChangePassword(event: FormEvent<HTMLElement>) {
    event.preventDefault();
    setPasswordError("");
    setPasswordSuccess("");

    if (!currentPassword) {
      setPasswordError("Enter your current password.");
      return;
    }
    if (newPassword.length < 15 || newPassword.length > 128) {
      setPasswordError("New password must be between 15 and 128 characters.");
      return;
    }

    setChangingPassword(true);
    try {
      await api.changePassword({
        current_password: currentPassword,
        new_password: newPassword,
      });
      setCurrentPassword("");
      setNewPassword("");
      setPasswordSuccess(
        "Password changed successfully. Your other sessions have been revoked.",
      );
      await refresh();
      await loadSessions();
    } catch (err) {
      setPasswordError(
        err instanceof ApiError ? err.message : "Failed to change password.",
      );
    } finally {
      setChangingPassword(false);
    }
  }

  async function handleRevokeSession() {
    if (!sessionToRevoke) {
      return;
    }
    setRevoking(true);
    setSessionsError("");
    try {
      await api.revokeSession(sessionToRevoke.id);
      setSessions((previous) =>
        previous.filter((session) => session.id !== sessionToRevoke.id),
      );
      setSessionToRevoke(null);
    } catch (err) {
      setSessionsError(
        err instanceof ApiError ? err.message : "Failed to revoke session.",
      );
      setSessionToRevoke(null);
    } finally {
      setRevoking(false);
    }
  }

  async function handleUnlinkIdentity() {
    if (!identityToUnlink) {
      return;
    }
    setUnlinking(true);
    setOidcError("");
    try {
      await api.unlinkOIDCIdentity(identityToUnlink.id);
      setIdentityToUnlink(null);
      await refresh();
    } catch (err) {
      setOidcError(
        err instanceof ApiError ? err.message : "Failed to unlink identity.",
      );
      setIdentityToUnlink(null);
    } finally {
      setUnlinking(false);
    }
  }

  function providerName(providerId: string): string {
    return providers.find((provider) => provider.id === providerId)?.name ?? providerId;
  }

  return (
    <Box>
      <PageHeader
        title="Security"
        description="Manage your password, active sessions, and linked sign-in identities."
      />

      <Section
        title="Change Password"
        description="Use at least 15 characters. All characters are allowed."
      >
        <VStack
          as="form"
          gap="4"
          align="stretch"
          maxW="480px"
          onSubmit={(event) => void handleChangePassword(event)}
        >
          <ErrorBox>{passwordError}</ErrorBox>
          <SuccessBox>{passwordSuccess}</SuccessBox>
          <TextField
            label="Current password"
            type="password"
            value={currentPassword}
            onChange={setCurrentPassword}
            autoComplete="current-password"
            required
          />
          <TextField
            label="New password"
            type="password"
            value={newPassword}
            onChange={setNewPassword}
            autoComplete="new-password"
            required
            helper={<PasswordLengthIndicator value={newPassword} />}
          />
          <Box>
            <Button
              type="submit"
              size="sm"
              colorPalette="blue"
              loading={changingPassword}
            >
              Change Password
            </Button>
          </Box>
        </VStack>
      </Section>

      <Section
        title="Active Sessions"
        description="Sessions that are currently signed in to your account."
      >
        {sessionsError ? (
          <Box mb="4">
            <ErrorBox>{sessionsError}</ErrorBox>
          </Box>
        ) : null}
        {sessionsLoading ? (
          <Flex justify="center" py="8">
            <Spinner size="md" />
          </Flex>
        ) : sessions.length === 0 ? (
          <Text fontSize="sm" color="fg.muted">
            No active sessions.
          </Text>
        ) : (
          <Box
            borderWidth="1px"
            borderColor="border.subtle"
            borderRadius="md"
            overflowX="auto"
          >
            <Table.Root size="sm" variant="line" interactive>
              <Table.Header>
                <Table.Row>
                  <Table.ColumnHeader>IP Address</Table.ColumnHeader>
                  <Table.ColumnHeader>User Agent</Table.ColumnHeader>
                  <Table.ColumnHeader>Created</Table.ColumnHeader>
                  <Table.ColumnHeader>Last Active</Table.ColumnHeader>
                  <Table.ColumnHeader>Expires</Table.ColumnHeader>
                  <Table.ColumnHeader>Status</Table.ColumnHeader>
                  <Table.ColumnHeader textAlign="end">Actions</Table.ColumnHeader>
                </Table.Row>
              </Table.Header>
              <Table.Body>
                {sessions.map((session) => (
                  <Table.Row key={session.id}>
                    <Table.Cell>
                      <Text fontSize="sm" fontFamily="mono">
                        {session.ip_address || "—"}
                      </Text>
                    </Table.Cell>
                    <Table.Cell>
                      <Box
                        maxW="260px"
                        overflow="hidden"
                        textOverflow="ellipsis"
                        whiteSpace="nowrap"
                        fontSize="xs"
                        title={session.user_agent}
                      >
                        {session.user_agent || "—"}
                      </Box>
                    </Table.Cell>
                    <Table.Cell>
                      <Text fontSize="xs">{formatTimestamp(session.created_at)}</Text>
                    </Table.Cell>
                    <Table.Cell>
                      <Text fontSize="xs">
                        {formatTimestamp(session.last_seen_at)}
                      </Text>
                    </Table.Cell>
                    <Table.Cell>
                      <Text fontSize="xs">{formatTimestamp(session.expires_at)}</Text>
                    </Table.Cell>
                    <Table.Cell>
                      {session.current ? (
                        <Badge size="sm" variant="subtle" colorPalette="green">
                          Current session
                        </Badge>
                      ) : (
                        <Badge size="sm" variant="subtle" colorPalette="gray">
                          Active
                        </Badge>
                      )}
                    </Table.Cell>
                    <Table.Cell textAlign="end">
                      <Button
                        size="xs"
                        variant="outline"
                        colorPalette="red"
                        disabled={session.current}
                        onClick={() => setSessionToRevoke(session)}
                      >
                        Revoke
                      </Button>
                    </Table.Cell>
                  </Table.Row>
                ))}
              </Table.Body>
            </Table.Root>
          </Box>
        )}
      </Section>

      <Section
        title="Linked OIDC Identities"
        description="External identity provider accounts linked to your account. Identities are matched strictly by issuer and subject."
      >
        {oidcError ? (
          <Box mb="4">
            <ErrorBox>{oidcError}</ErrorBox>
          </Box>
        ) : null}

        {federatedIdentities.length === 0 ? (
          <Text fontSize="sm" color="fg.muted" mb="4">
            No OIDC identities are linked to your account.
          </Text>
        ) : (
          <Box
            borderWidth="1px"
            borderColor="border.subtle"
            borderRadius="md"
            overflowX="auto"
            mb="4"
          >
            <Table.Root size="sm" variant="line">
              <Table.Header>
                <Table.Row>
                  <Table.ColumnHeader>Provider</Table.ColumnHeader>
                  <Table.ColumnHeader>Email</Table.ColumnHeader>
                  <Table.ColumnHeader>Subject</Table.ColumnHeader>
                  <Table.ColumnHeader>Linked</Table.ColumnHeader>
                  <Table.ColumnHeader textAlign="end">Actions</Table.ColumnHeader>
                </Table.Row>
              </Table.Header>
              <Table.Body>
                {federatedIdentities.map((identity) => (
                  <Table.Row key={identity.id}>
                    <Table.Cell>
                      <Text fontSize="sm" fontWeight="medium">
                        {providerName(identity.provider_id)}
                      </Text>
                      <Text fontSize="xs" color="fg.muted">
                        {identity.issuer}
                      </Text>
                    </Table.Cell>
                    <Table.Cell>
                      <Text fontSize="sm">{identity.email || "—"}</Text>
                    </Table.Cell>
                    <Table.Cell>
                      <Text fontSize="xs" fontFamily="mono">
                        {identity.subject}
                      </Text>
                    </Table.Cell>
                    <Table.Cell>
                      <Text fontSize="xs">
                        {formatTimestamp(identity.created_at)}
                      </Text>
                    </Table.Cell>
                    <Table.Cell textAlign="end">
                      <Button
                        size="xs"
                        variant="outline"
                        colorPalette="red"
                        onClick={() => setIdentityToUnlink(identity)}
                      >
                        Unlink
                      </Button>
                    </Table.Cell>
                  </Table.Row>
                ))}
              </Table.Body>
            </Table.Root>
          </Box>
        )}

        {providers.length > 0 ? (
          <Box>
            <Text fontSize="sm" fontWeight="medium" mb="2">
              Link an identity
            </Text>
            <Flex gap="2" wrap="wrap">
              {providers.map((provider) => (
                <Button
                  key={provider.id}
                  asChild
                  size="sm"
                  variant="outline"
                  gap="1.5"
                >
                  <a
                    href={`/api/v1/auth/oidc/${encodeURIComponent(provider.id)}/link`}
                    style={{ textDecoration: "none", color: "inherit" }}
                  >
                    <Link2 size={14} />
                    Link {provider.name}
                  </a>
                </Button>
              ))}
            </Flex>
          </Box>
        ) : (
          <Text fontSize="sm" color="fg.muted">
            No OIDC providers are enabled.
          </Text>
        )}
      </Section>

      <ConfirmDialog
        open={sessionToRevoke !== null}
        onOpenChange={(open) => {
          if (!open) {
            setSessionToRevoke(null);
          }
        }}
        title="Revoke session"
        description={
          <>
            Revoke the session from{" "}
            <Text as="span" fontWeight="semibold" fontFamily="mono">
              {sessionToRevoke?.ip_address || "unknown IP"}
            </Text>
            ? That device will be signed out immediately.
          </>
        }
        confirmLabel="Revoke"
        loading={revoking}
        onConfirm={handleRevokeSession}
      />

      <ConfirmDialog
        open={identityToUnlink !== null}
        onOpenChange={(open) => {
          if (!open) {
            setIdentityToUnlink(null);
          }
        }}
        title="Unlink OIDC identity"
        description={
          <>
            Unlink{" "}
            <Text as="span" fontWeight="semibold">
              {identityToUnlink
                ? providerName(identityToUnlink.provider_id)
                : "this identity"}
            </Text>
            ? You will no longer be able to sign in with it.
          </>
        }
        confirmLabel="Unlink"
        loading={unlinking}
        onConfirm={handleUnlinkIdentity}
      />
    </Box>
  );
}
