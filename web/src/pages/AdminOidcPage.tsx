import { useCallback, useEffect, useState, type FormEvent } from "react";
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
import { Navigate } from "@tanstack/react-router";
import { Plus } from "lucide-react";
import { api, ApiError, type OIDCProvider } from "../api/client";
import { useAuth } from "../context/AuthContext";
import {
  AppDialog,
  CheckboxField,
  ConfirmDialog,
  ErrorBox,
  PageHeader,
  TextField,
} from "../components/ui";

function CreateOIDCProviderDialog({
  open,
  onOpenChange,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCreated: () => void;
}) {
  const [name, setName] = useState("");
  const [issuerUrl, setIssuerUrl] = useState("");
  const [clientId, setClientId] = useState("");
  const [clientSecret, setClientSecret] = useState("");
  const [scopes, setScopes] = useState("openid profile email");
  const [allowJit, setAllowJit] = useState(false);
  const [enabled, setEnabled] = useState(true);
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  function reset() {
    setName("");
    setIssuerUrl("");
    setClientId("");
    setClientSecret("");
    setScopes("openid profile email");
    setAllowJit(false);
    setEnabled(true);
    setError("");
  }

  function handleOpenChange(nextOpen: boolean) {
    if (!nextOpen) {
      reset();
    }
    onOpenChange(nextOpen);
  }

  async function handleSubmit(event: FormEvent<HTMLElement>) {
    event.preventDefault();
    setError("");
    if (
      !name.trim() ||
      !issuerUrl.trim() ||
      !clientId.trim() ||
      !clientSecret
    ) {
      setError("Name, issuer URL, client ID, and client secret are required.");
      return;
    }

    setSubmitting(true);
    try {
      await api.createOIDCProvider({
        name: name.trim(),
        issuer_url: issuerUrl.trim(),
        client_id: clientId.trim(),
        client_secret: clientSecret,
        scopes: scopes.trim() || "openid profile email",
        allow_jit_provisioning: allowJit,
        enabled,
      });
      onCreated();
      handleOpenChange(false);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to create OIDC provider.",
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <AppDialog
      open={open}
      onOpenChange={handleOpenChange}
      title="Create OIDC Provider"
    >
      <VStack as="form" gap="4" align="stretch" onSubmit={(event) => void handleSubmit(event)}>
        <ErrorBox>{error}</ErrorBox>
        <TextField
          label="Name"
          value={name}
          onChange={setName}
          placeholder="Keycloak"
          required
        />
        <TextField
          label="Issuer URL"
          value={issuerUrl}
          onChange={setIssuerUrl}
          placeholder="https://idp.example.com/realms/main"
          required
        />
        <TextField
          label="Client ID"
          value={clientId}
          onChange={setClientId}
          required
        />
        <TextField
          label="Client Secret"
          type="password"
          value={clientSecret}
          onChange={setClientSecret}
          autoComplete="new-password"
          required
        />
        <TextField
          label="Scopes"
          value={scopes}
          onChange={setScopes}
          placeholder="openid profile email"
          helper={
            <Text fontSize="xs" color="fg.muted">
              Space-separated OIDC scopes.
            </Text>
          }
        />
        <VStack align="flex-start" gap="2">
          <CheckboxField
            label="Allow JIT provisioning for unknown users"
            checked={allowJit}
            onChange={setAllowJit}
          />
          <CheckboxField label="Enabled" checked={enabled} onChange={setEnabled} />
        </VStack>
        <Flex justify="flex-end" gap="2" mt="2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => handleOpenChange(false)}
          >
            Cancel
          </Button>
          <Button type="submit" size="sm" colorPalette="blue" loading={submitting}>
            Create Provider
          </Button>
        </Flex>
      </VStack>
    </AppDialog>
  );
}

export function AdminOidcPage() {
  const { user } = useAuth();
  const isAdmin = Boolean(user?.is_system_admin);

  const [providers, setProviders] = useState<OIDCProvider[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [actionError, setActionError] = useState("");
  const [createOpen, setCreateOpen] = useState(false);
  const [providerToDelete, setProviderToDelete] = useState<OIDCProvider | null>(
    null,
  );
  const [deleting, setDeleting] = useState(false);

  const loadProviders = useCallback(async () => {
    if (!isAdmin) {
      return;
    }
    setLoading(true);
    setError("");
    try {
      const list = await api.listOIDCProviders();
      setProviders(list);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to load OIDC providers.",
      );
    } finally {
      setLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    setActionError("");
    if (isAdmin) {
      void loadProviders();
    }
  }, [isAdmin, loadProviders]);

  if (!isAdmin) {
    return <Navigate to="/" replace />;
  }

  async function handleDelete() {
    if (!providerToDelete) {
      return;
    }
    setDeleting(true);
    setActionError("");
    try {
      await api.deleteOIDCProvider(providerToDelete.id);
      setProviders((previous) =>
        previous.filter((provider) => provider.id !== providerToDelete.id),
      );
      setProviderToDelete(null);
    } catch (err) {
      setActionError(
        err instanceof ApiError ? err.message : "Failed to delete OIDC provider.",
      );
      setProviderToDelete(null);
    } finally {
      setDeleting(false);
    }
  }

  return (
    <Box>
      <PageHeader
        title="OIDC Providers"
        description="Configure external OpenID Connect identity providers for sign-in and account linking."
        actions={
          <Button
            size="sm"
            colorPalette="blue"
            onClick={() => setCreateOpen(true)}
            gap="1.5"
          >
            <Plus size={16} />
            Create Provider
          </Button>
        }
      />

      {actionError ? (
        <Box mb="4">
          <ErrorBox>{actionError}</ErrorBox>
        </Box>
      ) : null}

      {loading ? (
        <Flex justify="center" py="12">
          <Spinner size="md" />
        </Flex>
      ) : error ? (
        <VStack align="stretch" gap="3">
          <ErrorBox>{error}</ErrorBox>
          <Box>
            <Button size="sm" variant="outline" onClick={() => void loadProviders()}>
              Retry
            </Button>
          </Box>
        </VStack>
      ) : providers.length === 0 ? (
        <Box
          borderWidth="1px"
          borderColor="border.subtle"
          borderRadius="md"
          py="12"
          textAlign="center"
        >
          <Heading as="h2" size="sm" fontWeight="semibold" mb="1">
            No OIDC providers
          </Heading>
          <Text fontSize="sm" color="fg.muted">
            Create a provider to allow users to sign in with an external
            identity provider.
          </Text>
        </Box>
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
                <Table.ColumnHeader>Name</Table.ColumnHeader>
                <Table.ColumnHeader>Issuer URL</Table.ColumnHeader>
                <Table.ColumnHeader>Client ID</Table.ColumnHeader>
                <Table.ColumnHeader>Scopes</Table.ColumnHeader>
                <Table.ColumnHeader>JIT Provisioning</Table.ColumnHeader>
                <Table.ColumnHeader>Status</Table.ColumnHeader>
                <Table.ColumnHeader textAlign="end">Actions</Table.ColumnHeader>
              </Table.Row>
            </Table.Header>
            <Table.Body>
              {providers.map((provider) => (
                <Table.Row key={provider.id}>
                  <Table.Cell>
                    <Text fontSize="sm" fontWeight="medium">
                      {provider.name}
                    </Text>
                  </Table.Cell>
                  <Table.Cell>
                    <Text fontSize="xs" fontFamily="mono" wordBreak="break-all">
                      {provider.issuer_url}
                    </Text>
                  </Table.Cell>
                  <Table.Cell>
                    <Text fontSize="xs" fontFamily="mono">
                      {provider.client_id}
                    </Text>
                  </Table.Cell>
                  <Table.Cell>
                    <Text fontSize="xs" fontFamily="mono">
                      {provider.scopes}
                    </Text>
                  </Table.Cell>
                  <Table.Cell>
                    <Badge
                      size="sm"
                      variant="subtle"
                      colorPalette={provider.allow_jit_provisioning ? "blue" : "gray"}
                    >
                      {provider.allow_jit_provisioning ? "Enabled" : "Disabled"}
                    </Badge>
                  </Table.Cell>
                  <Table.Cell>
                    <Badge
                      size="sm"
                      variant="subtle"
                      colorPalette={provider.enabled ? "green" : "gray"}
                    >
                      {provider.enabled ? "Enabled" : "Disabled"}
                    </Badge>
                  </Table.Cell>
                  <Table.Cell textAlign="end">
                    <Button
                      size="xs"
                      variant="outline"
                      colorPalette="red"
                      onClick={() => setProviderToDelete(provider)}
                    >
                      Delete
                    </Button>
                  </Table.Cell>
                </Table.Row>
              ))}
            </Table.Body>
          </Table.Root>
        </Box>
      )}

      <CreateOIDCProviderDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        onCreated={() => void loadProviders()}
      />

      <ConfirmDialog
        open={providerToDelete !== null}
        onOpenChange={(open) => {
          if (!open) {
            setProviderToDelete(null);
          }
        }}
        title="Delete OIDC provider"
        description={
          <>
            Delete provider{" "}
            <Text as="span" fontWeight="semibold">
              {providerToDelete?.name || "this provider"}
            </Text>
            ? Linked federated identities for this provider will be removed.
          </>
        }
        confirmLabel="Delete"
        loading={deleting}
        onConfirm={handleDelete}
      />
    </Box>
  );
}
