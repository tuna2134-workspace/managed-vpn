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
import { Plus } from "lucide-react";
import { api, ApiError, type PreAuthKey } from "../api/client";
import { useAuth } from "../context/AuthContext";
import {
  AppDialog,
  CheckboxField,
  ConfirmDialog,
  CopyButton,
  ErrorBox,
  PageHeader,
  TextField,
  formatTimestamp,
} from "../components/ui";

function keyStatus(key: PreAuthKey): {
  label: string;
  colorPalette: string;
} {
  if (key.revoked) {
    return { label: "Revoked", colorPalette: "red" };
  }
  if (key.expires_at > 0 && key.expires_at * 1000 < Date.now()) {
    return { label: "Expired", colorPalette: "orange" };
  }
  return { label: "Active", colorPalette: "green" };
}

function CreateKeyDialog({
  open,
  onOpenChange,
  orgId,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  orgId: string | null;
  onCreated: () => void;
}) {
  const [reusable, setReusable] = useState(false);
  const [ephemeral, setEphemeral] = useState(false);
  const [expiresHours, setExpiresHours] = useState("24");
  const [tagsInput, setTagsInput] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [created, setCreated] = useState<{
    key: PreAuthKey;
    raw_key: string;
  } | null>(null);

  function reset() {
    setReusable(false);
    setEphemeral(false);
    setExpiresHours("24");
    setTagsInput("");
    setError("");
    setCreated(null);
  }

  function handleOpenChange(nextOpen: boolean) {
    if (!nextOpen) {
      reset();
    }
    onOpenChange(nextOpen);
  }

  async function handleSubmit(event: FormEvent<HTMLElement>) {
    event.preventDefault();
    if (!orgId) {
      return;
    }
    setError("");
    const hours = Number(expiresHours);
    if (!Number.isFinite(hours) || hours < 1) {
      setError("Expiry must be at least 1 hour.");
      return;
    }
    const tags = tagsInput
      .split(",")
      .map((tag) => tag.trim())
      .filter(Boolean);

    setSubmitting(true);
    try {
      const result = await api.createKey(orgId, {
        reusable,
        ephemeral,
        expires_in_hours: Math.floor(hours),
        tags,
      });
      setCreated(result);
      onCreated();
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to create pre-auth key.",
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <AppDialog
      open={open}
      onOpenChange={handleOpenChange}
      title={created ? "Pre-Auth Key Created" : "Create Pre-Auth Key"}
    >
      {created ? (
        <VStack gap="4" align="stretch">
          <Box
            borderWidth="1px"
            borderColor="orange.300"
            bg="orange.50"
            color="orange.800"
            px="3"
            py="2"
            borderRadius="md"
            fontSize="sm"
          >
            Copy this key now. It is shown only once and cannot be retrieved
            again after you close this dialog.
          </Box>

          <Box>
            <Text fontSize="sm" fontWeight="medium" mb="1.5">
              Raw key
            </Text>
            <Box
              p="3"
              bg="gray.50"
              borderWidth="1px"
              borderColor="border.subtle"
              borderRadius="md"
              fontFamily="mono"
              fontSize="sm"
              wordBreak="break-all"
            >
              {created.raw_key}
            </Box>
          </Box>

          <Flex gap="2" align="center">
            <CopyButton value={created.raw_key} label="Copy key" />
            <Badge variant="subtle" colorPalette={created.key.reusable ? "blue" : "gray"}>
              {created.key.reusable ? "Reusable" : "Single-use"}
            </Badge>
            {created.key.ephemeral ? (
              <Badge variant="subtle" colorPalette="purple">
                Ephemeral
              </Badge>
            ) : null}
          </Flex>

          <Flex justify="flex-end">
            <Button size="sm" colorPalette="blue" onClick={() => handleOpenChange(false)}>
              Done
            </Button>
          </Flex>
        </VStack>
      ) : (
        <VStack as="form" gap="4" align="stretch" onSubmit={(event) => void handleSubmit(event)}>
          <ErrorBox>{error}</ErrorBox>

          <VStack align="flex-start" gap="2">
            <CheckboxField
              label="Reusable — key can register multiple machines"
              checked={reusable}
              onChange={setReusable}
            />
            <CheckboxField
              label="Ephemeral — registered machines are removed when offline"
              checked={ephemeral}
              onChange={setEphemeral}
            />
          </VStack>

          <TextField
            label="Expires in (hours)"
            type="number"
            value={expiresHours}
            onChange={setExpiresHours}
            required
          />
          <TextField
            label="Tags (optional, comma separated)"
            value={tagsInput}
            onChange={setTagsInput}
            placeholder="tag:server, region:us"
          />

          <Flex justify="flex-end" gap="2" mt="2">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => handleOpenChange(false)}
            >
              Cancel
            </Button>
            <Button
              type="submit"
              size="sm"
              colorPalette="blue"
              loading={submitting}
              disabled={!orgId}
            >
              Create Key
            </Button>
          </Flex>
        </VStack>
      )}
    </AppDialog>
  );
}

export function KeysPage() {
  const { activeOrg } = useAuth();
  const orgId = activeOrg?.id ?? null;

  const [keys, setKeys] = useState<PreAuthKey[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [actionError, setActionError] = useState("");
  const [createOpen, setCreateOpen] = useState(false);
  const [keyToRevoke, setKeyToRevoke] = useState<PreAuthKey | null>(null);
  const [revoking, setRevoking] = useState(false);

  const loadKeys = useCallback(async () => {
    if (!orgId) {
      setKeys([]);
      return;
    }
    setLoading(true);
    setError("");
    try {
      const list = await api.listKeys(orgId);
      setKeys(list);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to load pre-auth keys.",
      );
    } finally {
      setLoading(false);
    }
  }, [orgId]);

  useEffect(() => {
    setActionError("");
    void loadKeys();
  }, [loadKeys]);

  async function handleRevoke() {
    if (!orgId || !keyToRevoke) {
      return;
    }
    setRevoking(true);
    setActionError("");
    try {
      await api.revokeKey(orgId, keyToRevoke.id);
      setKeys((previous) =>
        previous.map((key) =>
          key.id === keyToRevoke.id ? { ...key, revoked: true } : key,
        ),
      );
      setKeyToRevoke(null);
    } catch (err) {
      setActionError(
        err instanceof ApiError ? err.message : "Failed to revoke pre-auth key.",
      );
      setKeyToRevoke(null);
    } finally {
      setRevoking(false);
    }
  }

  return (
    <Box>
      <PageHeader
        title="Pre-Auth Keys"
        description={
          activeOrg
            ? `Keys that allow machines to register in ${activeOrg.name}`
            : "Keys that allow machines to register"
        }
        actions={
          <Button
            size="sm"
            colorPalette="blue"
            disabled={!orgId}
            onClick={() => setCreateOpen(true)}
            gap="1.5"
          >
            <Plus size={16} />
            Create Key
          </Button>
        }
      />

      {actionError ? (
        <Box mb="4">
          <ErrorBox>{actionError}</ErrorBox>
        </Box>
      ) : null}

      {!orgId ? (
        <Text fontSize="sm" color="fg.muted">
          You do not belong to an organization yet.
        </Text>
      ) : loading ? (
        <Flex justify="center" py="12">
          <Spinner size="md" />
        </Flex>
      ) : error ? (
        <VStack align="stretch" gap="3">
          <ErrorBox>{error}</ErrorBox>
          <Box>
            <Button size="sm" variant="outline" onClick={() => void loadKeys()}>
              Retry
            </Button>
          </Box>
        </VStack>
      ) : keys.length === 0 ? (
        <Box
          borderWidth="1px"
          borderColor="border.subtle"
          borderRadius="md"
          py="12"
          textAlign="center"
        >
          <Heading as="h2" size="sm" fontWeight="semibold" mb="1">
            No pre-auth keys
          </Heading>
          <Text fontSize="sm" color="fg.muted">
            Create a key to let a new machine join this organization.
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
                <Table.ColumnHeader>Prefix</Table.ColumnHeader>
                <Table.ColumnHeader>Type</Table.ColumnHeader>
                <Table.ColumnHeader>Uses</Table.ColumnHeader>
                <Table.ColumnHeader>Expiry</Table.ColumnHeader>
                <Table.ColumnHeader>Status</Table.ColumnHeader>
                <Table.ColumnHeader textAlign="end">Actions</Table.ColumnHeader>
              </Table.Row>
            </Table.Header>
            <Table.Body>
              {keys.map((key) => {
                const status = keyStatus(key);
                return (
                  <Table.Row key={key.id}>
                    <Table.Cell>
                      <Text fontSize="sm" fontFamily="mono">
                        {key.key_prefix}
                      </Text>
                    </Table.Cell>
                    <Table.Cell>
                      <Flex gap="1.5" wrap="wrap">
                        <Badge
                          size="sm"
                          variant="subtle"
                          colorPalette={key.reusable ? "blue" : "gray"}
                        >
                          {key.reusable ? "Reusable" : "Single-use"}
                        </Badge>
                        {key.ephemeral ? (
                          <Badge size="sm" variant="subtle" colorPalette="purple">
                            Ephemeral
                          </Badge>
                        ) : null}
                      </Flex>
                    </Table.Cell>
                    <Table.Cell>
                      <Text fontSize="sm">{key.used_count}</Text>
                    </Table.Cell>
                    <Table.Cell>
                      <Text fontSize="xs">
                        {formatTimestamp(key.expires_at, "Never")}
                      </Text>
                    </Table.Cell>
                    <Table.Cell>
                      <Badge
                        size="sm"
                        variant="subtle"
                        colorPalette={status.colorPalette}
                      >
                        {status.label}
                      </Badge>
                    </Table.Cell>
                    <Table.Cell textAlign="end">
                      <Button
                        size="xs"
                        variant="outline"
                        colorPalette="red"
                        disabled={key.revoked}
                        onClick={() => setKeyToRevoke(key)}
                      >
                        Revoke
                      </Button>
                    </Table.Cell>
                  </Table.Row>
                );
              })}
            </Table.Body>
          </Table.Root>
        </Box>
      )}

      <CreateKeyDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        orgId={orgId}
        onCreated={() => void loadKeys()}
      />

      <ConfirmDialog
        open={keyToRevoke !== null}
        onOpenChange={(open) => {
          if (!open) {
            setKeyToRevoke(null);
          }
        }}
        title="Revoke pre-auth key"
        description={
          <>
            Revoke key{" "}
            <Text as="span" fontFamily="mono" fontWeight="semibold">
              {keyToRevoke?.key_prefix}
            </Text>
            ? Machines will no longer be able to register with it.
          </>
        }
        confirmLabel="Revoke"
        loading={revoking}
        onConfirm={handleRevoke}
      />
    </Box>
  );
}
