import { useCallback, useEffect, useState } from "react";
import {
  Badge,
  Box,
  Button,
  Flex,
  Heading,
  Input,
  Spinner,
  Table,
  Text,
  VStack,
} from "@chakra-ui/react";
import { Plus, Trash2 } from "lucide-react";
import { api, ApiError, type VPNNode } from "../api/client";
import { useAuth } from "../context/AuthContext";
import {
  AppDialog,
  ConfirmDialog,
  CopyButton,
  ErrorBox,
  PageHeader,
  formatTimestamp,
} from "../components/ui";

const ONLINE_WINDOW_SECONDS = 180;

function isNodeOnline(node: VPNNode): boolean {
  if (!node.last_seen_at || node.last_seen_at <= 0) {
    return false;
  }
  return Date.now() / 1000 - node.last_seen_at < ONLINE_WINDOW_SECONDS;
}

function AddMachineDialog({
  open,
  onOpenChange,
  orgId,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  orgId: string | null;
}) {
  const [authKey, setAuthKey] = useState("");
  const [generating, setGenerating] = useState(false);
  const [error, setError] = useState("");

  const server = typeof window !== "undefined" ? window.location.origin : "";
  const trimmedKey = authKey.trim();
  const command = `vpnclient up --server ${server} --auth-key ${
    trimmedKey || "<auth-key>"
  }`;

  function handleOpenChange(nextOpen: boolean) {
    if (!nextOpen) {
      setAuthKey("");
      setError("");
    }
    onOpenChange(nextOpen);
  }

  async function handleGenerateKey() {
    if (!orgId) {
      return;
    }
    setGenerating(true);
    setError("");
    try {
      const result = await api.createKey(orgId, {
        reusable: false,
        ephemeral: false,
        expires_in_hours: 1,
        tags: [],
      });
      setAuthKey(result.raw_key);
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.message
          : "Failed to generate a pre-auth key.",
      );
    } finally {
      setGenerating(false);
    }
  }

  return (
    <AppDialog
      open={open}
      onOpenChange={handleOpenChange}
      title="Add Machine"
    >
      <VStack gap="4" align="stretch">
        <Text fontSize="sm" color="fg.muted">
          Run this command on the machine you want to join the mesh. It
          registers the device with the current organization.
        </Text>

        <ErrorBox>{error}</ErrorBox>

        <Box>
          <Text fontSize="sm" fontWeight="medium" mb="1.5">
            Pre-auth key
          </Text>
          <Flex gap="2">
            <Input
              value={authKey}
              onChange={(event) => setAuthKey(event.target.value)}
              placeholder="vpk_... or generate a new key"
              fontFamily="mono"
              fontSize="sm"
            />
            <Button
              type="button"
              variant="outline"
              loading={generating}
              onClick={() => void handleGenerateKey()}
              flexShrink={0}
            >
              Generate key
            </Button>
          </Flex>
          <Text fontSize="xs" color="fg.muted" mt="1.5">
            Generates a single-use key valid for 1 hour. Alternatively, paste
            any existing pre-auth key.
          </Text>
        </Box>

        <Box>
          <Flex align="center" justify="space-between" mb="1.5">
            <Text fontSize="sm" fontWeight="medium">
              Registration command
            </Text>
            <CopyButton value={command} disabled={!trimmedKey} />
          </Flex>
          <Box
            as="pre"
            m="0"
            p="3"
            bg="gray.50"
            borderWidth="1px"
            borderColor="border.subtle"
            borderRadius="md"
            fontFamily="mono"
            fontSize="sm"
            whiteSpace="pre-wrap"
            wordBreak="break-all"
          >
            {command}
          </Box>
          {!trimmedKey ? (
            <Text fontSize="xs" color="orange.600" mt="1.5">
              Generate or paste a pre-auth key to display and copy the exact
              command.
            </Text>
          ) : null}
        </Box>

        <Flex justify="flex-end">
          <Button variant="outline" size="sm" onClick={() => handleOpenChange(false)}>
            Close
          </Button>
        </Flex>
      </VStack>
    </AppDialog>
  );
}

export function MachinesPage() {
  const { activeOrg } = useAuth();
  const orgId = activeOrg?.id ?? null;

  const [nodes, setNodes] = useState<VPNNode[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [actionError, setActionError] = useState("");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [addOpen, setAddOpen] = useState(false);
  const [nodeToDelete, setNodeToDelete] = useState<VPNNode | null>(null);
  const [deleting, setDeleting] = useState(false);

  const loadNodes = useCallback(async () => {
    if (!orgId) {
      setNodes([]);
      return;
    }
    setLoading(true);
    setError("");
    try {
      const list = await api.listNodes(orgId);
      setNodes(list);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to load machines.",
      );
    } finally {
      setLoading(false);
    }
  }, [orgId]);

  useEffect(() => {
    setActionError("");
    void loadNodes();
  }, [loadNodes]);

  async function toggleAuthorized(node: VPNNode) {
    if (!orgId) {
      return;
    }
    const nextAuthorized = !node.authorized;
    setBusyId(node.id);
    setActionError("");
    try {
      await api.updateNode(orgId, node.id, { authorized: nextAuthorized });
      setNodes((previous) =>
        previous.map((item) =>
          item.id === node.id ? { ...item, authorized: nextAuthorized } : item,
        ),
      );
    } catch (err) {
      setActionError(
        err instanceof ApiError
          ? err.message
          : "Failed to update machine authorization.",
      );
    } finally {
      setBusyId(null);
    }
  }

  async function handleDelete() {
    if (!orgId || !nodeToDelete) {
      return;
    }
    setDeleting(true);
    setActionError("");
    try {
      await api.deleteNode(orgId, nodeToDelete.id);
      setNodes((previous) => previous.filter((item) => item.id !== nodeToDelete.id));
      setNodeToDelete(null);
    } catch (err) {
      setActionError(
        err instanceof ApiError ? err.message : "Failed to delete machine.",
      );
      setNodeToDelete(null);
    } finally {
      setDeleting(false);
    }
  }

  return (
    <Box>
      <PageHeader
        title="VPN Clients"
        description={
          activeOrg
            ? `Machines registered in ${activeOrg.name}`
            : "Machines registered in your organization"
        }
        actions={
          <Button
            size="sm"
            colorPalette="blue"
            disabled={!orgId}
            onClick={() => setAddOpen(true)}
            gap="1.5"
          >
            <Plus size={16} />
            Add Machine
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
            <Button size="sm" variant="outline" onClick={() => void loadNodes()}>
              Retry
            </Button>
          </Box>
        </VStack>
      ) : nodes.length === 0 ? (
        <Box
          borderWidth="1px"
          borderColor="border.subtle"
          borderRadius="md"
          py="12"
          textAlign="center"
        >
          <Heading as="h2" size="sm" fontWeight="semibold" mb="1">
            No machines yet
          </Heading>
          <Text fontSize="sm" color="fg.muted">
            Use “Add Machine” to generate a registration command for your first
            device.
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
                <Table.ColumnHeader>Status</Table.ColumnHeader>
                <Table.ColumnHeader>Name / Hostname</Table.ColumnHeader>
                <Table.ColumnHeader>Mesh IP</Table.ColumnHeader>
                <Table.ColumnHeader>Endpoint</Table.ColumnHeader>
                <Table.ColumnHeader>Last Seen</Table.ColumnHeader>
                <Table.ColumnHeader>Authorized</Table.ColumnHeader>
                <Table.ColumnHeader textAlign="end">Actions</Table.ColumnHeader>
              </Table.Row>
            </Table.Header>
            <Table.Body>
              {nodes.map((node) => {
                const online = isNodeOnline(node);
                return (
                  <Table.Row key={node.id}>
                    <Table.Cell>
                      <Flex align="center" gap="2">
                        <Box
                          w="8px"
                          h="8px"
                          borderRadius="full"
                          bg={online ? "green.500" : "gray.400"}
                          flexShrink={0}
                        />
                        <Text fontSize="sm">{online ? "Online" : "Offline"}</Text>
                      </Flex>
                    </Table.Cell>
                    <Table.Cell>
                      <Text fontSize="sm" fontWeight="medium">
                        {node.name || "—"}
                      </Text>
                      <Text fontSize="xs" color="fg.muted" fontFamily="mono">
                        {node.hostname || "—"}
                      </Text>
                    </Table.Cell>
                    <Table.Cell>
                      <Text fontSize="sm" fontFamily="mono">
                        {node.mesh_ip}
                      </Text>
                    </Table.Cell>
                    <Table.Cell>
                      <Text fontSize="xs" fontFamily="mono">
                        {node.endpoint || "—"}
                      </Text>
                    </Table.Cell>
                    <Table.Cell>
                      <Text fontSize="xs">
                        {formatTimestamp(node.last_seen_at, "Never")}
                      </Text>
                    </Table.Cell>
                    <Table.Cell>
                      <Badge
                        size="sm"
                        variant="subtle"
                        colorPalette={node.authorized ? "green" : "orange"}
                      >
                        {node.authorized ? "Authorized" : "Pending"}
                      </Badge>
                    </Table.Cell>
                    <Table.Cell textAlign="end">
                      <Flex justify="flex-end" gap="2">
                        <Button
                          size="xs"
                          variant="outline"
                          loading={busyId === node.id}
                          onClick={() => void toggleAuthorized(node)}
                        >
                          {node.authorized ? "Revoke" : "Authorize"}
                        </Button>
                        <Button
                          size="xs"
                          variant="outline"
                          colorPalette="red"
                          onClick={() => setNodeToDelete(node)}
                          gap="1"
                        >
                          <Trash2 size={13} />
                          Delete
                        </Button>
                      </Flex>
                    </Table.Cell>
                  </Table.Row>
                );
              })}
            </Table.Body>
          </Table.Root>
        </Box>
      )}

      <AddMachineDialog
        open={addOpen}
        onOpenChange={setAddOpen}
        orgId={orgId}
      />

      <ConfirmDialog
        open={nodeToDelete !== null}
        onOpenChange={(open) => {
          if (!open) {
            setNodeToDelete(null);
          }
        }}
        title="Delete machine"
        description={
          <>
            Remove{" "}
            <Text as="span" fontWeight="semibold">
              {nodeToDelete?.name || nodeToDelete?.hostname || "this machine"}
            </Text>{" "}
            from the organization? This cannot be undone.
          </>
        }
        confirmLabel="Delete"
        loading={deleting}
        onConfirm={handleDelete}
      />
    </Box>
  );
}
