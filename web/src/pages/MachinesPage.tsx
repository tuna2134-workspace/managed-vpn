import { useCallback, useEffect, useState } from "react";
import {
  Badge,
  Box,
  Button,
  Flex,
  Heading,
  Input,
  NativeSelect,
  Spinner,
  Table,
  Text,
  Textarea,
  VStack,
} from "@chakra-ui/react";
import { Plus, Trash2 } from "lucide-react";
import { api, ApiError, type VPNNode } from "../api/client";
import { useAuth } from "../context/AuthContext";
import {
  AppDialog,
  CheckboxField,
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

function nearestHubLatency(node: VPNNode): number | null {
  if (!node.hub_latencies) {
    return null;
  }
  const latencies = Object.values(node.hub_latencies).filter(
    (value): value is number =>
      typeof value === "number" && Number.isFinite(value),
  );
  if (latencies.length === 0) {
    return null;
  }
  return Math.round(Math.min(...latencies));
}

function connectionBadge(
  node: VPNNode,
  nodes: VPNNode[],
): { label: string; colorPalette: "green" | "purple" | "blue" } {
  if (node.is_hub && (node.relay_port ?? 0) > 0) {
    return { label: "Hub Relay", colorPalette: "blue" };
  }
  if (node.connection_mode === "relayed" || node.relay_hub_id) {
    const relayHub = nodes.find(
      (candidate) => candidate.id === node.relay_hub_id && candidate.is_hub,
    );
    const relayHubName = relayHub
      ? relayHub.name || relayHub.hostname || relayHub.id
      : "";
    return {
      label: relayHubName ? `Relayed via ${relayHubName}` : "Relayed",
      colorPalette: "purple",
    };
  }
  return { label: "Direct", colorPalette: "green" };
}

function sanitizeDnsLabel(value: string): string {
  const sanitized = Array.from(value.toLowerCase())
    .map((char) => (/^[a-z0-9-]$/.test(char) ? char : "-"))
    .join("");
  return sanitized.replace(/^-+|-+$/g, "").slice(0, 63).replace(/-+$/g, "");
}

interface DnsRecord {
  name: string;
  shortName: string;
  value: string;
}

function buildDnsRecords(node: VPNNode, dnsDomain: string): DnsRecord[] {
  const domain = dnsDomain.trim().replace(/^\.+|\.+$/g, "");
  const nodeLabel =
    sanitizeDnsLabel(node.name || node.hostname || node.id) || node.id;
  const suffix = domain ? `.${domain}` : "";
  const records: DnsRecord[] = [
    {
      name: `${nodeLabel}${suffix}`,
      shortName: nodeLabel,
      value: node.mesh_ip,
    },
  ];

  const interfaceIps = node.interface_ips ?? {};
  for (const ifname of Object.keys(interfaceIps).sort()) {
    const ips = (interfaceIps[ifname] ?? []).filter(
      (ip) => typeof ip === "string" && ip.trim() !== "",
    );
    if (ips.length === 0) {
      continue;
    }
    const ifLabel = sanitizeDnsLabel(ifname);
    if (!ifLabel) {
      continue;
    }
    records.push({
      name: `${ifLabel}.${nodeLabel}${suffix}`,
      shortName: `${ifLabel}.${nodeLabel}`,
      value: ips.join(", "),
    });
  }
  return records;
}

function DnsSettingsDialog({
  open,
  onOpenChange,
  node,
  orgId,
  dnsDomain,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  node: VPNNode | null;
  orgId: string | null;
  dnsDomain: string;
  onSaved: () => Promise<void>;
}) {
  const [dnsEnabled, setDnsEnabled] = useState(false);
  const [resolversText, setResolversText] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!open || !node) {
      return;
    }
    setDnsEnabled(Boolean(node.dns_enabled));
    setResolversText((node.dns_resolvers ?? []).join("\n"));
    setError("");
  }, [open, node]);

  const records = node ? buildDnsRecords(node, dnsDomain) : [];

  async function handleSave() {
    if (!orgId || !node) {
      return;
    }
    const dnsResolvers = resolversText
      .split(/[\s,]+/)
      .map((value) => value.trim())
      .filter(Boolean);
    setSaving(true);
    setError("");
    try {
      await api.updateNode(orgId, node.id, {
        dns_enabled: dnsEnabled,
        dns_resolvers: dnsResolvers,
      });
      await onSaved();
      onOpenChange(false);
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.message
          : "Failed to update DNS settings.",
      );
    } finally {
      setSaving(false);
    }
  }

  return (
    <AppDialog
      open={open}
      onOpenChange={onOpenChange}
      title={`DNS Settings — ${node?.name || node?.hostname || "machine"}`}
    >
      <VStack gap="4" align="stretch">
        <ErrorBox>{error}</ErrorBox>

        <CheckboxField
          label="Enable DNS Resolver"
          checked={dnsEnabled}
          onChange={setDnsEnabled}
        />
        <Text fontSize="xs" color="fg.muted" mt="-2">
          The resolver is opt-in and runs only for this client when enabled.
        </Text>

        <Box>
          <Text fontSize="sm" fontWeight="medium" mb="1.5">
            Upstream DNS Resolvers
          </Text>
          <Textarea
            value={resolversText}
            onChange={(event) => setResolversText(event.target.value)}
            placeholder={"1.1.1.1:53\n8.8.8.8:53"}
            fontFamily="mono"
            fontSize="sm"
            rows={3}
          />
          <Text fontSize="xs" color="fg.muted" mt="1.5">
            One per line or comma-separated (e.g. `1.1.1.1:53`, `8.8.8.8:53`).
            Bare IPs use port 53. Each client can have its own upstream
            resolvers for queries outside the managed zone.
          </Text>
        </Box>

        <Box
          borderWidth="1px"
          borderColor="orange.200"
          bg="orange.50"
          color="orange.800"
          px="3"
          py="2"
          borderRadius="md"
          fontSize="xs"
        >
          The client never edits /etc/resolv.conf automatically.
        </Box>

        <Box>
          <Text fontSize="sm" fontWeight="medium" mb="1.5">
            Forward-resolvable DNS names
          </Text>
          {records.length === 0 ? (
            <Text fontSize="xs" color="fg.muted">
              No DNS records available for this node.
            </Text>
          ) : (
            <VStack
              align="stretch"
              gap="0"
              borderWidth="1px"
              borderColor="border.subtle"
              borderRadius="md"
              overflow="hidden"
            >
              {records.map((record) => (
                <Box
                  key={`${record.name}-${record.value}`}
                  px="3"
                  py="2"
                  borderBottomWidth="1px"
                  borderColor="border.subtle"
                  _last={{ borderBottomWidth: "0" }}
                >
                  <Text fontSize="xs" fontFamily="mono" wordBreak="break-all">
                    {record.name} <Text as="span" color="fg.muted">→</Text>{" "}
                    {record.value}
                  </Text>
                  <Text fontSize="xs" color="fg.muted" fontFamily="mono">
                    short: {record.shortName}
                  </Text>
                </Box>
              ))}
            </VStack>
          )}
        </Box>

        <Flex justify="flex-end" gap="2">
          <Button
            size="sm"
            variant="outline"
            disabled={saving}
            onClick={() => onOpenChange(false)}
          >
            Cancel
          </Button>
          <Button
            size="sm"
            colorPalette="blue"
            loading={saving}
            onClick={() => void handleSave()}
          >
            Save
          </Button>
        </Flex>
      </VStack>
    </AppDialog>
  );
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
  const { activeOrg, refresh } = useAuth();
  const orgId = activeOrg?.id ?? null;
  const topologyMode = activeOrg?.topology_mode ?? "mesh";

  const [nodes, setNodes] = useState<VPNNode[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [actionError, setActionError] = useState("");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [busyHubId, setBusyHubId] = useState<string | null>(null);
  const [busyExitId, setBusyExitId] = useState<string | null>(null);
  const [topologyBusy, setTopologyBusy] = useState(false);
  const [addOpen, setAddOpen] = useState(false);
  const [dnsNode, setDnsNode] = useState<VPNNode | null>(null);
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

  async function handleTopologyChange(nextMode: "mesh" | "hub-spoke") {
    if (!orgId || topologyBusy || nextMode === topologyMode) {
      return;
    }
    setTopologyBusy(true);
    setActionError("");
    try {
      await api.updateOrg(orgId, { topology_mode: nextMode });
      await refresh();
      await loadNodes();
    } catch (err) {
      setActionError(
        err instanceof ApiError
          ? err.message
          : "Failed to update topology mode.",
      );
    } finally {
      setTopologyBusy(false);
    }
  }

  async function toggleHub(node: VPNNode) {
    if (!orgId) {
      return;
    }
    const nextIsHub = !node.is_hub;
    setBusyHubId(node.id);
    setActionError("");
    try {
      const updated = await api.updateNode(orgId, node.id, {
        is_hub: nextIsHub,
      });
      setNodes((previous) =>
        previous.map((item) => {
          if (item.id === node.id) {
            return {
              ...item,
              ...updated,
              is_hub: nextIsHub,
              hub_node_id: nextIsHub ? "" : (updated.hub_node_id ?? ""),
            };
          }
          if (!nextIsHub && item.hub_node_id === node.id) {
            return { ...item, hub_node_id: "" };
          }
          return item;
        }),
      );
    } catch (err) {
      setActionError(
        err instanceof ApiError
          ? err.message
          : "Failed to update machine role.",
      );
    } finally {
      setBusyHubId(null);
    }
  }

  async function updateHubPin(node: VPNNode, hubNodeId: string) {
    if (!orgId) {
      return;
    }
    setBusyHubId(node.id);
    setActionError("");
    try {
      const updated = await api.updateNode(orgId, node.id, {
        hub_node_id: hubNodeId,
      });
      setNodes((previous) =>
        previous.map((item) =>
          item.id === node.id
            ? { ...item, ...updated, hub_node_id: hubNodeId }
            : item,
        ),
      );
    } catch (err) {
      setActionError(
        err instanceof ApiError
          ? err.message
          : "Failed to update spoke Hub pin.",
      );
    } finally {
      setBusyHubId(null);
    }
  }

  async function toggleExitNode(node: VPNNode) {
    if (!orgId) {
      return;
    }
    setBusyExitId(node.id);
    setActionError("");
    try {
      await api.updateNode(orgId, node.id, {
        is_exit_node: !node.is_exit_node,
      });
      await loadNodes();
    } catch (err) {
      setActionError(
        err instanceof ApiError
          ? err.message
          : "Failed to update exit node role.",
      );
    } finally {
      setBusyExitId(null);
    }
  }

  async function updateExitNode(node: VPNNode, exitNodeId: string) {
    if (!orgId) {
      return;
    }
    setBusyExitId(node.id);
    setActionError("");
    try {
      const updated = await api.updateNode(orgId, node.id, {
        exit_node_id: exitNodeId,
      });
      setNodes((previous) =>
        previous.map((item) =>
          item.id === node.id
            ? { ...item, ...updated, exit_node_id: exitNodeId }
            : item,
        ),
      );
    } catch (err) {
      setActionError(
        err instanceof ApiError
          ? err.message
          : "Failed to update exit node.",
      );
    } finally {
      setBusyExitId(null);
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

  const authorizedHubs = nodes.filter(
    (node) => node.authorized && Boolean(node.is_hub),
  );
  const hasAuthorizedHub = authorizedHubs.length > 0;
  const authorizedExitNodes = nodes.filter(
    (node) => node.authorized && Boolean(node.is_exit_node),
  );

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

      {orgId ? (
        <Box
          borderWidth="1px"
          borderColor="border.subtle"
          borderRadius="md"
          bg="gray.50"
          px="4"
          py="3"
          mb="4"
        >
          <Flex
            align="center"
            justify="space-between"
            gap="4"
            wrap="wrap"
          >
            <Box>
              <Text fontSize="sm" fontWeight="medium">
                Topology
              </Text>
              <Text fontSize="xs" color="fg.muted" mt="0.5">
                {topologyMode === "hub-spoke"
                  ? "Hub-Spoke — spokes connect through selected Hub nodes."
                  : "Full Mesh — every machine connects directly to every other machine."}
              </Text>
            </Box>
            <Flex align="center" gap="3" wrap="wrap">
              <Text fontSize="xs" color="fg.muted">
                Current:{" "}
                <Text as="span" fontWeight="semibold" color="fg">
                  {topologyMode === "hub-spoke" ? "Hub-Spoke" : "Full Mesh"}
                </Text>
              </Text>
              <Flex
                borderWidth="1px"
                borderColor="border.subtle"
                borderRadius="md"
                overflow="hidden"
                bg="white"
              >
                <Button
                  size="xs"
                  borderRadius="0"
                  variant={topologyMode === "mesh" ? "solid" : "ghost"}
                  colorPalette={topologyMode === "mesh" ? "blue" : "gray"}
                  disabled={topologyBusy}
                  onClick={() => void handleTopologyChange("mesh")}
                >
                  Full Mesh
                </Button>
                <Button
                  size="xs"
                  borderRadius="0"
                  variant={topologyMode === "hub-spoke" ? "solid" : "ghost"}
                  colorPalette={
                    topologyMode === "hub-spoke" ? "blue" : "gray"
                  }
                  disabled={topologyBusy}
                  onClick={() => void handleTopologyChange("hub-spoke")}
                >
                  Hub-Spoke
                </Button>
              </Flex>
            </Flex>
          </Flex>
        </Box>
      ) : null}

      {topologyMode === "hub-spoke" && orgId && !loading && !hasAuthorizedHub ? (
        <Box
          role="alert"
          borderWidth="1px"
          borderColor="orange.200"
          bg="orange.50"
          color="orange.800"
          px="3"
          py="2"
          borderRadius="md"
          fontSize="sm"
          mb="4"
        >
          <Text fontWeight="medium">No authorized Hub node</Text>
          <Text fontSize="xs" mt="0.5">
            Hub-Spoke mode needs at least one authorized Hub. Promote a
            machine to Hub in the Role column below; until then, spokes receive
            no peers.
          </Text>
        </Box>
      ) : null}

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
                <Table.ColumnHeader>Role</Table.ColumnHeader>
                <Table.ColumnHeader>Mesh IP</Table.ColumnHeader>
                <Table.ColumnHeader>Endpoint / Connection</Table.ColumnHeader>
                <Table.ColumnHeader>Last Seen</Table.ColumnHeader>
                <Table.ColumnHeader>Authorized</Table.ColumnHeader>
                <Table.ColumnHeader textAlign="end">Actions</Table.ColumnHeader>
              </Table.Row>
            </Table.Header>
            <Table.Body>
              {nodes.map((node) => {
                const online = isNodeOnline(node);
                const connection = connectionBadge(node, nodes);
                const nearestLatency = nearestHubLatency(node);
                const currentExitNode = node.exit_node_id
                  ? nodes.find((candidate) => candidate.id === node.exit_node_id)
                  : undefined;
                const hasAuthorizedExitNode = authorizedExitNodes.some(
                  (exitNode) => exitNode.id !== node.id,
                );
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
                      <VStack align="flex-start" gap="1.5">
                        <Flex align="center" gap="1.5" wrap="wrap">
                          <Badge
                            size="sm"
                            variant="subtle"
                            colorPalette={
                              node.is_hub
                                ? "purple"
                                : topologyMode === "hub-spoke"
                                  ? "blue"
                                  : "gray"
                            }
                          >
                            {node.is_hub
                              ? "Hub"
                              : topologyMode === "hub-spoke"
                                ? "Spoke"
                                : "Peer"}
                          </Badge>
                          {node.is_exit_node ? (
                            <Badge
                              size="sm"
                              variant="subtle"
                              colorPalette="teal"
                            >
                              Exit Node
                            </Badge>
                          ) : null}
                        </Flex>
                        {topologyMode === "hub-spoke" && !node.is_hub ? (
                          <NativeSelect.Root
                            size="xs"
                            width="170px"
                            disabled={busyHubId === node.id}
                          >
                            <NativeSelect.Field
                              aria-label={`Hub for ${
                                node.name || node.hostname || "machine"
                              }`}
                              value={node.hub_node_id ?? ""}
                              onChange={(event) =>
                                void updateHubPin(node, event.target.value)
                              }
                            >
                              <option value="">Auto (All Hubs)</option>
                              {authorizedHubs
                                .filter((hub) => hub.id !== node.id)
                                .map((hub) => (
                                  <option key={hub.id} value={hub.id}>
                                    {hub.name || hub.hostname || hub.id}
                                  </option>
                                ))}
                            </NativeSelect.Field>
                            <NativeSelect.Indicator />
                          </NativeSelect.Root>
                        ) : null}
                        {!node.is_exit_node &&
                        (hasAuthorizedExitNode || node.exit_node_id) ? (
                          <NativeSelect.Root
                            size="xs"
                            width="170px"
                            disabled={busyExitId === node.id}
                          >
                            <NativeSelect.Field
                              aria-label={`Exit node for ${
                                node.name || node.hostname || "machine"
                              }`}
                              value={node.exit_node_id ?? ""}
                              onChange={(event) =>
                                void updateExitNode(node, event.target.value)
                              }
                            >
                              <option value="">Exit: None</option>
                              {node.exit_node_id &&
                              !authorizedExitNodes.some(
                                (exitNode) =>
                                  exitNode.id === node.exit_node_id &&
                                  exitNode.id !== node.id,
                              ) ? (
                                <option value={node.exit_node_id} disabled>
                                  {currentExitNode?.name ||
                                    currentExitNode?.hostname ||
                                    node.exit_node_id}{" "}
                                  (unavailable)
                                </option>
                              ) : null}
                              {authorizedExitNodes
                                .filter((exitNode) => exitNode.id !== node.id)
                                .map((exitNode) => (
                                  <option key={exitNode.id} value={exitNode.id}>
                                    {exitNode.name ||
                                      exitNode.hostname ||
                                      exitNode.id}
                                  </option>
                                ))}
                            </NativeSelect.Field>
                            <NativeSelect.Indicator />
                          </NativeSelect.Root>
                        ) : null}
                      </VStack>
                    </Table.Cell>
                    <Table.Cell>
                      <Text fontSize="sm" fontFamily="mono">
                        {node.mesh_ip}
                      </Text>
                    </Table.Cell>
                    <Table.Cell>
                      <VStack align="flex-start" gap="1">
                        <Flex align="center" gap="1.5" wrap="wrap">
                          <Badge
                            size="sm"
                            variant="subtle"
                            colorPalette={connection.colorPalette}
                          >
                            {connection.label}
                          </Badge>
                          {nearestLatency !== null ? (
                            <Text
                              fontSize="xs"
                              fontFamily="mono"
                              color="fg.muted"
                            >
                              {nearestLatency} ms
                            </Text>
                          ) : null}
                        </Flex>
                        <Text
                          fontSize="xs"
                          fontFamily="mono"
                          color="fg.muted"
                          wordBreak="break-all"
                        >
                          {node.endpoint || "—"}
                        </Text>
                      </VStack>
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
                      <Flex justify="flex-end" gap="2" wrap="wrap">
                        <Button
                          size="xs"
                          variant="outline"
                          gap="1.5"
                          colorPalette={node.dns_enabled ? "green" : undefined}
                          onClick={() => setDnsNode(node)}
                        >
                          <Box
                            w="6px"
                            h="6px"
                            borderRadius="full"
                            bg={node.dns_enabled ? "green.500" : "gray.300"}
                            flexShrink={0}
                          />
                          DNS
                        </Button>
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
                          colorPalette={node.is_hub ? "orange" : "purple"}
                          loading={busyHubId === node.id}
                          onClick={() => void toggleHub(node)}
                        >
                          {node.is_hub ? "Demote Hub" : "Make Hub"}
                        </Button>
                        <Button
                          size="xs"
                          variant="outline"
                          colorPalette={node.is_exit_node ? "orange" : "teal"}
                          loading={busyExitId === node.id}
                          onClick={() => void toggleExitNode(node)}
                        >
                          {node.is_exit_node ? "Remove Exit" : "Make Exit"}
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

      <DnsSettingsDialog
        open={dnsNode !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDnsNode(null);
          }
        }}
        node={dnsNode}
        orgId={orgId}
        dnsDomain={activeOrg?.dns_domain ?? ""}
        onSaved={loadNodes}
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
