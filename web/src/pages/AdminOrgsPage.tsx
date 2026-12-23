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
import { api, ApiError, type Organization } from "../api/client";
import { useAuth } from "../context/AuthContext";
import {
  AppDialog,
  ErrorBox,
  PageHeader,
  TextField,
  formatTimestamp,
} from "../components/ui";

function CreateOrgDialog({
  open,
  onOpenChange,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCreated: () => void;
}) {
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [cidr, setCidr] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  function handleOpenChange(nextOpen: boolean) {
    if (!nextOpen) {
      setName("");
      setSlug("");
      setCidr("");
      setError("");
    }
    onOpenChange(nextOpen);
  }

  async function handleSubmit(event: FormEvent<HTMLElement>) {
    event.preventDefault();
    setError("");
    if (!name.trim() || !slug.trim()) {
      setError("Name and slug are required.");
      return;
    }
    setSubmitting(true);
    try {
      await api.createOrg({
        name: name.trim(),
        slug: slug.trim(),
        ...(cidr.trim() ? { cidr: cidr.trim() } : {}),
      });
      onCreated();
      handleOpenChange(false);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to create organization.",
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <AppDialog open={open} onOpenChange={handleOpenChange} title="Create Organization">
      <VStack as="form" gap="4" align="stretch" onSubmit={(event) => void handleSubmit(event)}>
        <ErrorBox>{error}</ErrorBox>
        <TextField
          label="Name"
          value={name}
          onChange={setName}
          placeholder="Acme Corp"
          required
        />
        <TextField
          label="Slug"
          value={slug}
          onChange={setSlug}
          placeholder="acme"
          required
        />
        <TextField
          label="CIDR (optional)"
          value={cidr}
          onChange={setCidr}
          placeholder="100.64.1.0/24"
          helper={
            <Text fontSize="xs" color="fg.muted">
              Leave blank to allocate the next available CIDR automatically.
            </Text>
          }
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
          <Button type="submit" size="sm" colorPalette="blue" loading={submitting}>
            Create Organization
          </Button>
        </Flex>
      </VStack>
    </AppDialog>
  );
}

export function AdminOrgsPage() {
  const { user, refresh } = useAuth();
  const isAdmin = Boolean(user?.is_system_admin);

  const [orgs, setOrgs] = useState<Organization[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [createOpen, setCreateOpen] = useState(false);

  const loadOrgs = useCallback(async () => {
    if (!isAdmin) {
      return;
    }
    setLoading(true);
    setError("");
    try {
      const list = await api.listOrgs();
      setOrgs(list);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to load organizations.",
      );
    } finally {
      setLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    if (isAdmin) {
      void loadOrgs();
    }
  }, [isAdmin, loadOrgs]);

  if (!isAdmin) {
    return <Navigate to="/" replace />;
  }

  async function handleCreated() {
    await loadOrgs();
    await refresh();
  }

  return (
    <Box>
      <PageHeader
        title="Organizations"
        description="All organizations across the control plane."
        actions={
          <Button
            size="sm"
            colorPalette="blue"
            onClick={() => setCreateOpen(true)}
            gap="1.5"
          >
            <Plus size={16} />
            Create Organization
          </Button>
        }
      />

      {loading ? (
        <Flex justify="center" py="12">
          <Spinner size="md" />
        </Flex>
      ) : error ? (
        <VStack align="stretch" gap="3">
          <ErrorBox>{error}</ErrorBox>
          <Box>
            <Button size="sm" variant="outline" onClick={() => void loadOrgs()}>
              Retry
            </Button>
          </Box>
        </VStack>
      ) : orgs.length === 0 ? (
        <Box
          borderWidth="1px"
          borderColor="border.subtle"
          borderRadius="md"
          py="12"
          textAlign="center"
        >
          <Heading as="h2" size="sm" fontWeight="semibold" mb="1">
            No organizations
          </Heading>
          <Text fontSize="sm" color="fg.muted">
            Create an organization to start onboarding machines and members.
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
                <Table.ColumnHeader>Slug</Table.ColumnHeader>
                <Table.ColumnHeader>CIDR</Table.ColumnHeader>
                <Table.ColumnHeader>Topology</Table.ColumnHeader>
                <Table.ColumnHeader>DNS Domain</Table.ColumnHeader>
                <Table.ColumnHeader>Created</Table.ColumnHeader>
              </Table.Row>
            </Table.Header>
            <Table.Body>
              {orgs.map((org) => (
                <Table.Row key={org.id}>
                  <Table.Cell>
                    <Text fontSize="sm" fontWeight="medium">
                      {org.name}
                    </Text>
                  </Table.Cell>
                  <Table.Cell>
                    <Text fontSize="sm" fontFamily="mono">
                      {org.slug}
                    </Text>
                  </Table.Cell>
                  <Table.Cell>
                    <Text fontSize="sm" fontFamily="mono">
                      {org.cidr}
                    </Text>
                  </Table.Cell>
                  <Table.Cell>
                    <Badge
                      size="sm"
                      variant="subtle"
                      colorPalette={
                        org.topology_mode === "hub-spoke" ? "blue" : "gray"
                      }
                    >
                      {org.topology_mode === "hub-spoke"
                        ? "hub-spoke"
                        : "mesh"}
                    </Badge>
                  </Table.Cell>
                  <Table.Cell>
                    <Text fontSize="sm" fontFamily="mono">
                      {org.dns_domain}
                    </Text>
                  </Table.Cell>
                  <Table.Cell>
                    <Text fontSize="xs">{formatTimestamp(org.created_at)}</Text>
                  </Table.Cell>
                </Table.Row>
              ))}
            </Table.Body>
          </Table.Root>
        </Box>
      )}

      <CreateOrgDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        onCreated={() => void handleCreated()}
      />
    </Box>
  );
}
