import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  Badge,
  Box,
  Button,
  Flex,
  Heading,
  NativeSelect,
  Spinner,
  Table,
  Text,
  VStack,
} from "@chakra-ui/react";
import { Plus } from "lucide-react";
import { api, ApiError, type OrgMember } from "../api/client";
import { useAuth } from "../context/AuthContext";
import {
  AppDialog,
  ConfirmDialog,
  ErrorBox,
  PageHeader,
  SelectField,
  TextField,
} from "../components/ui";

const ROLE_OPTIONS = [
  { value: "owner", label: "Owner" },
  { value: "admin", label: "Admin" },
  { value: "member", label: "Member" },
];

function memberUserId(member: OrgMember): string {
  return member.user_id ?? member.user?.id ?? member.id ?? "";
}

function memberUsername(member: OrgMember): string {
  return member.username ?? member.user?.username ?? "—";
}

function memberEmail(member: OrgMember): string {
  return member.email ?? member.user?.email ?? "—";
}

function roleColor(role: string): string {
  if (role === "owner") {
    return "purple";
  }
  if (role === "admin") {
    return "blue";
  }
  return "gray";
}

function AddMemberDialog({
  open,
  onOpenChange,
  orgId,
  onAdded,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  orgId: string | null;
  onAdded: () => void;
}) {
  const [identifier, setIdentifier] = useState("");
  const [role, setRole] = useState("member");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  function handleOpenChange(nextOpen: boolean) {
    if (!nextOpen) {
      setIdentifier("");
      setRole("member");
      setError("");
    }
    onOpenChange(nextOpen);
  }

  async function handleSubmit(event: FormEvent<HTMLElement>) {
    event.preventDefault();
    if (!orgId) {
      return;
    }
    setError("");
    if (!identifier.trim()) {
      setError("Enter the username or email of an existing user.");
      return;
    }
    setSubmitting(true);
    try {
      await api.addMember(orgId, { identifier: identifier.trim(), role });
      onAdded();
      handleOpenChange(false);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to add member.",
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <AppDialog open={open} onOpenChange={handleOpenChange} title="Add Member">
      <VStack as="form" gap="4" align="stretch" onSubmit={(event) => void handleSubmit(event)}>
        <ErrorBox>{error}</ErrorBox>
        <TextField
          label="Username or email"
          value={identifier}
          onChange={setIdentifier}
          placeholder="user@example.com"
          required
        />
        <SelectField
          label="Role"
          value={role}
          onChange={setRole}
          options={ROLE_OPTIONS}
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
            Add Member
          </Button>
        </Flex>
      </VStack>
    </AppDialog>
  );
}

export function MembersPage() {
  const { activeOrg } = useAuth();
  const orgId = activeOrg?.id ?? null;

  const [members, setMembers] = useState<OrgMember[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [actionError, setActionError] = useState("");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [addOpen, setAddOpen] = useState(false);
  const [memberToRemove, setMemberToRemove] = useState<OrgMember | null>(null);
  const [removing, setRemoving] = useState(false);

  const loadMembers = useCallback(async () => {
    if (!orgId) {
      setMembers([]);
      return;
    }
    setLoading(true);
    setError("");
    try {
      const list = await api.listMembers(orgId);
      setMembers(list);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Failed to load members.",
      );
    } finally {
      setLoading(false);
    }
  }, [orgId]);

  useEffect(() => {
    setActionError("");
    void loadMembers();
  }, [loadMembers]);

  async function changeRole(member: OrgMember, role: string) {
    if (!orgId || role === member.role) {
      return;
    }
    const userId = memberUserId(member);
    if (!userId) {
      setActionError("Unable to determine the member identifier.");
      return;
    }
    setBusyId(userId);
    setActionError("");
    try {
      await api.updateMemberRole(orgId, userId, role);
      setMembers((previous) =>
        previous.map((item) =>
          memberUserId(item) === userId ? { ...item, role } : item,
        ),
      );
    } catch (err) {
      setActionError(
        err instanceof ApiError ? err.message : "Failed to update member role.",
      );
    } finally {
      setBusyId(null);
    }
  }

  async function handleRemove() {
    if (!orgId || !memberToRemove) {
      return;
    }
    const userId = memberUserId(memberToRemove);
    if (!userId) {
      setActionError("Unable to determine the member identifier.");
      setMemberToRemove(null);
      return;
    }
    setRemoving(true);
    setActionError("");
    try {
      await api.removeMember(orgId, userId);
      setMembers((previous) =>
        previous.filter((item) => memberUserId(item) !== userId),
      );
      setMemberToRemove(null);
    } catch (err) {
      setActionError(
        err instanceof ApiError ? err.message : "Failed to remove member.",
      );
      setMemberToRemove(null);
    } finally {
      setRemoving(false);
    }
  }

  return (
    <Box>
      <PageHeader
        title="Members"
        description={
          activeOrg
            ? `Users with access to ${activeOrg.name}`
            : "Users with access to your organization"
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
            Add Member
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
            <Button size="sm" variant="outline" onClick={() => void loadMembers()}>
              Retry
            </Button>
          </Box>
        </VStack>
      ) : members.length === 0 ? (
        <Box
          borderWidth="1px"
          borderColor="border.subtle"
          borderRadius="md"
          py="12"
          textAlign="center"
        >
          <Heading as="h2" size="sm" fontWeight="semibold" mb="1">
            No members
          </Heading>
          <Text fontSize="sm" color="fg.muted">
            Add existing users to collaborate in this organization.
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
                <Table.ColumnHeader>Username</Table.ColumnHeader>
                <Table.ColumnHeader>Email</Table.ColumnHeader>
                <Table.ColumnHeader>Role</Table.ColumnHeader>
                <Table.ColumnHeader>Change Role</Table.ColumnHeader>
                <Table.ColumnHeader textAlign="end">Actions</Table.ColumnHeader>
              </Table.Row>
            </Table.Header>
            <Table.Body>
              {members.map((member) => {
                const userId = memberUserId(member);
                const username = memberUsername(member);
                return (
                  <Table.Row key={userId || `${username}-${member.role}`}>
                    <Table.Cell>
                      <Text fontSize="sm" fontWeight="medium">
                        {username}
                      </Text>
                    </Table.Cell>
                    <Table.Cell>
                      <Text fontSize="sm" color="fg.muted">
                        {memberEmail(member)}
                      </Text>
                    </Table.Cell>
                    <Table.Cell>
                      <Badge
                        size="sm"
                        variant="subtle"
                        colorPalette={roleColor(member.role)}
                      >
                        {member.role}
                      </Badge>
                    </Table.Cell>
                    <Table.Cell>
                      <NativeSelect.Root
                        size="xs"
                        width="130px"
                        disabled={busyId === userId || !userId}
                      >
                        <NativeSelect.Field
                          aria-label={`Role for ${username}`}
                          value={member.role}
                          onChange={(event) =>
                            void changeRole(member, event.target.value)
                          }
                        >
                          {ROLE_OPTIONS.map((option) => (
                            <option key={option.value} value={option.value}>
                              {option.label}
                            </option>
                          ))}
                        </NativeSelect.Field>
                        <NativeSelect.Indicator />
                      </NativeSelect.Root>
                    </Table.Cell>
                    <Table.Cell textAlign="end">
                      <Button
                        size="xs"
                        variant="outline"
                        colorPalette="red"
                        onClick={() => setMemberToRemove(member)}
                      >
                        Remove
                      </Button>
                    </Table.Cell>
                  </Table.Row>
                );
              })}
            </Table.Body>
          </Table.Root>
        </Box>
      )}

      <AddMemberDialog
        open={addOpen}
        onOpenChange={setAddOpen}
        orgId={orgId}
        onAdded={() => void loadMembers()}
      />

      <ConfirmDialog
        open={memberToRemove !== null}
        onOpenChange={(open) => {
          if (!open) {
            setMemberToRemove(null);
          }
        }}
        title="Remove member"
        description={
          <>
            Remove{" "}
            <Text as="span" fontWeight="semibold">
              {memberToRemove ? memberUsername(memberToRemove) : "this member"}
            </Text>{" "}
            from the organization?
          </>
        }
        confirmLabel="Remove"
        loading={removing}
        onConfirm={handleRemove}
      />
    </Box>
  );
}
