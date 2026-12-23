import { useState, type ReactNode } from "react";
import {
  Box,
  Button,
  Flex,
  Heading,
  NativeSelect,
  Separator,
  Spinner,
  Text,
} from "@chakra-ui/react";
import {
  Link,
  Navigate,
  Outlet,
  useNavigate,
  useRouterState,
} from "@tanstack/react-router";
import {
  Building2,
  Globe,
  KeyRound,
  LogOut,
  Network,
  ShieldCheck,
  Users,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";

function NavItem({
  to,
  label,
  icon,
  alsoActiveOn,
}: {
  to: string;
  label: string;
  icon: ReactNode;
  alsoActiveOn?: string;
}) {
  const pathname = useRouterState({ select: (state) => state.location.pathname });
  const active =
    pathname === to ||
    (alsoActiveOn !== undefined && pathname === alsoActiveOn) ||
    (to !== "/" && pathname.startsWith(`${to}/`));

  return (
    <Link to={to} style={{ textDecoration: "none", color: "inherit" }}>
      <Flex
        align="center"
        gap="3"
        px="3"
        py="2"
        borderRadius="md"
        fontSize="sm"
        fontWeight={active ? "semibold" : "medium"}
        bg={active ? "gray.200" : "transparent"}
        color={active ? "gray.900" : "gray.700"}
        _hover={{ bg: active ? "gray.200" : "gray.100" }}
        transition="background 0.12s ease"
      >
        {icon}
        <Text>{label}</Text>
      </Flex>
    </Link>
  );
}

export function Layout() {
  const {
    user,
    loading,
    initialized,
    organizations,
    activeOrgId,
    setActiveOrgId,
    logout,
  } = useAuth();
  const navigate = useNavigate();
  const [loggingOut, setLoggingOut] = useState(false);

  if (loading || initialized === null) {
    return (
      <Flex minH="100vh" align="center" justify="center" bg="gray.50">
        <Spinner size="lg" />
      </Flex>
    );
  }

  if (!initialized) {
    return <Navigate to="/setup" replace />;
  }

  if (!user) {
    return <Navigate to="/login" replace />;
  }

  async function handleLogout() {
    setLoggingOut(true);
    try {
      await logout();
    } finally {
      setLoggingOut(false);
      void navigate({ to: "/login", replace: true });
    }
  }

  return (
    <Flex minH="100vh" h="100vh" w="100%" overflow="hidden" bg="white">
      <Flex
        as="aside"
        w="240px"
        flexShrink={0}
        direction="column"
        bg="gray.50"
        borderRightWidth="1px"
        borderColor="border.subtle"
      >
        <Flex align="center" gap="2" px="5" h="56px" borderBottomWidth="1px" borderColor="border.subtle">
          <ShieldCheck size={20} />
          <Heading as="span" size="sm" fontWeight="semibold" letterSpacing="-0.01em">
            Managed VPN
          </Heading>
        </Flex>

        <Flex direction="column" p="3" gap="1" flex="1" overflowY="auto">
          <Text px="3" pt="2" pb="1" fontSize="xs" fontWeight="semibold" color="fg.muted" textTransform="uppercase" letterSpacing="wider">
            Organization
          </Text>
          <NavItem
            to="/"
            alsoActiveOn="/machines"
            label="Machines"
            icon={<Network size={16} />}
          />
          <NavItem to="/keys" label="Pre-Auth Keys" icon={<KeyRound size={16} />} />
          <NavItem to="/members" label="Members" icon={<Users size={16} />} />

          <Separator my="3" borderColor="border.subtle" />

          <Text px="3" pb="1" fontSize="xs" fontWeight="semibold" color="fg.muted" textTransform="uppercase" letterSpacing="wider">
            Account
          </Text>
          <NavItem
            to="/settings/security"
            label="Security"
            icon={<ShieldCheck size={16} />}
          />

          {user.is_system_admin ? (
            <>
              <Separator my="3" borderColor="border.subtle" />
              <Text px="3" pb="1" fontSize="xs" fontWeight="semibold" color="fg.muted" textTransform="uppercase" letterSpacing="wider">
                System Admin
              </Text>
              <NavItem
                to="/admin/orgs"
                label="Organizations"
                icon={<Building2 size={16} />}
              />
              <NavItem
                to="/admin/oidc"
                label="OIDC Providers"
                icon={<Globe size={16} />}
              />
            </>
          ) : null}
        </Flex>
      </Flex>

      <Flex direction="column" flex="1" minW="0">
        <Flex
          as="header"
          h="56px"
          flexShrink={0}
          align="center"
          justify="space-between"
          gap="4"
          px={{ base: 4, md: 6 }}
          borderBottomWidth="1px"
          borderColor="border.subtle"
          bg="white"
        >
          <Flex align="center" gap="3" minW="0">
            <Text fontSize="sm" color="fg.muted" whiteSpace="nowrap">
              Organization
            </Text>
            {organizations.length > 0 ? (
              <NativeSelect.Root size="sm" width="220px">
                <NativeSelect.Field
                  aria-label="Active organization"
                  value={activeOrgId ?? ""}
                  onChange={(event) => setActiveOrgId(event.target.value || null)}
                >
                  {organizations.map((org) => (
                    <option key={org.id} value={org.id}>
                      {org.name}
                    </option>
                  ))}
                </NativeSelect.Field>
                <NativeSelect.Indicator />
              </NativeSelect.Root>
            ) : (
              <Text fontSize="sm" color="fg.muted">
                No organizations
              </Text>
            )}
          </Flex>

          <Flex align="center" gap="4" flexShrink={0}>
            <Box textAlign="right" display={{ base: "none", md: "block" }}>
              <Text fontSize="sm" fontWeight="medium" lineHeight="1.2">
                {user.username}
              </Text>
              <Text fontSize="xs" color="fg.muted" lineHeight="1.3">
                {user.email}
              </Text>
            </Box>
            <Button
              size="sm"
              variant="outline"
              colorPalette="red"
              loading={loggingOut}
              onClick={() => void handleLogout()}
              gap="1.5"
            >
              <LogOut size={15} />
              Logout
            </Button>
          </Flex>
        </Flex>

        <Box as="main" flex="1" overflowY="auto" bg="white">
          <Box maxW="1120px" mx="auto" px={{ base: 4, md: 8 }} py="8">
            <Outlet />
          </Box>
        </Box>
      </Flex>
    </Flex>
  );
}
