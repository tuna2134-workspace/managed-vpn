import { useEffect, useState, type FormEvent } from "react";
import {
  Box,
  Button,
  Flex,
  Heading,
  Separator,
  Spinner,
  Text,
  VStack,
} from "@chakra-ui/react";
import { Navigate, useNavigate } from "@tanstack/react-router";
import { Globe, ShieldCheck } from "lucide-react";
import {
  api,
  ApiError,
  type PublicOIDCProvider,
} from "../api/client";
import { useAuth } from "../context/AuthContext";
import { ErrorBox, TextField } from "../components/ui";

export function LoginPage() {
  const { user, loading, initialized, login } = useAuth();
  const navigate = useNavigate();

  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [providers, setProviders] = useState<PublicOIDCProvider[]>([]);
  const [providersLoaded, setProvidersLoaded] = useState(false);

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
      } finally {
        if (!cancelled) {
          setProvidersLoaded(true);
        }
      }
    }
    void loadProviders();
    return () => {
      cancelled = true;
    };
  }, []);

  if (loading || initialized === null) {
    return (
      <Flex minH="100vh" align="center" justify="center" bg="gray.50">
        <Spinner size="lg" />
      </Flex>
    );
  }

  if (user) {
    return <Navigate to="/" replace />;
  }

  if (!initialized) {
    return <Navigate to="/setup" replace />;
  }

  async function handleSubmit(event: FormEvent<HTMLElement>) {
    event.preventDefault();
    setError("");

    if (!identifier.trim() || !password) {
      setError("Enter your username or email and password.");
      return;
    }

    setSubmitting(true);
    try {
      await login(identifier.trim(), password);
      void navigate({ to: "/", replace: true });
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Login failed. Please try again.",
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Flex minH="100vh" align="center" justify="center" bg="gray.50" px="4" py="10">
      <Box
        w="100%"
        maxW="420px"
        bg="white"
        borderWidth="1px"
        borderColor="border.subtle"
        borderRadius="lg"
        p="8"
        boxShadow="sm"
      >
        <Flex align="center" gap="2" mb="2">
          <ShieldCheck size={22} />
          <Heading as="h1" size="lg" fontWeight="semibold">
            Sign in
          </Heading>
        </Flex>
        <Text fontSize="sm" color="fg.muted" mb="6">
          Access the Managed Mesh VPN control plane.
        </Text>

        <VStack as="form" gap="4" align="stretch" onSubmit={(event) => void handleSubmit(event)}>
          <ErrorBox>{error}</ErrorBox>

          <TextField
            label="Username or email"
            value={identifier}
            onChange={setIdentifier}
            autoComplete="username"
            placeholder="admin or admin@example.com"
            required
          />
          <TextField
            label="Password"
            type="password"
            value={password}
            onChange={setPassword}
            autoComplete="current-password"
            required
          />

          <Button type="submit" colorPalette="blue" loading={submitting} mt="1">
            Sign in
          </Button>
        </VStack>

        {providersLoaded && providers.length > 0 ? (
          <Box mt="6">
            <Flex align="center" gap="3" mb="4">
              <Separator flex="1" borderColor="border.subtle" />
              <Text fontSize="xs" color="fg.muted">
                or
              </Text>
              <Separator flex="1" borderColor="border.subtle" />
            </Flex>
            <VStack gap="2" align="stretch">
              {providers.map((provider) => (
                <Button
                  key={provider.id}
                  asChild
                  variant="outline"
                  width="full"
                  gap="2"
                >
                  <a
                    href={`/api/v1/auth/oidc/${encodeURIComponent(provider.id)}/login`}
                  >
                    <Globe size={16} />
                    Sign in with {provider.name}
                  </a>
                </Button>
              ))}
            </VStack>
          </Box>
        ) : null}
      </Box>
    </Flex>
  );
}
