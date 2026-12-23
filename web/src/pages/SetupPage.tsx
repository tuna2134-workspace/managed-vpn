import { useState, type FormEvent } from "react";
import {
  Box,
  Button,
  Flex,
  Heading,
  Spinner,
  Text,
  VStack,
} from "@chakra-ui/react";
import { Navigate, useNavigate } from "@tanstack/react-router";
import { ShieldCheck } from "lucide-react";
import { api, ApiError } from "../api/client";
import { useAuth } from "../context/AuthContext";
import {
  ErrorBox,
  PasswordLengthIndicator,
  TextField,
} from "../components/ui";

export function SetupPage() {
  const { user, loading, initialized, refresh } = useAuth();
  const navigate = useNavigate();

  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [orgName, setOrgName] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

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

  if (initialized) {
    return <Navigate to="/login" replace />;
  }

  async function handleSubmit(event: FormEvent<HTMLElement>) {
    event.preventDefault();
    setError("");

    if (!username.trim() || !email.trim() || !orgName.trim()) {
      setError("All fields are required.");
      return;
    }
    if (password.length < 15 || password.length > 128) {
      setError("Password must be between 15 and 128 characters.");
      return;
    }

    setSubmitting(true);
    try {
      await api.initSetup({
        username: username.trim(),
        email: email.trim(),
        password,
        org_name: orgName.trim(),
      });
      await refresh();
      void navigate({ to: "/", replace: true });
    } catch (err) {
      setError(
        err instanceof ApiError
          ? err.message
          : "Initial setup failed. Please try again.",
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Flex minH="100vh" align="center" justify="center" bg="gray.50" px="4" py="10">
      <Box
        w="100%"
        maxW="440px"
        bg="white"
        borderWidth="1px"
        borderColor="border.subtle"
        borderRadius="lg"
        p="8"
        boxShadow="sm"
      >
        <Flex align="center" gap="2" mb="5">
          <ShieldCheck size={22} />
          <Heading as="h1" size="lg" fontWeight="semibold">
            Initial setup
          </Heading>
        </Flex>
        <Text fontSize="sm" color="fg.muted" mb="6">
          Create the first system administrator account and your initial
          organization.
        </Text>

        <VStack as="form" gap="4" align="stretch" onSubmit={(event) => void handleSubmit(event)}>
          <ErrorBox>{error}</ErrorBox>

          <TextField
            label="Username"
            value={username}
            onChange={setUsername}
            autoComplete="username"
            placeholder="admin"
            required
          />
          <TextField
            label="Email"
            type="email"
            value={email}
            onChange={setEmail}
            autoComplete="email"
            placeholder="admin@example.com"
            required
          />
          <TextField
            label="Password"
            type="password"
            value={password}
            onChange={setPassword}
            autoComplete="new-password"
            placeholder="At least 15 characters"
            required
            helper={<PasswordLengthIndicator value={password} />}
          />
          <TextField
            label="Initial organization name"
            value={orgName}
            onChange={setOrgName}
            autoComplete="organization"
            placeholder="Acme Corp"
            required
          />

          <Button type="submit" colorPalette="blue" loading={submitting} mt="1">
            Create administrator
          </Button>
        </VStack>
      </Box>
    </Flex>
  );
}
