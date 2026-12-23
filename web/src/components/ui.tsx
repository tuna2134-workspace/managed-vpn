import { useState, type ReactNode } from "react";
import {
  Box,
  Button,
  Checkbox,
  Dialog,
  Field,
  Flex,
  Heading,
  Input,
  NativeSelect,
  Portal,
  Separator,
  Text,
  type ButtonProps,
} from "@chakra-ui/react";
import { Check, Copy, X } from "lucide-react";

export function AppDialog({
  open,
  onOpenChange,
  title,
  children,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  children: ReactNode;
}) {
  return (
    <Dialog.Root
      open={open}
      onOpenChange={(details) => onOpenChange(details.open)}
      placement="center"
      size="md"
    >
      <Portal>
        <Dialog.Backdrop />
        <Dialog.Positioner>
          <Dialog.Content>
            <Dialog.Header>
              <Dialog.Title>{title}</Dialog.Title>
            </Dialog.Header>
            <Dialog.CloseTrigger
              aria-label="Close dialog"
              display="flex"
              alignItems="center"
              justifyContent="center"
              p="1"
              borderWidth="1px"
              borderColor="border.subtle"
              borderRadius="md"
              bg="transparent"
              cursor="pointer"
              _hover={{ bg: "gray.100" }}
            >
              <X size={16} />
            </Dialog.CloseTrigger>
            <Dialog.Body>{children}</Dialog.Body>
          </Dialog.Content>
        </Dialog.Positioner>
      </Portal>
    </Dialog.Root>
  );
}

export function ConfirmDialog({
  open,
  onOpenChange,
  title,
  description,
  confirmLabel = "Confirm",
  destructive = true,
  loading = false,
  onConfirm,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: ReactNode;
  confirmLabel?: string;
  destructive?: boolean;
  loading?: boolean;
  onConfirm: () => void | Promise<void>;
}) {
  return (
    <AppDialog open={open} onOpenChange={onOpenChange} title={title}>
      <Box fontSize="sm" color="fg.muted">
        {description}
      </Box>
      <Flex justify="flex-end" gap="2" mt="6">
        <Button variant="outline" size="sm" onClick={() => onOpenChange(false)}>
          Cancel
        </Button>
        <Button
          size="sm"
          colorPalette={destructive ? "red" : "blue"}
          loading={loading}
          onClick={() => void onConfirm()}
        >
          {confirmLabel}
        </Button>
      </Flex>
    </AppDialog>
  );
}

export function ErrorBox({ children }: { children: ReactNode }) {
  if (!children) {
    return null;
  }
  return (
    <Box
      role="alert"
      borderWidth="1px"
      borderColor="red.200"
      bg="red.50"
      color="red.700"
      px="3"
      py="2"
      borderRadius="md"
      fontSize="sm"
    >
      {children}
    </Box>
  );
}

export function SuccessBox({ children }: { children: ReactNode }) {
  if (!children) {
    return null;
  }
  return (
    <Box
      role="status"
      borderWidth="1px"
      borderColor="green.200"
      bg="green.50"
      color="green.700"
      px="3"
      py="2"
      borderRadius="md"
      fontSize="sm"
    >
      {children}
    </Box>
  );
}

export function CopyButton({
  value,
  label = "Copy",
  size = "sm",
  variant = "outline",
  disabled = false,
}: {
  value: string;
  label?: string;
  size?: ButtonProps["size"];
  variant?: ButtonProps["variant"];
  disabled?: boolean;
}) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  }

  return (
    <Button
      type="button"
      size={size}
      variant={variant}
      disabled={disabled}
      onClick={() => void handleCopy()}
      gap="1.5"
    >
      {copied ? <Check size={14} /> : <Copy size={14} />}
      {copied ? "Copied" : label}
    </Button>
  );
}

export function PasswordLengthIndicator({
  value,
  min = 15,
  max = 128,
}: {
  value: string;
  min?: number;
  max?: number;
}) {
  const length = value.length;
  const tooShort = length < min;
  const tooLong = length > max;
  const valid = !tooShort && !tooLong;
  const percentage = Math.min(100, Math.round((length / min) * 100));

  return (
    <Box>
      <Box
        h="4px"
        w="100%"
        bg="gray.200"
        borderRadius="full"
        overflow="hidden"
        mt="1"
      >
        <Box
          h="100%"
          w={`${percentage}%`}
          bg={valid ? "green.500" : tooLong ? "red.500" : "blue.500"}
          transition="width 0.15s ease"
        />
      </Box>
      <Text
        fontSize="xs"
        mt="1"
        color={valid ? "green.600" : tooLong ? "red.600" : "fg.muted"}
      >
        {length} characters{" "}
        {valid
          ? "— meets requirement"
          : tooShort
            ? `— at least ${min} required`
            : `— maximum ${max} characters`}
      </Text>
    </Box>
  );
}

export function PageHeader({
  title,
  description,
  actions,
}: {
  title: string;
  description?: string;
  actions?: ReactNode;
}) {
  return (
    <Box mb="6">
      <Flex align="flex-start" justify="space-between" gap="4" wrap="wrap">
        <Box>
          <Heading as="h1" size="xl" fontWeight="semibold">
            {title}
          </Heading>
          {description ? (
            <Text color="fg.muted" fontSize="sm" mt="1">
              {description}
            </Text>
          ) : null}
        </Box>
        {actions ? (
          <Flex align="center" gap="2">
            {actions}
          </Flex>
        ) : null}
      </Flex>
      <Separator mt="5" borderColor="border.subtle" />
    </Box>
  );
}

export function TextField({
  label,
  value,
  onChange,
  type = "text",
  placeholder,
  autoComplete,
  required = false,
  name,
  helper,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  type?: string;
  placeholder?: string;
  autoComplete?: string;
  required?: boolean;
  name?: string;
  helper?: ReactNode;
}) {
  return (
    <Field.Root required={required}>
      <Field.Label fontSize="sm" fontWeight="medium">
        {label}
      </Field.Label>
      <Input
        type={type}
        name={name}
        value={value}
        placeholder={placeholder}
        autoComplete={autoComplete}
        required={required}
        onChange={(event) => onChange(event.target.value)}
      />
      {helper ? <Box mt="1">{helper}</Box> : null}
    </Field.Root>
  );
}

export function SelectField({
  label,
  value,
  onChange,
  options,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  options: Array<{ value: string; label: string }>;
}) {
  return (
    <Field.Root>
      <Field.Label fontSize="sm" fontWeight="medium">
        {label}
      </Field.Label>
      <NativeSelect.Root size="sm" width="full">
        <NativeSelect.Field
          value={value}
          onChange={(event) => onChange(event.target.value)}
        >
          {options.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </NativeSelect.Field>
        <NativeSelect.Indicator />
      </NativeSelect.Root>
    </Field.Root>
  );
}

export function CheckboxField({
  label,
  checked,
  onChange,
}: {
  label: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
}) {
  return (
    <Checkbox.Root
      checked={checked}
      onCheckedChange={(details) => onChange(Boolean(details.checked))}
    >
      <Checkbox.HiddenInput />
      <Checkbox.Control>
        <Checkbox.Indicator />
      </Checkbox.Control>
      <Checkbox.Label fontSize="sm">{label}</Checkbox.Label>
    </Checkbox.Root>
  );
}

export function formatTimestamp(
  value: number | string | null | undefined,
  emptyLabel = "—",
): string {
  if (value === null || value === undefined || value === "") {
    return emptyLabel;
  }
  let date: Date;
  if (typeof value === "number") {
    if (value === 0) {
      return emptyLabel;
    }
    const milliseconds = value < 1_000_000_000_000 ? value * 1000 : value;
    date = new Date(milliseconds);
  } else {
    date = new Date(value);
  }
  if (Number.isNaN(date.getTime())) {
    return String(value);
  }
  return date.toLocaleString();
}

export function normalizeTags(value: string[] | string | null | undefined): string[] {
  if (Array.isArray(value)) {
    return value;
  }
  if (typeof value === "string" && value.trim() !== "") {
    try {
      const parsed: unknown = JSON.parse(value);
      if (Array.isArray(parsed)) {
        return parsed.map((item) => String(item));
      }
      if (typeof parsed === "string") {
        return [parsed];
      }
    } catch {
      return value
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean);
    }
  }
  return [];
}
