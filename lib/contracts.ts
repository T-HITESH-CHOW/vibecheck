/** Shared contract vocabulary for forms and pages (browser-safe). */

export const CONTRACT_CATEGORIES: Array<{ id: string; label: string; verifiable: boolean }> = [
  { id: "tenant_isolation", label: "Tenant isolation", verifiable: true },
  { id: "authentication", label: "Authentication", verifiable: true },
  { id: "authorization", label: "Authorization", verifiable: true },
  { id: "role_permissions", label: "Role permissions", verifiable: true },
  { id: "private_data_access", label: "Private data access", verifiable: true },
  { id: "session_security", label: "Session security", verifiable: true },
  { id: "api_access_control", label: "API access control", verifiable: true },
  { id: "input_validation", label: "Input validation", verifiable: true },
  { id: "security_configuration", label: "Security configuration", verifiable: true },
  { id: "secrets", label: "Secret handling", verifiable: true },
  { id: "dependencies", label: "Dependency hygiene", verifiable: true },
  { id: "business_logic", label: "Business logic", verifiable: false },
];

export const CATEGORY_LABEL: Record<string, string> = Object.fromEntries(
  CONTRACT_CATEGORIES.map((category) => [category.id, category.label]),
);

export const STARTER_REQUIREMENTS = [
  {
    key: "tenant.records.isolated",
    category: "tenant_isolation",
    title: "Records are isolated per workspace",
    statement:
      "A member of one workspace cannot read or modify another workspace's records through any API route.",
    severity: "critical" as const,
    component_globs: ["app/api/**/*.ts", "src/**/*.ts"],
    scenario: "isolation.a_denied_b_data",
  },
  {
    key: "auth.session.required",
    category: "authentication",
    title: "Protected routes require a session",
    statement: "Every non-public route rejects unauthenticated requests before reading data.",
    severity: "high" as const,
    component_globs: ["middleware.ts", "app/api/**/*.ts"],
    scenario: "isolation.anonymous_denied",
  },
];

export const REQUIREMENT_STATUS_TONE: Record<string, "live" | "warn" | "danger" | "muted"> = {
  passed: "live",
  failed: "danger",
  needs_manual_review: "warn",
  unverified: "warn",
  unsupported: "muted",
};
