import "reflect-metadata";
import { describe, expect, it } from "vitest";
import { createApp, registerOpenApiRoutes } from "../src/app.js";
import { parseEnv } from "../src/env.js";
import { buildOpenApiDocument } from "../src/openapi.js";
import { OIDC_TEST_PRIVATE_JWK } from "./support/oidc-signing-key.js";

type Schema = Record<string, unknown>;
type Operation = {
  operationId: string;
  tags: string[];
  summary: string;
  parameters?: Array<{
    name: string;
    in: "path" | "query" | "header";
    required?: boolean;
    schema: Schema;
  }>;
  requestBody?: {
    required?: boolean;
    content: Record<string, { schema: Schema }>;
  };
  responses: Record<
    string,
    { description: string; content?: Record<string, { schema: Schema }> }
  >;
  security?: Array<Record<string, string[]>>;
};

type Document = {
  openapi: string;
  info: { title: string; description: string; version: string };
  tags: Array<{ name: string; description?: string }>;
  paths: Record<string, Record<string, Operation>>;
  components: {
    schemas: Record<string, Schema>;
    securitySchemes: Record<string, Schema>;
  };
};

const env = parseEnv({
  JWT_ACCESS_SECRET: "testing-only-secret-with-at-least-32-bytes",
  OAUTH_ID_TOKEN_PRIVATE_JWK: OIDC_TEST_PRIVATE_JWK,
  OPAQUE_SERVER_SETUP: "unused",
  S3_ENDPOINT: "https://example.r2.cloudflarestorage.com",
  S3_BUCKET: "test",
  S3_ACCESS_KEY_ID: "test",
  S3_SECRET_ACCESS_KEY: "test",
  S3_PUBLIC_BASE_URL: "https://assets.example.com",
});

const app = createApp();
const document = buildOpenApiDocument(
  app,
  env,
  "en",
) as unknown as Document;
const documentZhHans = buildOpenApiDocument(
  app,
  env,
  "zh-Hans",
) as unknown as Document;

/** Mirrors the generator's route normalization (`:id:action` suffixes kept). */
const normalizeRoutePath = (routePath: string) =>
  routePath
    .split("/")
    .map((segment) => {
      if (!segment.startsWith(":")) return segment;
      const name = segment.slice(1).split(":")[0]!;
      return `{${name}}${segment.slice(1 + name.length)}`;
    })
    .join("/");

const runtimeOperations = () => {
  const set = new Set<string>();
  for (const route of app.routes) {
    if (route.method === "ALL" || route.method === "OPTIONS") continue;
    set.add(`${route.method} ${normalizeRoutePath(route.path)}`);
  }
  return set;
};

const documentedOperations = () => {
  const set = new Set<string>();
  for (const [routePath, item] of Object.entries(document.paths)) {
    for (const method of Object.keys(item)) {
      set.add(`${method.toUpperCase()} ${routePath}`);
    }
  }
  return set;
};

const getOperation = (method: string, routePath: string): Operation => {
  const operation = document.paths[routePath]?.[method.toLowerCase()];
  if (!operation) throw new Error(`Missing operation ${method} ${routePath}`);
  return operation;
};

const schemaRefName = (schema: Schema): string | null => {
  const ref = schema.$ref;
  return typeof ref === "string" ? (ref.split("/").pop() ?? null) : null;
};

const successStatuses = (operation: Operation) =>
  Object.keys(operation.responses).filter(
    (status) => status.startsWith("2") || status.startsWith("3"),
  );

const successSchema = (operation: Operation): Schema | null => {
  const statuses = successStatuses(operation).filter((status) =>
    status.startsWith("2"),
  );
  const status = statuses[0] ?? successStatuses(operation)[0];
  if (!status) return null;
  return operation.responses[status]?.content?.["application/json"]?.schema ?? null;
};

/** Recursively validates a schema node; returns human-readable problems. */
const validateSchemaNode = (
  schema: unknown,
  path: string,
  problems: string[],
  refs: Set<string>,
) => {
  if (!schema || typeof schema !== "object") return;
  if (Array.isArray(schema)) {
    schema.forEach((item, index) =>
      validateSchemaNode(item, `${path}[${index}]`, problems, refs),
    );
    return;
  }
  const node = schema as Schema;
  const keys = Object.keys(node);
  if (keys.length === 0) {
    problems.push(`empty schema at ${path}`);
    return;
  }
  if (node.additionalProperties === true) {
    problems.push(`bare additionalProperties: true at ${path}`);
  }
  if (typeof node.$ref === "string") {
    refs.add(node.$ref);
  }
  if (node.type === "object") {
    const properties = node.properties;
    if (properties && typeof properties === "object") {
      const entries = Object.entries(properties as Record<string, unknown>);
      if (entries.length === 0) {
        problems.push(`empty properties at ${path}`);
      }
      for (const [name, value] of entries) {
        validateSchemaNode(value, `${path}.properties.${name}`, problems, refs);
      }
    } else if (
      !node.additionalProperties ||
      typeof node.additionalProperties !== "object"
    ) {
      problems.push(`object without properties/additionalProperties at ${path}`);
    } else {
      validateSchemaNode(
        node.additionalProperties,
        `${path}.additionalProperties`,
        problems,
        refs,
      );
    }
  }
  for (const keyword of ["items", "additionalProperties"] as const) {
    const value = node[keyword];
    if (value && typeof value === "object") {
      validateSchemaNode(value, `${path}.${keyword}`, problems, refs);
    }
  }
  for (const keyword of ["oneOf", "anyOf", "allOf"] as const) {
    const value = node[keyword];
    if (Array.isArray(value)) {
      if (value.length === 0) problems.push(`empty ${keyword} at ${path}`);
      value.forEach((item, index) =>
        validateSchemaNode(item, `${path}.${keyword}[${index}]`, problems, refs),
      );
    }
  }
};

const isStructuredSuccessSchema = (
  schema: Schema,
  depth = 0,
): boolean => {
  if (depth > 4) return false;
  if (schemaRefName(schema)) return true;
  if (schema.type === "object") {
    const properties = schema.properties;
    return Boolean(properties && Object.keys(properties).length > 0);
  }
  if (schema.type === "array") {
    return Boolean(schema.items) &&
      isStructuredSuccessSchema(schema.items as Schema, depth + 1);
  }
  for (const keyword of ["oneOf", "anyOf", "allOf"] as const) {
    const branches = schema[keyword];
    if (Array.isArray(branches) && branches.length > 0) {
      return branches.every((branch) =>
        isStructuredSuccessSchema(branch as Schema, depth + 1),
      );
    }
  }
  return false;
};

const errorSchemaRef = (operation: Operation, status: string): string | null => {
  const schema = operation.responses[status]?.content?.["application/json"]?.schema;
  return schema ? schemaRefName(schema) : null;
};

describe("OpenAPI document coverage", () => {
  it("documents exactly the routes registered by createApp()", () => {
    expect([...documentedOperations()].sort()).toEqual(
      [...runtimeOperations()].sort(),
    );
    expect(runtimeOperations().size).toBe(105);
    expect(document.openapi).toBe("3.1.0");
  });

  it("declares bearer security schemes and error components", () => {
    expect(document.components.securitySchemes).toMatchObject({
      accountBearer: { type: "http", scheme: "bearer" },
      oauthBearer: { type: "http", scheme: "bearer" },
    });
    expect(document.components.schemas).toHaveProperty("ErrorResponse");
    expect(document.components.schemas).toHaveProperty("OAuthError");
  });

  it("gives every operation a unique id, tags and a documented success", () => {
    const ids = new Set<string>();
    for (const [routePath, item] of Object.entries(document.paths)) {
      for (const [method, operation] of Object.entries(item)) {
        const label = `${method.toUpperCase()} ${routePath}`;
        expect(operation.operationId, label).toBeTruthy();
        expect(ids.has(operation.operationId), label).toBe(false);
        ids.add(operation.operationId);
        expect(operation.tags.length, label).toBeGreaterThan(0);
        expect(operation.summary, label).toBe(`${method.toUpperCase()} ${routePath}`);
        expect(successStatuses(operation).length, label).toBeGreaterThan(0);
      }
    }
  });

  it("uses structured success schemas and no generic fallbacks", () => {
    for (const [routePath, item] of Object.entries(document.paths)) {
      for (const [method, operation] of Object.entries(item)) {
        const label = `${method.toUpperCase()} ${routePath}`;
        const schema = successSchema(operation);
        if (!schema) {
          // Redirect-only flows legitimately have no JSON body.
          expect(
            successStatuses(operation).every((status) => status.startsWith("3")),
            label,
          ).toBe(true);
          continue;
        }
        expect(isStructuredSuccessSchema(schema), `${label}: ${JSON.stringify(schema).slice(0, 200)}`).toBe(true);
        const refName = schemaRefName(schema);
        expect(["JsonValue", "JsonObject"]).not.toContain(refName);
      }
    }
  });

  it("contains no empty schemas, bare maps or unresolved $refs", () => {
    const problems: string[] = [];
    const refs = new Set<string>();
    for (const [name, schema] of Object.entries(document.components.schemas)) {
      validateSchemaNode(schema, `components.schemas.${name}`, problems, refs);
    }
    for (const [routePath, item] of Object.entries(document.paths)) {
      for (const [method, operation] of Object.entries(item)) {
        const label = `${method.toUpperCase()} ${routePath}`;
        for (const parameter of operation.parameters ?? []) {
          validateSchemaNode(
            parameter.schema,
            `${label}.parameters.${parameter.name}`,
            problems,
            refs,
          );
        }
        for (const [contentType, media] of Object.entries(
          operation.requestBody?.content ?? {},
        )) {
          validateSchemaNode(
            media.schema,
            `${label}.requestBody.${contentType}`,
            problems,
            refs,
          );
        }
        for (const [status, response] of Object.entries(operation.responses)) {
          for (const [contentType, media] of Object.entries(
            response.content ?? {},
          )) {
            validateSchemaNode(
              media.schema,
              `${label}.responses.${status}.${contentType}`,
              problems,
              refs,
            );
          }
        }
      }
    }
    expect(problems).toEqual([]);
    for (const ref of refs) {
      const match = /^#\/components\/schemas\/([A-Za-z0-9_]+)$/.exec(ref);
      expect(match, ref).not.toBeNull();
      expect(document.components.schemas, ref).toHaveProperty(match![1]!);
    }
  });

  it("adds request bodies for JSON-writing endpoints", () => {
    const expected: Array<[string, string]> = [
      ["post", "/auth/v1/register:start"],
      ["post", "/auth/v1/register:finish"],
      ["post", "/auth/v1/login"],
      ["post", "/auth/v1/login:start"],
      ["post", "/auth/v1/login:finish"],
      ["post", "/auth/v1/refresh"],
      ["post", "/auth/v1/session:exchange"],
      ["post", "/auth/v1/session:create"],
      ["post", "/auth/v1/password:enrollOpaque:start"],
      ["post", "/auth/v1/mfa/totp:confirmSetup"],
      ["post", "/auth/v1/mfa/passkeys:finishRegistration"],
      ["patch", "/auth/v1/mfa/passkey/{credentialId}"],
      ["post", "/auth/v1/admin/users:finish"],
      ["post", "/maimaid/v1/community/candidates"],
      ["post", "/maimaid/v1/community/candidates/{candidateId}:vote"],
      ["post", "/maimaid/v1/backups"],
      ["post", "/auth/v1/oauth/apps"],
      ["patch", "/auth/v1/oauth/apps/{appId}"],
      ["post", "/auth/v1/oauth/reviews/{appId}"],
      ["patch", "/auth/v1/oauth/authorizations/{authorizationId}"],
      ["post", "/oauth/v1/authorize"],
      ["post", "/oauth/v1/token"],
      ["post", "/oauth/v1/device_authorization"],
      ["post", "/oauth/v1/device/authorize"],
      ["put", "/oauth/v1/backup/{game}/latest"],
    ];
    for (const [method, routePath] of expected) {
      const operation = getOperation(method, routePath);
      const schema =
        operation.requestBody?.content["application/json"]?.schema;
      expect(schema, `${method} ${routePath}`).toBeTruthy();
      expect(isStructuredSuccessSchema(schema as Schema)).toBe(true);
    }
  });

  it("documents query parameters derived from the Zod schemas", () => {
    const cases: Array<[string, string, string[]]> = [
      ["get", "/auth/v1/admin/users", ["limit", "offset"]],
      [
        "get",
        "/auth/v1/oauth/reviews/history",
        ["status", "limit", "offset"],
      ],
      ["get", "/maimaid/v1/admin/candidates", ["status", "search", "sort", "limit", "offset"]],
      ["get", "/maimaid/v1/community/candidates:votingBoard", ["limit", "offset"]],
      ["get", "/maimaid/v1/community/aliases:sync", ["since", "limit"]],
      ["get", "/oauth/v1/authorize", ["client_id", "redirect_uri", "response_type", "scope", "state", "code_challenge", "code_challenge_method"]],
      ["get", "/oauth/v1/device/verify", ["user_code"]],
      ["get", "/oauth/v1/backup/{game}/latest/scores", ["profileId", "limit", "offset", "sort", "order"]],
      ["get", "/oauth/v1/backup/{game}/latest/play-records", ["profileId", "limit", "offset"]],
      ["get", "/auth/v1/oauth/latest-backup-profiles", ["game"]],
    ];
    for (const [method, routePath, names] of cases) {
      const operation = getOperation(method, routePath);
      const query = (operation.parameters ?? [])
        .filter((parameter) => parameter.in === "query")
        .map((parameter) => parameter.name);
      for (const name of names) {
        expect(query, `${method} ${routePath} -> ${name}`).toContain(name);
      }
    }
    const scores = getOperation(
      "get",
      "/oauth/v1/backup/{game}/latest/scores",
    );
    const limit = scores.parameters?.find(
      (parameter) => parameter.in === "query" && parameter.name === "limit",
    );
    expect(limit?.schema).toMatchObject({ default: 100, minimum: 1, maximum: 500 });
  });

  it("declares security and 401/403 for protected and admin routes", () => {
    const accountRoutes: Array<[string, string]> = [
      ["get", "/auth/v1/me"],
      ["patch", "/auth/v1/me"],
      ["get", "/auth/v1/mfa/status"],
      ["post", "/auth/v1/session:create"],
      ["get", "/auth/v1/oauth/apps"],
      ["post", "/auth/v1/oauth/apps"],
      ["get", "/auth/v1/oauth/authorizations"],
      ["get", "/auth/v1/oauth/latest-backup-profiles"],
      ["get", "/maimaid/v1/backups"],
      ["post", "/maimaid/v1/backups"],
      ["post", "/maimaid/v1/community/candidates"],
      ["get", "/oauth/v1/device/verify"],
      ["post", "/oauth/v1/device/authorize"],
    ];
    for (const [method, routePath] of accountRoutes) {
      const operation = getOperation(method, routePath);
      expect(operation.security, `${method} ${routePath}`).toEqual([
        { accountBearer: [] },
      ]);
      expect(operation.responses, `${method} ${routePath}`).toHaveProperty(
        "401",
      );
    }

    const adminRoutes: Array<[string, string]> = [
      ["get", "/auth/v1/admin/users"],
      ["delete", "/auth/v1/admin/users/{userId}"],
      ["get", "/auth/v1/oauth/reviews/pending"],
      ["post", "/auth/v1/oauth/reviews/{appId}"],
      ["get", "/maimaid/v1/admin/dashboard"],
      ["post", "/maimaid/v1/admin:rollCycle"],
      ["get", "/chunithmd/v1/admin/candidates"],
    ];
    for (const [method, routePath] of adminRoutes) {
      const operation = getOperation(method, routePath);
      expect(operation.security, `${method} ${routePath}`).toBeTruthy();
      expect(operation.responses, `${method} ${routePath}`).toHaveProperty(
        "403",
      );
    }

    const oauthRoutes: Array<[string, string]> = [
      ["get", "/oauth/v1/userinfo"],
      ["get", "/oauth/v1/backup/{game}/latest"],
      ["put", "/oauth/v1/backup/{game}/latest"],
      ["get", "/oauth/v1/backup/{game}/latest/scores"],
    ];
    for (const [method, routePath] of oauthRoutes) {
      const operation = getOperation(method, routePath);
      expect(operation.security, `${method} ${routePath}`).toEqual([
        { oauthBearer: [] },
      ]);
      expect(operation.responses, `${method} ${routePath}`).toHaveProperty(
        "401",
      );
    }

    for (const [method, routePath] of [
      ["post", "/auth/v1/login"],
      ["post", "/auth/v1/register:start"],
      ["get", "/oauth/v1/authorize"],
      ["post", "/oauth/v1/token"],
      ["get", "/health"],
    ] as Array<[string, string]>) {
      expect(
        getOperation(method, routePath).security,
        `${method} ${routePath}`,
      ).toBeUndefined();
    }
  });

  it("uses the right error envelope per API family", () => {
    for (const [method, routePath] of [
      ["post", "/oauth/v1/token"],
      ["post", "/oauth/v1/device_authorization"],
    ] as Array<[string, string]>) {
      const operation = getOperation(method, routePath);
      expect(errorSchemaRef(operation, "400")).toBe("OAuthError");
      expect(errorSchemaRef(operation, "401")).toBe("OAuthError");
    }
    for (const routePath of ["/oauth/v1/userinfo", "/oauth/v1/backup/{game}/latest"]) {
      const operation = getOperation("get", routePath);
      expect(errorSchemaRef(operation, "401"), routePath).toBe("OAuthError");
      expect(errorSchemaRef(operation, "403"), routePath).toBe("OAuthError");
    }
    for (const [method, routePath] of [
      ["post", "/auth/v1/login"],
      ["get", "/auth/v1/me"],
      ["post", "/auth/v1/oauth/apps"],
      ["post", "/maimaid/v1/backups"],
    ] as Array<[string, string]>) {
      expect(errorSchemaRef(getOperation(method, routePath), "400")).toBe(
        "ErrorResponse",
      );
    }
  });

  it("uses the real status codes for creates, redirects and deletes", () => {
    const cases: Array<[string, string, string]> = [
      ["post", "/auth/v1/oauth/apps", "201"],
      ["post", "/maimaid/v1/backups", "201"],
      ["post", "/maimaid/v1/admin/candidates", "201"],
      ["post", "/auth/v1/admin/users:finish", "201"],
      ["post", "/oauth/v1/token", "200"],
      ["post", "/oauth/v1/device_authorization", "200"],
      ["get", "/oauth/v1/device/verify", "200"],
      ["get", "/oauth/v1/backup/{game}/latest/scores", "200"],
      ["delete", "/auth/v1/oauth/apps/{appId}", "200"],
      ["delete", "/maimaid/v1/backups/{id}", "200"],
      ["get", "/auth/v1/verify-email", "302"],
      ["get", "/auth/v1/password-reset", "302"],
    ];
    for (const [method, routePath, status] of cases) {
      expect(
        Object.keys(getOperation(method, routePath).responses),
        `${method} ${routePath}`,
      ).toContain(status);
    }
  });

  it("exposes the expected response fields for key endpoints", () => {
    const fields = (method: string, routePath: string): string[] => {
      const schema = successSchema(getOperation(method, routePath));
      if (!schema) return [];
      if (typeof schema.$ref === "string") {
        const name = schemaRefName(schema)!;
        const component = document.components.schemas[name] as Schema;
        return Object.keys((component.properties as Schema) ?? {});
      }
      return Object.keys((schema.properties as Schema) ?? {});
    };

    expect(fields("get", "/health")).toEqual(
      expect.arrayContaining(["message", "service", "timestamp"]),
    );
    expect(fields("post", "/oauth/v1/token")).toEqual(
      expect.arrayContaining([
        "access_token",
        "token_type",
        "expires_in",
        "refresh_token",
        "scope",
      ]),
    );
    expect(fields("get", "/oauth/v1/device/verify")).toEqual(
      expect.arrayContaining(["userCode", "status", "app", "scopes"]),
    );
    expect(fields("get", "/oauth/v1/backup/{game}/latest/scores")).toEqual(
      expect.arrayContaining(["total", "limit", "offset", "items"]),
    );
    expect(fields("post", "/auth/v1/oauth/apps")).toContain("app");
    expect(fields("get", "/auth/v1/oauth/apps")).toContain("apps");
    expect(fields("get", "/maimaid/v1/backups")).toContain("backups");
    expect(fields("put", "/oauth/v1/backup/{game}/latest")).toContain("backup");
    expect(fields("get", "/maimaid/v1/admin/dashboard")).toEqual(
      expect.arrayContaining(["totalCount", "votingCount", "approvedCount"]),
    );
    expect(fields("get", "/auth/v1/oauth/reviews/history")).toEqual(
      expect.arrayContaining(["apps", "total"]),
    );
    expect(fields("post", "/auth/v1/oauth/reviews/{appId}")).toContain(
      "app",
    );
    expect(fields("get", "/oauth/v1/userinfo")).toContain("sub");

    const apps = successSchema(getOperation("post", "/auth/v1/oauth/apps"));
    const appSchema = ((apps?.properties as Schema)?.app as Schema) ?? {};
    expect(
      Object.keys((appSchema.properties as Schema) ?? {}),
    ).toEqual(
      expect.arrayContaining([
        "id",
        "clientId",
        "clientSecret",
        "name",
        "redirectUris",
        "scopes",
        "status",
      ]),
    );

    const token = successSchema(getOperation("post", "/oauth/v1/token"));
    expect(
      ((token?.properties as Schema)?.token_type as Schema)?.enum,
    ).toEqual(["Bearer"]);
  });
});

describe("OpenAPI delivery routes", () => {
  it("serves the generated document at /openapi.json and the Scalar viewer at /docs", async () => {
    const docsApp = createApp();
    registerOpenApiRoutes(docsApp, document, documentZhHans);
    const jsonResponse = await docsApp.request("/openapi.json");
    expect(jsonResponse.status).toBe(200);
    const served = (await jsonResponse.json()) as Document;
    expect(Object.keys(served.paths).length).toBe(
      Object.keys(document.paths).length,
    );
    expect(served.components.schemas).toHaveProperty("ErrorResponse");
    expect(served.info.description).toBe(document.info.description);

    const zhResponse = await docsApp.request("/openapi.zh-Hans.json");
    expect(zhResponse.status).toBe(200);
    const zhServed = (await zhResponse.json()) as Document;
    expect(zhServed.info.description).toBe(documentZhHans.info.description);

    const docsResponse = await docsApp.request("/docs");
    expect(docsResponse.status).toBe(200);
    const html = await docsResponse.text();
    expect(html).toContain("cdn.jsdelivr.net/npm/@scalar/api-reference");
    // Chinese is the default and the page serves exactly one document.
    expect(html).toContain('data-url="/openapi.zh-Hans.json"');
    expect(html).not.toContain('data-url="/openapi.json"');
    expect(html).toContain('href="/docs?lang=en"');
    expect(html).toContain('href="/docs?lang=zh-Hans"');
    expect(html).toContain('class="lang-link">English');
    expect(html).toContain('class="lang-link active">中文');

    const englishDocs = await docsApp.request("/docs?lang=en");
    expect(englishDocs.status).toBe(200);
    const englishHtml = await englishDocs.text();
    expect(englishHtml).toContain('data-url="/openapi.json"');
    expect(englishHtml).not.toContain(
      'data-url="/openapi.zh-Hans.json"',
    );
    expect(englishHtml).toContain('class="lang-link active">English');
    expect(englishHtml).toContain('class="lang-link">中文');

    const zhDocs = await docsApp.request("/docs?lang=zh-Hans");
    expect(zhDocs.status).toBe(200);
    const zhHtml = await zhDocs.text();
    expect(zhHtml).toContain('data-url="/openapi.zh-Hans.json"');
    expect(zhHtml).toContain('class="lang-link active">中文');
    // The page ships no inline JavaScript; only the external Scalar bundle.
    const inlineScripts = [
      ...zhHtml.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gu),
    ].map((match) => (match[1] ?? "").trim());
    expect(inlineScripts.every((content) => content === "")).toBe(true);
  });
});

describe("OpenAPI re-review fields", () => {
  it("documents the AdminReviewApp review trail", () => {
    const operation = getOperation("get", "/auth/v1/oauth/reviews/pending");
    const schema = successSchema(operation);
    const collectProperties = (
      input: Schema | undefined,
      result: Record<string, Schema> = {},
    ): Record<string, Schema> => {
      if (!input) return result;
      if (input.$ref) {
        const name = schemaRefName(input);
        const component = name
          ? (document.components.schemas[name] as Schema | undefined)
          : undefined;
        if (component) collectProperties(component, result);
        return result;
      }
      if (input.properties)
        Object.assign(result, input.properties as Record<string, Schema>);
      for (const keyword of ["allOf", "oneOf", "anyOf"] as const) {
        const branches = input[keyword];
        if (Array.isArray(branches))
          for (const branch of branches)
            collectProperties(branch as Schema, result);
      }
      return result;
    };
    const apps = (schema?.properties as Schema)?.apps as Schema;
    const item = apps?.items as Schema;
    const properties = collectProperties(item);
    expect(Object.keys(properties)).toEqual(
      expect.arrayContaining(["reviews", "reviewedByHandle", "developer"]),
    );
    const reviews = properties.reviews as Schema;
    const entryProperties = collectProperties(
      reviews?.items as Schema | undefined,
    );
    expect(Object.keys(entryProperties)).toEqual(
      expect.arrayContaining([
        "decision",
        "note",
        "reviewerHandle",
        "createdAt",
      ]),
    );
  });
});

describe("OpenAPI localized prose", () => {
  const cjk = /[\u4e00-\u9fff]/u;

  const descriptions = (doc: Document) => [
    doc.info.description,
    ...doc.tags.map((tag) => tag.description ?? ""),
    ...Object.values(doc.components.schemas).map(
      (schema) => String((schema as { description?: unknown }).description ?? ""),
    ),
    ...Object.values(doc.components.securitySchemes).map(
      (schema) => String((schema as { description?: unknown }).description ?? ""),
    ),
  ];

  it("keeps the English document English-only", () => {
    expect(document.info.description.length).toBeGreaterThan(500);
    expect(cjk.test(document.info.description)).toBe(false);
    expect(document.info.description).not.toContain("## English");
    for (const tag of document.tags) {
      const description = tag.description ?? "";
      expect(description.length, tag.name).toBeGreaterThan(100);
      expect(cjk.test(description), tag.name).toBe(false);
      expect(description, tag.name).not.toContain("## English");
      expect(description, tag.name).not.toContain("## 中文");
    }
    for (const text of descriptions(document)) {
      expect(cjk.test(text)).toBe(false);
      expect(text).not.toContain("## English");
    }
  });

  it("keeps the Chinese document Chinese-only prose without section markers", () => {
    expect(cjk.test(documentZhHans.info.description)).toBe(true);
    expect(documentZhHans.info.description).not.toContain("## English");
    expect(documentZhHans.info.description).not.toContain("## 中文");
    for (const tag of documentZhHans.tags) {
      const description = tag.description ?? "";
      expect(description.length, tag.name).toBeGreaterThan(100);
      expect(cjk.test(description), tag.name).toBe(true);
      expect(description).not.toContain("## English");
      expect(description).not.toContain("## 中文");
    }
    for (const name of ["ErrorResponse", "OAuthError", "JsonValue", "JsonObject"]) {
      const schema = documentZhHans.components.schemas[name] as {
        description?: string;
      };
      expect(cjk.test(schema?.description ?? ""), name).toBe(true);
    }
    for (const name of ["accountBearer", "oauthBearer"]) {
      const scheme = documentZhHans.components.securitySchemes[name] as {
        description?: string;
      };
      expect(cjk.test(scheme?.description ?? ""), name).toBe(true);
    }
  });

  it("keeps the same paths, operations and tags in both locales", () => {
    expect(Object.keys(documentZhHans.paths).sort()).toEqual(
      Object.keys(document.paths).sort(),
    );
    expect(documentZhHans.tags.map((tag) => tag.name)).toEqual(
      document.tags.map((tag) => tag.name),
    );
    for (const [routePath, item] of Object.entries(document.paths)) {
      expect(Object.keys(documentZhHans.paths[routePath] ?? {}).sort()).toEqual(
        Object.keys(item).sort(),
      );
    }
  });

  it("embeds the OAuth / OIDC guide in each language", () => {
    const english = document.tags.find((tag) => tag.name === "oauth")
      ?.description;
    expect(english).toBeTruthy();
    for (const keyword of [
      "Authorization Code",
      "PKCE",
      "client_secret",
      "id_token",
      "userinfo",
      "device_code",
      "refresh_token",
      "backup.read.maimaid",
      "openid-configuration",
    ])
      expect(english).toContain(keyword);
    expect(english!.length).toBeGreaterThan(4000);

    const chinese = documentZhHans.tags.find((tag) => tag.name === "oauth")
      ?.description;
    expect(chinese).toBeTruthy();
    for (const keyword of [
      "授权码",
      "刷新令牌",
      "设备码",
      "错误",
      "openid-configuration",
      "PKCE",
      "client_secret",
    ])
      expect(chinese).toContain(keyword);
    expect(chinese!.length).toBeGreaterThan(3000);
  });
});
