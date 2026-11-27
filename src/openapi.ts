import "reflect-metadata";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { Hono } from "hono";
import ts from "typescript";
import { z } from "zod";
import type { Env } from "./env.js";
import type { AppEnv } from "./types/hono.js";
import * as adminRouteModule from "./routes/v1/admin.route.js";
import * as authRouteModule from "./routes/v1/auth.route.js";
import * as communityRouteModule from "./routes/v1/community.route.js";
import * as oauthAccountRouteModule from "./routes/v1/oauth.route.js";
import * as oauthRuntimeRouteModule from "./routes/oauth.route.js";
import * as backupServiceModule from "./services/backup.service.js";

type OpenApiSchema = Record<string, unknown>;

type OpenApiParameter = {
  name: string;
  in: "path" | "query" | "header";
  required: boolean;
  description?: string;
  schema: OpenApiSchema;
};

type OpenApiMediaType = { schema: OpenApiSchema };

type OpenApiResponse = {
  description: string;
  content?: Record<string, OpenApiMediaType>;
};

type OpenApiRequestBody = {
  required?: boolean;
  content: Record<string, OpenApiMediaType>;
};

type SecurityRequirement = Record<string, string[]>;

type TypedOperation = {
  parameters?: OpenApiParameter[];
  requestBody?: OpenApiRequestBody;
  responses: Record<string, OpenApiResponse>;
  security?: SecurityRequirement[];
};

type DocumentedOperation = TypedOperation & {
  operationId: string;
  tags: string[];
  summary: string;
};

type OpenApiPathItem = Record<string, DocumentedOperation>;

type OpenApiDocument = {
  openapi: string;
  info: {
    title: string;
    description: string;
    version: string;
  };
  servers: Array<{ url: string; description: string }>;
  tags: Array<{ name: string; description?: string }>;
  paths: Record<string, OpenApiPathItem>;
  components: {
    schemas: Record<string, OpenApiSchema>;
    securitySchemes: Record<string, OpenApiSchema>;
  };
};

type RouteEntry = {
  method: string;
  path: string;
};

const DOCUMENTED_METHODS = new Set([
  "GET",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "OPTIONS",
  "HEAD",
]);
const METHOD_CALLS = new Set([
  "get",
  "post",
  "put",
  "patch",
  "delete",
  "options",
  "head",
]);

/** Supported documentation locales for prose (schemas stay language-neutral). */
export type OpenApiLocale = "en" | "zh-Hans";

/**
 * Prose shown at the top of each tag section in `/docs`, plus the document
 * introduction. Locale-specific Markdown lives in
 * `src/openapi-docs/<tag>.<locale>.md`; component/security descriptions live in
 * `src/openapi-docs/components.<locale>.json`. Every endpoint schema is still
 * derived from the route types and Zod validators.
 */
const DOCS_DIR = new URL("./openapi-docs/", import.meta.url);
const docCache = new Map<string, string>();
const i18nCache = new Map<OpenApiLocale, DocsI18n>();

type DocsI18n = {
  title: string;
  server: string;
  schemas: Record<string, string>;
  securitySchemes: Record<string, string>;
};

const loadDoc = (name: string, locale: OpenApiLocale): string => {
  const cacheKey = `${locale}:${name}`;
  const cached = docCache.get(cacheKey);
  if (cached !== undefined) return cached;
  let content = "";
  try {
    content = readFileSync(
      new URL(`${name}.${locale}.md`, DOCS_DIR),
      "utf8",
    ).trim();
  } catch {
    content = "";
  }
  docCache.set(cacheKey, content);
  return content;
};

const loadDocsI18n = (locale: OpenApiLocale): DocsI18n => {
  const cached = i18nCache.get(locale);
  if (cached) return cached;
  const read = (target: OpenApiLocale): DocsI18n | null => {
    try {
      return JSON.parse(
        readFileSync(
          new URL(`components.${target}.json`, DOCS_DIR),
          "utf8",
        ),
      ) as DocsI18n;
    } catch {
      return null;
    }
  };
  const parsed = read(locale) ?? read("en") ?? {
    title: "Rhythmeta backend API",
    server: "Current backend server.",
    schemas: {},
    securitySchemes: {},
  };
  i18nCache.set(locale, parsed);
  return parsed;
};

const otherLocale = (locale: OpenApiLocale): OpenApiLocale =>
  locale === "en" ? "zh-Hans" : "en";

const localizedDoc = (name: string, locale: OpenApiLocale): string => {
  const content = loadDoc(name, locale);
  if (content.length > 0) return content;
  return loadDoc(name, otherLocale(locale));
};

const tagDescription = (
  name: string,
  locale: OpenApiLocale,
): string | undefined => {
  const content = localizedDoc(name, locale);
  return content.length > 0 ? content : undefined;
};

// ---------------------------------------------------------------------------
// Generic schema helpers
// ---------------------------------------------------------------------------

const jsonValueRef = (): OpenApiSchema => ({
  $ref: "#/components/schemas/JsonValue",
});
const jsonObjectRef = (): OpenApiSchema => ({
  $ref: "#/components/schemas/JsonObject",
});
const errorResponseRef = (): OpenApiSchema => ({
  $ref: "#/components/schemas/ErrorResponse",
});
const oauthErrorResponseRef = (): OpenApiSchema => ({
  $ref: "#/components/schemas/OAuthError",
});

const ERROR_COMPONENTS: Record<string, OpenApiSchema> = {
  ErrorResponse: {
    type: "object",
    properties: {
      code: { type: "string" },
      message: { type: "string" },
      details: {
        anyOf: [jsonValueRef(), { type: "null" }],
      },
    },
    required: ["code", "message"],
    additionalProperties: false,
  },
  OAuthError: {
    type: "object",
    properties: {
      error: { type: "string" },
      error_description: { type: "string" },
    },
    required: ["error", "error_description"],
    additionalProperties: false,
  },
  JsonValue: {
    oneOf: [
      { type: "object", additionalProperties: jsonValueRef() },
      { type: "array", items: jsonValueRef() },
      { type: "string" },
      { type: "number" },
      { type: "boolean" },
      { type: "null" },
    ],
  },
  JsonObject: {
    type: "object",
    additionalProperties: jsonValueRef(),
  },
};

const SECURITY_SCHEMES: Record<string, OpenApiSchema> = {
  accountBearer: {
    type: "http",
    scheme: "bearer",
    bearerFormat: "JWT",
  },
  oauthBearer: {
    type: "http",
    scheme: "bearer",
    bearerFormat: "OAuth 2.0 access token",
  },
};

// ---------------------------------------------------------------------------
// Route path helpers
// ---------------------------------------------------------------------------

const normalizeRouteSegment = (segment: string) => {
  if (!segment.startsWith(":")) {
    return segment;
  }

  const secondColonIndex = segment.indexOf(":", 1);
  if (secondColonIndex === -1) {
    return `{${segment.slice(1)}}`;
  }

  return `{${segment.slice(1, secondColonIndex)}}${segment.slice(secondColonIndex)}`;
};

const normalizePath = (routePath: string) => {
  if (routePath === "/") {
    return routePath;
  }

  return routePath
    .split("/")
    .map((segment) => normalizeRouteSegment(segment))
    .join("/");
};

const joinRoutePath = (prefix: string, child: string) => {
  const normalizedPrefix =
    prefix.endsWith("/") && prefix !== "/" ? prefix.slice(0, -1) : prefix;
  const normalizedChild = child === "/" ? "" : child;
  const combined = `${normalizedPrefix}${normalizedChild}`;
  if (!combined) {
    return "/";
  }
  return combined.startsWith("/") ? combined : `/${combined}`;
};

const parsePathParameters = (routePath: string): OpenApiParameter[] =>
  routePath.split("/").flatMap((segment) => {
    const match = segment.match(
      /^\{([A-Za-z0-9_]+)\}(?::[A-Za-z0-9_]+)?$/,
    );
    if (!match) {
      return [];
    }
    return [
      {
        name: match[1] ?? "id",
        in: "path" as const,
        required: true,
        schema: { type: "string" },
      },
    ];
  });

const toOperationId = (method: string, routePath: string) => {
  const normalized = routePath
    .replaceAll(/[{}]/g, "")
    .replaceAll("/", "_")
    .replaceAll(/[^A-Za-z0-9_]/g, "_");
  const trimmed = normalized.replaceAll(/^_+|_+$/g, "");
  return `${method.toLowerCase()}_${trimmed || "root"}`;
};

const toTag = (routePath: string) => {
  const segments = routePath.split("/").filter((segment) => segment.length > 0);
  if (routePath === "/" || routePath === "/health") {
    return "system";
  }
  if (routePath.startsWith("/.well-known/")) {
    return "oauth";
  }
  if (segments[0] === "oauth") {
    return "oauth";
  }
  if (segments[0] === "auth") {
    if (segments[2] === "admin") {
      return "admin";
    }
    if (segments[2] === "oauth") {
      return "oauth";
    }
    if (segments[2] === "mfa") {
      return "mfa";
    }
    return "auth";
  }
  if (segments[0] === "maimaid" || segments[0] === "chunithmd") {
    if (segments[2] === "admin") {
      return "community-admin";
    }
    if (segments[2] === "community") {
      return "community";
    }
    if (segments[2] === "backups") {
      return "backups";
    }
  }
  return "system";
};

const resolveServerUrl = (env: Env) => {
  if (env.APP_PUBLIC_URL) {
    return env.APP_PUBLIC_URL;
  }
  const host = "api.rhythmeta.org";
  const protocol = env.NODE_ENV === "production" ? "https" : "http";
  return `${protocol}://${host}:${env.PORT.toString()}`;
};

const isStringLiteralNode = (
  node: ts.Node | undefined,
): node is ts.StringLiteral | ts.NoSubstitutionTemplateLiteral =>
  Boolean(
    node &&
      (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)),
  );

const readStringLiteral = (node: ts.Node | undefined) =>
  isStringLiteralNode(node) ? node.text : null;

// ---------------------------------------------------------------------------
// Type -> JSON Schema conversion
// ---------------------------------------------------------------------------

const hasUndefined = (type: ts.Type) =>
  type.isUnion()
    ? type.types.some((item) => (item.flags & ts.TypeFlags.Undefined) !== 0)
    : (type.flags & ts.TypeFlags.Undefined) !== 0;

const isNullType = (type: ts.Type) => (type.flags & ts.TypeFlags.Null) !== 0;

const isLiteralUnion = (types: ts.Type[]) =>
  types.every((item) => item.isLiteral());

const inferBooleanLiteral = (type: ts.Type): boolean | null => {
  if ((type.flags & ts.TypeFlags.BooleanLiteral) === 0) {
    return null;
  }
  return (type as { intrinsicName?: string }).intrinsicName === "true";
};

const withNullable = (schema: OpenApiSchema): OpenApiSchema => {
  if (typeof schema.type === "string") {
    return { ...schema, type: [schema.type, "null"] };
  }
  return { anyOf: [schema, { type: "null" }] };
};

const typeToSchema = (
  type: ts.Type,
  checker: ts.TypeChecker,
  location: ts.Node,
  seen: Set<number>,
  depth = 0,
): OpenApiSchema => {
  if (depth > 12) {
    return jsonValueRef();
  }

  const typeId = (type as { id?: number }).id;
  if (typeId !== undefined) {
    if (seen.has(typeId)) {
      return jsonValueRef();
    }
    seen.add(typeId);
  }

  if (
    (type.flags & ts.TypeFlags.Any) !== 0 ||
    (type.flags & ts.TypeFlags.Unknown) !== 0 ||
    (type.flags & ts.TypeFlags.Never) !== 0
  ) {
    return jsonValueRef();
  }

  if ((type.flags & ts.TypeFlags.StringLiteral) !== 0) {
    return { type: "string", enum: [(type as ts.StringLiteralType).value] };
  }
  if ((type.flags & ts.TypeFlags.NumberLiteral) !== 0) {
    return { type: "number", enum: [(type as ts.NumberLiteralType).value] };
  }
  if ((type.flags & ts.TypeFlags.BooleanLiteral) !== 0) {
    const value = inferBooleanLiteral(type);
    if (value !== null) {
      return { type: "boolean", enum: [value] };
    }
  }
  if (
    (type.flags & ts.TypeFlags.String) !== 0 ||
    (type.flags & ts.TypeFlags.StringLike) !== 0
  ) {
    return { type: "string" };
  }
  if (
    (type.flags & ts.TypeFlags.Number) !== 0 ||
    (type.flags & ts.TypeFlags.NumberLike) !== 0
  ) {
    return { type: "number" };
  }
  if (
    (type.flags & ts.TypeFlags.Boolean) !== 0 ||
    (type.flags & ts.TypeFlags.BooleanLike) !== 0
  ) {
    return { type: "boolean" };
  }
  if ((type.flags & ts.TypeFlags.BigIntLike) !== 0) {
    return { type: "string" };
  }
  if (
    (type.flags & ts.TypeFlags.Undefined) !== 0 ||
    (type.flags & ts.TypeFlags.Void) !== 0
  ) {
    return { type: "null" };
  }

  if (type.isUnion()) {
    const withoutUndefined = type.types.filter(
      (item) => (item.flags & ts.TypeFlags.Undefined) === 0,
    );
    const nullable = withoutUndefined.some(isNullType);
    const withoutNull = withoutUndefined.filter((item) => !isNullType(item));

    if (withoutNull.length === 0) {
      return { type: "null" };
    }

    if (isLiteralUnion(withoutNull)) {
      const strings = withoutNull.filter(
        (item) => (item.flags & ts.TypeFlags.StringLiteral) !== 0,
      );
      const numbers = withoutNull.filter(
        (item) => (item.flags & ts.TypeFlags.NumberLiteral) !== 0,
      );
      const booleans = withoutNull.filter(
        (item) => (item.flags & ts.TypeFlags.BooleanLiteral) !== 0,
      );

      if (strings.length === withoutNull.length) {
        const schema: OpenApiSchema = {
          type: "string",
          enum: strings.map((item) => (item as ts.StringLiteralType).value),
        };
        return nullable ? withNullable(schema) : schema;
      }
      if (numbers.length === withoutNull.length) {
        const schema: OpenApiSchema = {
          type: "number",
          enum: numbers.map((item) => (item as ts.NumberLiteralType).value),
        };
        return nullable ? withNullable(schema) : schema;
      }
      if (booleans.length === withoutNull.length) {
        const boolValues = booleans
          .map((item) => inferBooleanLiteral(item))
          .filter((item): item is boolean => item !== null);
        const schema: OpenApiSchema = {
          type: "boolean",
          enum: boolValues,
        };
        return nullable ? withNullable(schema) : schema;
      }
    }

    const oneOf = withoutNull
      .map((item) =>
        typeToSchema(item, checker, location, new Set(seen), depth + 1),
      )
      .filter((schema) => Object.keys(schema).length > 0);
    const deduped = [
      ...new Map(oneOf.map((schema) => [JSON.stringify(schema), schema])).values(),
    ];
    if (deduped.length === 1) {
      const first = deduped[0]!;
      return nullable ? withNullable(first) : first;
    }
    const schema: OpenApiSchema = {
      oneOf: deduped.length > 0 ? deduped : [jsonValueRef()],
    };
    return nullable ? withNullable(schema) : schema;
  }

  if (type.isIntersection()) {
    return {
      allOf: type.types.map((item) =>
        typeToSchema(item, checker, location, new Set(seen), depth + 1),
      ),
    };
  }

  const typeRef = type as ts.TypeReference;
  const symbolName = type.getSymbol()?.getName();

  if (symbolName === "Date") {
    return { type: "string", format: "date-time" };
  }
  if (symbolName === "Uint8Array" || symbolName === "Buffer") {
    return { type: "string", format: "byte" };
  }
  if (symbolName === "Promise") {
    const typeArgs = checker.getTypeArguments(typeRef);
    const firstTypeArg = typeArgs[0];
    if (firstTypeArg) {
      return typeToSchema(
        firstTypeArg,
        checker,
        location,
        new Set(seen),
        depth + 1,
      );
    }
  }

  if (checker.isArrayType(type)) {
    const typeArgs = checker.getTypeArguments(typeRef);
    const itemType = typeArgs[0];
    return {
      type: "array",
      items: itemType
        ? typeToSchema(itemType, checker, location, new Set(seen), depth + 1)
        : jsonValueRef(),
    };
  }

  if (checker.isTupleType(type)) {
    const typeArgs = checker.getTypeArguments(typeRef);
    return {
      type: "array",
      items: typeArgs.map((item) =>
        typeToSchema(item, checker, location, new Set(seen), depth + 1),
      ),
      minItems: typeArgs.length,
      maxItems: typeArgs.length,
    };
  }

  const properties = checker
    .getPropertiesOfType(type)
    .filter(
      (prop) =>
        (prop.flags & ts.SymbolFlags.Method) === 0 &&
        !prop.getName().startsWith("__@"),
    );

  if (properties.length > 0) {
    const propertySchemas: Record<string, OpenApiSchema> = {};
    const required: string[] = [];

    for (const prop of properties) {
      const declaration =
        prop.valueDeclaration ?? prop.declarations?.[0] ?? location;
      const propType = checker.getTypeOfSymbolAtLocation(prop, declaration);
      // Union members may carry `prop?: undefined` markers from inferred
      // multi-return functions; those are not real response fields.
      if (
        (propType.flags & ts.TypeFlags.Undefined) !== 0 &&
        !propType.isUnion()
      ) {
        continue;
      }
      const propSchema = typeToSchema(
        propType,
        checker,
        declaration,
        new Set(seen),
        depth + 1,
      );
      propertySchemas[prop.getName()] =
        Object.keys(propSchema).length > 0 ? propSchema : jsonValueRef();

      const optional =
        (prop.flags & ts.SymbolFlags.Optional) !== 0 || hasUndefined(propType);
      if (!optional) {
        required.push(prop.getName());
      }
    }

    return {
      type: "object",
      properties: propertySchemas,
      ...(required.length > 0 ? { required } : {}),
      additionalProperties: false,
    };
  }

  const indexType = checker.getIndexTypeOfType(type, ts.IndexKind.String);
  if (indexType) {
    const valueSchema = typeToSchema(
      indexType,
      checker,
      location,
      new Set(seen),
      depth + 1,
    );
    if (
      Object.keys(valueSchema).length === 0 ||
      JSON.stringify(valueSchema) === JSON.stringify(jsonValueRef())
    ) {
      return jsonObjectRef();
    }
    return {
      type: "object",
      additionalProperties: valueSchema,
    };
  }

  if ((type.flags & ts.TypeFlags.Object) !== 0) {
    return jsonObjectRef();
  }

  const text = checker.typeToString(
    type,
    location,
    ts.TypeFormatFlags.NoTruncation,
  );
  if (text === "string") {
    return { type: "string" };
  }
  if (text === "number") {
    return { type: "number" };
  }
  if (text === "boolean") {
    return { type: "boolean" };
  }
  if (text === "void") {
    return { type: "null" };
  }

  return jsonValueRef();
};

// ---------------------------------------------------------------------------
// Handler response analysis
// ---------------------------------------------------------------------------

const analyzeHandlerWithTypes = (
  handler: ts.ArrowFunction | ts.FunctionExpression,
  checker: ts.TypeChecker,
): {
  responses: Record<string, OpenApiResponse>;
} => {
  const responseSchemas = new Map<string, OpenApiSchema[]>();

  const addResponse = (status: string, schema: OpenApiSchema | null) => {
    if (!responseSchemas.has(status)) {
      responseSchemas.set(status, []);
    }
    if (schema) {
      responseSchemas.get(status)?.push(schema);
    }
  };

  const schemaForNode = (node: ts.Expression | undefined) =>
    node
      ? typeToSchema(
          checker.getTypeAtLocation(node),
          checker,
          node,
          new Set(),
        )
      : null;

  const unwrap = (expression: ts.Expression): ts.Expression => {
    let current = expression;
    while (ts.isAwaitExpression(current) || ts.isParenthesizedExpression(current)) {
      current = current.expression;
    }
    return current;
  };

  const handleReturnExpression = (expression: ts.Expression | undefined) => {
    if (!expression) {
      return;
    }
    const node = unwrap(expression);

    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      if (ts.isIdentifier(callee) && callee.text === "ok") {
        addResponse(
          resolveStatusCode(node.arguments[2], "200"),
          schemaForNode(node.arguments[1]),
        );
        return;
      }

      if (ts.isPropertyAccessExpression(callee)) {
        const method = callee.name.text;
        if (method === "json") {
          addResponse(
            resolveStatusCode(node.arguments[1], "200"),
            schemaForNode(node.arguments[0]),
          );
          return;
        }
        if (method === "body") {
          addResponse(
            resolveStatusCode(node.arguments[1], "200"),
            schemaForNode(node.arguments[0]),
          );
          return;
        }
        if (method === "text" || method === "html") {
          addResponse(resolveStatusCode(node.arguments[1], "200"), {
            type: "string",
          });
          return;
        }
        if (method === "redirect") {
          addResponse(resolveStatusCode(node.arguments[1], "302"), null);
          return;
        }
      }
    }

    if (
      ts.isNewExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === "Response"
    ) {
      const initArg = node.arguments?.[1];
      let status = "200";
      if (initArg && ts.isObjectLiteralExpression(initArg)) {
        const statusProperty = initArg.properties.find(
          (item) =>
            ts.isPropertyAssignment(item) &&
            ts.isIdentifier(item.name) &&
            item.name.text === "status",
        );
        if (statusProperty && ts.isPropertyAssignment(statusProperty)) {
          status = resolveStatusCode(
            statusProperty.initializer as ts.Expression,
            "200",
          );
        }
      }
      const bodyArg = node.arguments?.[0];
      addResponse(status, bodyArg ? schemaForNode(bodyArg) : null);
      return;
    }

    addResponse("200", { ...jsonValueRef() });
  };

  const visit = (node: ts.Node) => {
    if (ts.isReturnStatement(node)) {
      handleReturnExpression(node.expression);
    }
    ts.forEachChild(node, visit);
  };

  if (ts.isBlock(handler.body)) {
    ts.forEachChild(handler.body, visit);
  } else {
    handleReturnExpression(handler.body);
  }

  const responses: Record<string, OpenApiResponse> = {};
  for (const [status, schemas] of responseSchemas.entries()) {
    const deduped = [
      ...new Map(schemas.map((schema) => [JSON.stringify(schema), schema])).values(),
    ];
    if (deduped.length === 0) {
      responses[status] = {
        description: status.startsWith("3") ? "Redirect response" : "Response",
      };
      continue;
    }
    responses[status] = {
      description: status.startsWith("2")
        ? "Successful response"
        : status.startsWith("3")
          ? "Redirect response"
          : "Response",
      content: {
        "application/json": {
          schema: deduped.length === 1 ? deduped[0]! : { oneOf: deduped },
        },
      },
    };
  }

  return { responses };
};

const resolveStatusCode = (
  node: ts.Expression | undefined,
  fallback: string,
) => {
  if (!node) {
    return fallback;
  }
  if (ts.isNumericLiteral(node)) {
    return node.text;
  }
  if (
    ts.isPrefixUnaryExpression(node) &&
    node.operator === ts.SyntaxKind.MinusToken &&
    ts.isNumericLiteral(node.operand)
  ) {
    return `-${node.operand.text}`;
  }
  return fallback;
};

// ---------------------------------------------------------------------------
// Zod schema resolution (request bodies + query parameters)
// ---------------------------------------------------------------------------

const projectRoot = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
);
const moduleDir = path.dirname(fileURLToPath(import.meta.url));

const SCHEMA_MODULES: Record<string, Record<string, unknown>> = {};
const registerSchemaModule = (
  relativePath: string,
  namespace: Record<string, unknown>,
) => {
  SCHEMA_MODULES[path.resolve(moduleDir, relativePath)] = namespace;
};
registerSchemaModule("routes/v1/auth.route.ts", authRouteModule);
registerSchemaModule("routes/v1/community.route.ts", communityRouteModule);
registerSchemaModule("routes/v1/admin.route.ts", adminRouteModule);
registerSchemaModule("routes/v1/oauth.route.ts", oauthAccountRouteModule);
registerSchemaModule("routes/oauth.route.ts", oauthRuntimeRouteModule);
registerSchemaModule(
  "services/backup.service.ts",
  backupServiceModule as unknown as Record<string, unknown>,
);

const ZOD_COMPONENTS: Record<string, OpenApiSchema> = {};

const resolveModuleFile = (fromFile: string, specifier: string) => {
  if (!specifier.startsWith(".")) {
    return null;
  }
  const base = path.resolve(path.dirname(fromFile), specifier);
  const candidates = [
    base.replace(/\.js$/, ".ts"),
    base,
    `${base}.ts`,
    path.join(base, "index.ts"),
  ];
  return candidates.find((candidate) => existsSync(candidate)) ?? null;
};

const resolveSchemaValue = (
  sourceFile: ts.SourceFile,
  identifier: string,
): unknown => {
  const own = SCHEMA_MODULES[path.resolve(sourceFile.fileName)];
  if (own && identifier in own) {
    return own[identifier];
  }
  for (const statement of sourceFile.statements) {
    if (
      !ts.isImportDeclaration(statement) ||
      !statement.importClause?.namedBindings ||
      !ts.isNamedImports(statement.importClause.namedBindings)
    ) {
      continue;
    }
    for (const element of statement.importClause.namedBindings.elements) {
      const importedName = (element.propertyName ?? element.name).text;
      if (importedName !== identifier) {
        continue;
      }
      const specifier = readStringLiteral(statement.moduleSpecifier);
      if (!specifier) {
        return null;
      }
      const targetFile = resolveModuleFile(sourceFile.fileName, specifier);
      const targetModule = targetFile
        ? SCHEMA_MODULES[path.resolve(targetFile)]
        : null;
      return targetModule?.[element.name.text] ?? null;
    }
  }
  return null;
};

const cleanZodSchema = (value: unknown): unknown => {
  if (Array.isArray(value)) {
    return value.map((item) => cleanZodSchema(item));
  }
  if (!value || typeof value !== "object") {
    return value;
  }
  const record = value as Record<string, unknown>;
  if (Object.keys(record).length === 0) {
    return jsonValueRef();
  }
  if (
    record.type === "object" &&
    record.properties &&
    typeof record.properties === "object" &&
    Object.keys(record.properties as Record<string, unknown>).length === 0
  ) {
    const next: Record<string, unknown> = { ...record };
    delete next.properties;
    if (next.additionalProperties === undefined) {
      next.additionalProperties = jsonValueRef();
    }
    return cleanZodSchema(next);
  }
  const next: Record<string, unknown> = {};
  for (const [key, item] of Object.entries(record)) {
    if (key === "$schema") {
      continue;
    }
    next[key] = cleanZodSchema(item);
  }
  return next;
};

const hoistZodDefinitions = (
  schema: OpenApiSchema,
): OpenApiSchema => {
  const definitions = schema.$defs;
  if (!definitions || typeof definitions !== "object") {
    return schema;
  }
  const rename = new Map<string, string>();
  for (const name of Object.keys(definitions as Record<string, unknown>)) {
    const componentName = `Zod_${name.replaceAll(/[^A-Za-z0-9_]/g, "_")}`;
    rename.set(name, componentName);
    const cleaned = cleanZodSchema(
      (definitions as Record<string, unknown>)[name],
    );
    ZOD_COMPONENTS[componentName] = (cleaned ?? jsonValueRef()) as OpenApiSchema;
  }
  const rewrite = (value: unknown): unknown => {
    if (Array.isArray(value)) {
      return value.map(rewrite);
    }
    if (!value || typeof value !== "object") {
      if (typeof value === "string") {
        const match = /^#\/\$defs\/(.+)$/.exec(value);
        if (match) {
          const mapped = rename.get(match[1]!);
          return mapped ? `#/components/schemas/${mapped}` : value;
        }
      }
      return value;
    }
    const next: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
      if (key === "$defs") {
        continue;
      }
      next[key] = rewrite(item);
    }
    return next;
  };
  return rewrite(schema) as OpenApiSchema;
};

const zodToJsonSchema = (value: unknown): OpenApiSchema | null => {
  if (!value || typeof value !== "object" || !("~standard" in value)) {
    return null;
  }
  try {
    const json = z.toJSONSchema(value as z.ZodType, {
      target: "draft-2020-12",
      io: "input",
      unrepresentable: "any",
    }) as OpenApiSchema;
    const hoisted = hoistZodDefinitions(json);
    const cleaned = cleanZodSchema(hoisted);
    return (cleaned ?? null) as OpenApiSchema | null;
  } catch (error) {
    console.warn(
      "[openapi] zod schema conversion failed",
      error instanceof Error ? error.message : error,
    );
    return null;
  }
};

const queryParametersFromSchema = (
  schema: OpenApiSchema | null,
): OpenApiParameter[] => {
  if (!schema || schema.type !== "object") {
    return [];
  }
  const properties = schema.properties;
  if (!properties || typeof properties !== "object") {
    return [];
  }
  const required = Array.isArray(schema.required)
    ? (schema.required as string[])
    : [];
  return Object.entries(properties as Record<string, OpenApiSchema>).map(
    ([name, propertySchema]) => ({
      name,
      in: "query" as const,
      required: required.includes(name),
      schema: propertySchema,
    }),
  );
};

// ---------------------------------------------------------------------------
// AST route discovery (prefix expansion, factories, validators, security)
// ---------------------------------------------------------------------------

type SecurityKind = "account" | "admin" | "oauth" | "optional";

type RouteSecurity = SecurityRequirement[];

const MIDDLEWARE_SECURITY: Record<string, SecurityKind> = {
  authRequired: "account",
  adminRequired: "admin",
  oauthBearerRequired: "oauth",
  authOptional: "optional",
};

const securityForKind = (kind: SecurityKind): RouteSecurity => {
  if (kind === "account") return [{ accountBearer: [] }];
  if (kind === "admin") return [{ accountBearer: [] }];
  if (kind === "oauth") return [{ oauthBearer: [] }];
  return [{}, { accountBearer: [] }];
};

const strongerSecurity = (
  current: SecurityKind | undefined,
  next: SecurityKind,
): SecurityKind => {
  const rank: Record<SecurityKind, number> = {
    optional: 0,
    account: 1,
    oauth: 2,
    admin: 3,
  };
  if (!current) return next;
  return rank[next] > rank[current] ? next : current;
};

type LocalRouteOperation = {
  method: string;
  routePath: string;
  responses: Record<string, OpenApiResponse>;
  jsonSchemas: OpenApiSchema[];
  querySchemas: OpenApiSchema[];
  security?: SecurityKind;
};

type FileRouteInfo = {
  sourceFile: ts.SourceFile;
  routeVars: Set<string>;
  opsByVar: Map<string, LocalRouteOperation[]>;
  varSecurity: Map<string, SecurityKind>;
  factories: Map<string, string>;
};

const readMiddlewareSecurity = (
  args: readonly ts.Expression[],
): SecurityKind | undefined => {
  let security: SecurityKind | undefined;
  for (const arg of args) {
    if (ts.isIdentifier(arg)) {
      const found = MIDDLEWARE_SECURITY[arg.text];
      if (found) security = strongerSecurity(security, found);
    }
  }
  return security;
};

const readValidators = (
  args: readonly ts.Expression[],
  sourceFile: ts.SourceFile,
): { jsonSchemas: OpenApiSchema[]; querySchemas: OpenApiSchema[] } => {
  const jsonSchemas: OpenApiSchema[] = [];
  const querySchemas: OpenApiSchema[] = [];
  for (const arg of args) {
    if (!ts.isCallExpression(arg)) continue;
    if (!ts.isIdentifier(arg.expression)) continue;
    if (arg.expression.text !== "standardValidator") continue;
    const target = readStringLiteral(arg.arguments[0]);
    const schemaNode = arg.arguments[1];
    if (!target || !schemaNode || !ts.isIdentifier(schemaNode)) continue;
    const schemaValue = resolveSchemaValue(sourceFile, schemaNode.text);
    const jsonSchema = zodToJsonSchema(schemaValue);
    if (!jsonSchema) continue;
    if (target === "json") jsonSchemas.push(jsonSchema);
    else if (target === "query") querySchemas.push(jsonSchema);
  }
  return { jsonSchemas, querySchemas };
};

const collectFileRouteInfo = (
  sourceFile: ts.SourceFile,
  checker: ts.TypeChecker,
): FileRouteInfo => {
  const routeVars = new Set<string>();
  const opsByVar = new Map<string, LocalRouteOperation[]>();
  const varSecurity = new Map<string, SecurityKind>();
  const factories = new Map<string, string>();

  const collectVars = (node: ts.Node) => {
    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.initializer &&
      ts.isNewExpression(node.initializer) &&
      ts.isIdentifier(node.initializer.expression) &&
      node.initializer.expression.text === "Hono"
    ) {
      routeVars.add(node.name.text);
    }
    ts.forEachChild(node, collectVars);
  };
  ts.forEachChild(sourceFile, collectVars);

  const collectUse = (node: ts.Node) => {
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      ts.isIdentifier(node.expression.expression) &&
      node.expression.name.text === "use" &&
      routeVars.has(node.expression.expression.text)
    ) {
      const varName = node.expression.expression.text;
      const middlewareArgs = node.arguments.filter(
        (arg, index) => !(index === 0 && ts.isStringLiteral(arg)),
      );
      const security = readMiddlewareSecurity(middlewareArgs);
      if (security) {
        varSecurity.set(
          varName,
          strongerSecurity(varSecurity.get(varName), security),
        );
      }
    }
    ts.forEachChild(node, collectUse);
  };
  ts.forEachChild(sourceFile, collectUse);

  const collectOps = (node: ts.Node) => {
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression)
    ) {
      const target = node.expression.expression;
      const method = node.expression.name.text;
      if (
        ts.isIdentifier(target) &&
        routeVars.has(target.text) &&
        METHOD_CALLS.has(method)
      ) {
        const routePath = readStringLiteral(node.arguments[0]);
        const handlerNode = node.arguments[node.arguments.length - 1];
        if (
          routePath &&
          handlerNode &&
          (ts.isArrowFunction(handlerNode) ||
            ts.isFunctionExpression(handlerNode))
        ) {
          const analysis = analyzeHandlerWithTypes(handlerNode, checker);
          const middlewareArgs = node.arguments.slice(0, -1);
          const { jsonSchemas, querySchemas } = readValidators(
            middlewareArgs,
            sourceFile,
          );
          const security = readMiddlewareSecurity(middlewareArgs);
          const list = opsByVar.get(target.text) ?? [];
          list.push({
            method: method.toUpperCase(),
            routePath,
            responses: analysis.responses,
            jsonSchemas,
            querySchemas,
            ...(security ? { security } : {}),
          });
          opsByVar.set(target.text, list);
        }
      }
    }
    ts.forEachChild(node, collectOps);
  };
  ts.forEachChild(sourceFile, collectOps);

  const findReturnedVar = (
    body: ts.ConciseBody | ts.Block,
  ): string | undefined => {
    let returnedVar: string | undefined;
    const findReturn = (child: ts.Node) => {
      if (
        ts.isReturnStatement(child) &&
        child.expression &&
        ts.isIdentifier(child.expression) &&
        routeVars.has(child.expression.text)
      ) {
        returnedVar = child.expression.text;
      }
      ts.forEachChild(child, findReturn);
    };
    ts.forEachChild(body as ts.Node, findReturn);
    return returnedVar;
  };

  const collectFactories = (node: ts.Node) => {
    if (ts.isFunctionDeclaration(node) && node.name && node.body) {
      const returnedVar = findReturnedVar(node.body);
      if (returnedVar) {
        factories.set(node.name.text, returnedVar);
      }
    }
    // Factory helpers are usually `const x = (...) => { ... return app; }`.
    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.initializer &&
      (ts.isArrowFunction(node.initializer) ||
        ts.isFunctionExpression(node.initializer))
    ) {
      const returnedVar = findReturnedVar(node.initializer.body);
      if (returnedVar) {
        factories.set(node.name.text, returnedVar);
      }
    }
    ts.forEachChild(node, collectFactories);
  };
  ts.forEachChild(sourceFile, collectFactories);

  return { sourceFile, routeVars, opsByVar, varSecurity, factories };
};

const collectLoopValues = (sourceFile: ts.SourceFile) => {
  const values = new Map<string, string[]>();
  const visit = (node: ts.Node) => {
    if (ts.isForOfStatement(node)) {
      const initializer = node.initializer;
      if (
        ts.isVariableDeclarationList(initializer) &&
        initializer.declarations.length === 1
      ) {
        const declaration = initializer.declarations[0]!;
        if (ts.isIdentifier(declaration.name)) {
          let expression: ts.Expression = node.expression;
          while (
            ts.isParenthesizedExpression(expression) ||
            ts.isAsExpression(expression)
          ) {
            expression = expression.expression;
          }
          if (ts.isArrayLiteralExpression(expression)) {
            const strings: string[] = [];
            let valid = true;
            for (const element of expression.elements) {
              let elementExpression: ts.Expression = element;
              while (ts.isAsExpression(elementExpression)) {
                elementExpression = elementExpression.expression;
              }
              const literal = readStringLiteral(elementExpression);
              if (literal === null) {
                valid = false;
                break;
              }
              strings.push(literal);
            }
            if (valid && strings.length > 0) {
              values.set(declaration.name.text, strings);
            }
          }
        }
      }
      ts.forEachChild(node.statement, visit);
      return;
    }
    ts.forEachChild(node, visit);
  };
  ts.forEachChild(sourceFile, visit);
  return values;
};

const resolveTemplatePrefixValues = (
  node: ts.Expression | undefined,
  loopValues: Map<string, string[]>,
): string[] | null => {
  if (!node) return null;
  const literal = readStringLiteral(node);
  if (literal !== null) return [literal];
  if (!ts.isTemplateExpression(node)) return null;
  let values = [node.head.text];
  for (const span of node.templateSpans) {
    const literal = readStringLiteral(span.expression);
    if (literal !== null) {
      values = values.map((value) => `${value}${literal}${span.literal.text}`);
      continue;
    }
    if (ts.isIdentifier(span.expression)) {
      const options = loopValues.get(span.expression.text);
      if (!options) return null;
      values = values.flatMap((value) =>
        options.map((option) => `${value}${option}${span.literal.text}`),
      );
      continue;
    }
    return null;
  }
  return values;
};

type MountTarget =
  | { kind: "var"; varName: string; file: FileRouteInfo }
  | { kind: "factory"; factoryName: string };

const buildTypedOperationMap = (): Map<string, TypedOperation> => {
  const result = new Map<string, TypedOperation>();

  const tsconfigPath = path.join(projectRoot, "tsconfig.build.json");
  if (!existsSync(tsconfigPath)) {
    return result;
  }
  const configFile = ts.readConfigFile(tsconfigPath, ts.sys.readFile);
  if (configFile.error) {
    return result;
  }
  const parsed = ts.parseJsonConfigFileContent(
    configFile.config,
    ts.sys,
    projectRoot,
  );
  const program = ts.createProgram({
    rootNames: parsed.fileNames,
    options: parsed.options,
  });
  const checker = program.getTypeChecker();

  const appSource = program
    .getSourceFiles()
    .find((source) => /[/\\]src[/\\]app\.ts$/.test(source.fileName));
  if (!appSource) {
    return result;
  }

  const fileInfos = new Map<string, FileRouteInfo>();
  const varInfos = new Map<string, FileRouteInfo>();
  const factoryInfos = new Map<
    string,
    { factoryName: string; file: FileRouteInfo; varName: string }
  >();

  for (const sourceFile of program.getSourceFiles()) {
    if (sourceFile.isDeclarationFile) {
      continue;
    }
    if (!/[/\\]src[/\\]routes[/\\].+\.ts$/.test(sourceFile.fileName)) {
      continue;
    }
    const info = collectFileRouteInfo(sourceFile, checker);
    fileInfos.set(path.resolve(sourceFile.fileName), info);
    for (const varName of info.routeVars) {
      if (varName !== "app") {
        varInfos.set(varName, info);
      }
    }
    for (const factoryName of info.factories.keys()) {
      factoryInfos.set(factoryName, {
        factoryName,
        file: info,
        varName: info.factories.get(factoryName)!,
      });
    }
  }

  const appInfo = collectFileRouteInfo(appSource, checker);
  const loopValues = collectLoopValues(appSource);

  const mounts: Array<{ prefixes: string[]; target: MountTarget }> = [];
  const visitApp = (node: ts.Node) => {
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      ts.isIdentifier(node.expression.expression) &&
      node.expression.expression.text === "app" &&
      node.expression.name.text === "route"
    ) {
      const prefixes = resolveTemplatePrefixValues(
        node.arguments[0],
        loopValues,
      );
      const targetExpression = node.arguments[1];
      let target: MountTarget | null = null;
      if (targetExpression && ts.isIdentifier(targetExpression)) {
        const varInfo = varInfos.get(targetExpression.text);
        if (varInfo) {
          target = {
            kind: "var",
            varName: targetExpression.text,
            file: varInfo,
          };
        } else if (factoryInfos.has(targetExpression.text)) {
          target = { kind: "factory", factoryName: targetExpression.text };
        }
      } else if (
        targetExpression &&
        ts.isCallExpression(targetExpression) &&
        ts.isIdentifier(targetExpression.expression)
      ) {
        const factoryName = targetExpression.expression.text;
        if (factoryInfos.has(factoryName)) {
          target = { kind: "factory", factoryName };
        }
      }
      if (prefixes && target) {
        mounts.push({ prefixes, target });
      }
    }
    ts.forEachChild(node, visitApp);
  };
  ts.forEachChild(appSource, visitApp);

  const addOperation = (
    method: string,
    fullPath: string,
    operation: LocalRouteOperation,
    routerSecurity: SecurityKind | undefined,
  ) => {
    const security = operation.security
      ? strongerSecurity(routerSecurity, operation.security)
      : routerSecurity;
    const parameters = [
      ...parsePathParameters(fullPath),
      ...queryParametersFromSchema(operation.querySchemas[0] ?? null),
    ];
    const requestBody = operation.jsonSchemas[0]
      ? {
          required: true,
          content: {
            "application/json": { schema: operation.jsonSchemas[0] },
          },
        }
      : undefined;
    result.set(`${method} ${fullPath}`, {
      ...(parameters.length > 0 ? { parameters } : {}),
      ...(requestBody ? { requestBody } : {}),
      responses: operation.responses,
      ...(security
        ? { security: securityForKind(security) }
        : {}),
    });
  };

  for (const mount of mounts) {
    let ops: LocalRouteOperation[] = [];
    let routerSecurity: SecurityKind | undefined;
    if (mount.target.kind === "var") {
      ops = mount.target.file.opsByVar.get(mount.target.varName) ?? [];
      routerSecurity = mount.target.file.varSecurity.get(
        mount.target.varName,
      );
    } else {
      const factory = factoryInfos.get(mount.target.factoryName);
      if (factory) {
        ops = factory.file.opsByVar.get(factory.varName) ?? [];
        routerSecurity = factory.file.varSecurity.get(factory.varName);
      }
    }
    for (const prefix of mount.prefixes) {
      for (const operation of ops) {
        const fullPath = normalizePath(
          joinRoutePath(prefix, operation.routePath),
        );
        addOperation(operation.method, fullPath, operation, routerSecurity);
      }
    }
  }

  // Direct registrations on the root app (e.g. `app.get("/")`).
  for (const operation of appInfo.opsByVar.get("app") ?? []) {
    const fullPath = normalizePath(operation.routePath);
    addOperation(
      operation.method,
      fullPath,
      operation,
      appInfo.varSecurity.get("app"),
    );
  }

  return result;
};

let typedOperationCache: Map<string, TypedOperation> | null = null;

const getTypedOperationMap = () => {
  if (typedOperationCache) {
    return typedOperationCache;
  }
  try {
    typedOperationCache = buildTypedOperationMap();
  } catch (error) {
    console.warn(
      "[openapi] typed extraction failed, fallback to runtime inference",
      error,
    );
    typedOperationCache = new Map<string, TypedOperation>();
  }
  return typedOperationCache;
};

// ---------------------------------------------------------------------------
// Error responses, security and fallback bodies (generator rules)
// ---------------------------------------------------------------------------

type ErrorFamily = "account" | "oauth-token" | "oauth-bearer";

const errorFamilyForPath = (routePath: string): ErrorFamily => {
  if (
    routePath === "/oauth/v1/token" ||
    routePath === "/oauth/v1/device_authorization"
  ) {
    return "oauth-token";
  }
  if (
    routePath === "/oauth/v1/userinfo" ||
    routePath.startsWith("/oauth/v1/backup/")
  ) {
    return "oauth-bearer";
  }
  return "account";
};

const PUBLIC_ACCOUNT_PREFIXES = [
  "/auth/v1/login",
  "/auth/v1/register",
  "/auth/v1/refresh",
  "/auth/v1/session:exchange",
  "/auth/v1/logout",
  "/auth/v1/verification:resend",
  "/auth/v1/forgot-password",
  "/auth/v1/reset-password",
  "/auth/v1/password-reset",
  "/auth/v1/verify-email",
  "/auth/v1/passkeys:",
  "/auth/v1/mfa/challenges",
];

const securityForPath = (
  routePath: string,
  method: string,
): SecurityRequirement[] | undefined => {
  // OIDC discovery and JWKS are public metadata endpoints.
  if (
    routePath.startsWith("/.well-known/") ||
    routePath.startsWith("/oauth/v1/.well-known/") ||
    routePath === "/oauth/v1/jwks.json"
  ) {
    return undefined;
  }
  if (PUBLIC_ACCOUNT_PREFIXES.some((prefix) => routePath.startsWith(prefix))) {
    return undefined;
  }
  if (routePath.startsWith("/oauth/")) {
    if (routePath === "/oauth/v1/authorize") {
      return method === "GET" ? undefined : [{ accountBearer: [] }];
    }
    if (routePath === "/oauth/v1/token") return undefined;
    if (routePath === "/oauth/v1/device_authorization") return undefined;
    if (routePath === "/oauth/v1/device/verify") {
      return [{ accountBearer: [] }];
    }
    if (routePath === "/oauth/v1/device/authorize") {
      return [{ accountBearer: [] }];
    }
    return [{ oauthBearer: [] }];
  }
  if (
    routePath.startsWith("/auth/v1/admin") ||
    routePath.startsWith("/auth/v1/oauth/reviews") ||
    /^\/(maimaid|chunithmd)\/v1\/admin/.test(routePath)
  ) {
    return [{ accountBearer: [] }];
  }
  if (
    routePath.startsWith("/auth/v1/me") ||
    routePath.startsWith("/auth/v1/mfa") ||
    routePath.startsWith("/auth/v1/oauth/") ||
    routePath.startsWith("/auth/v1/session:create") ||
    routePath.startsWith("/auth/v1/password:enrollOpaque") ||
    /^\/(maimaid|chunithmd)\/v1\/backups/.test(routePath) ||
    (/^\/(maimaid|chunithmd)\/v1\/community/.test(routePath) &&
      !routePath.endsWith("aliases:sync") &&
      !routePath.endsWith("candidates:votingBoard"))
  ) {
    return [{ accountBearer: [] }];
  }
  if (routePath.endsWith("candidates:votingBoard")) {
    return [{}, { accountBearer: [] }];
  }
  return undefined;
};

const jsonContent = (schema: OpenApiSchema) => ({
  content: {
    "application/json": { schema },
  },
});

const addErrorResponses = (
  responses: Record<string, OpenApiResponse>,
  family: ErrorFamily,
  options: {
    routePath: string;
    method: string;
    security?: SecurityRequirement[];
  },
) => {
  const { routePath, method, security } = options;
  const set = (status: string, description: string, schema: OpenApiSchema) => {
    if (!responses[status]) {
      responses[status] = { description, ...jsonContent(schema) };
    }
  };
  if (!responses.default) {
    responses.default = {
      description: "Unexpected error.",
      ...jsonContent(errorResponseRef()),
    };
  }
  const hasSuccess2xx = Object.keys(responses).some((status) =>
    status.startsWith("2"),
  );
  if (routePath === "/" || routePath.startsWith("/health")) {
    set("500", "Unexpected server error.", errorResponseRef());
    return;
  }
  if (!hasSuccess2xx) {
    // Redirect-only flows (email verification / password reset).
    set("500", "Unexpected server error.", errorResponseRef());
    return;
  }
  if (family === "oauth-token") {
    set("400", "OAuth request error.", oauthErrorResponseRef());
    set("401", "Client authentication failed.", oauthErrorResponseRef());
    set("429", "Rate limit exceeded.", oauthErrorResponseRef());
    set("500", "Unexpected server error.", errorResponseRef());
    return;
  }
  const protectedOperation = Boolean(
    security &&
      security.length > 0 &&
      security.every(
        (requirement) => Object.keys(requirement).length > 0,
      ),
  );
  const admin = protectedOperation && security?.some((requirement) =>
    Boolean(requirement.accountBearer),
  ) && (routePath.startsWith("/auth/v1/admin") ||
    routePath.startsWith("/auth/v1/oauth/reviews") ||
    /^\/(maimaid|chunithmd)\/v1\/admin/.test(routePath));
  if (family === "oauth-bearer") {
    set("401", "Invalid or missing OAuth token.", oauthErrorResponseRef());
    set("403", "Missing scope or restricted resource.", oauthErrorResponseRef());
    if (routePath !== "/oauth/v1/userinfo") {
      set("400", "Invalid query parameters.", errorResponseRef());
      set("404", "Backup or profile not found.", errorResponseRef());
      set("413", "Backup is too large to process.", errorResponseRef());
      set("429", "Rate limit exceeded.", errorResponseRef());
      if (method === "PUT") {
        set("409", "Latest backup changed; reload.", errorResponseRef());
      }
    }
    set("500", "Unexpected server error.", errorResponseRef());
    return;
  }
  set("400", "Invalid request.", errorResponseRef());
  if (
    routePath.startsWith("/oauth/v1/authorize") ||
    routePath.startsWith("/oauth/v1/device/verify") ||
    routePath.startsWith("/oauth/v1/device/authorize")
  ) {
    set("404", "Application or device code not found.", errorResponseRef());
    set("409", "Device code already used.", errorResponseRef());
  }
  if (protectedOperation) {
    set("401", "Authentication required.", errorResponseRef());
  }
  if (admin) {
    set("403", "Administrator permission required.", errorResponseRef());
  }
  if (routePath.includes("{") || method === "DELETE") {
    set("404", "Resource not found.", errorResponseRef());
  }
  if (
    method === "PUT" ||
    method === "PATCH" ||
    method === "DELETE" ||
    (method === "POST" && protectedOperation)
  ) {
    set("409", "Conflict with the current state.", errorResponseRef());
  }
  if (protectedOperation) {
    set("429", "Rate limit exceeded.", errorResponseRef());
  }
  set("500", "Unexpected server error.", errorResponseRef());
};

const FALLBACK_BODIES: Record<string, OpenApiSchema> = {
  "/oauth/v1/token": {
    type: "object",
    description:
      "OAuth token request. Sent as JSON or application/x-www-form-urlencoded; client credentials may also use HTTP Basic.",
    properties: {
      grant_type: { type: "string" },
      code: { type: "string" },
      redirect_uri: { type: "string" },
      client_id: { type: "string" },
      client_secret: { type: "string" },
      code_verifier: { type: "string" },
      refresh_token: { type: "string" },
      scope: { type: "string" },
      device_code: { type: "string" },
    },
    additionalProperties: false,
  },
  "/oauth/v1/device_authorization": {
    type: "object",
    description:
      "Device authorization request. Client credentials come from the body or HTTP Basic.",
    properties: {
      scope: { type: "string" },
      nonce: { type: "string", minLength: 1, maxLength: 512 },
      client_id: { type: "string" },
      client_secret: { type: "string" },
    },
    additionalProperties: false,
  },
};

const fallbackRequestBody = (
  routePath: string,
  method: string,
): OpenApiRequestBody | undefined => {
  if (method !== "POST") return undefined;
  const schema = FALLBACK_BODIES[routePath];
  if (!schema) return undefined;
  return {
    required: true,
    content: {
      "application/json": { schema },
      "application/x-www-form-urlencoded": { schema },
    },
  };
};

// ---------------------------------------------------------------------------
// Document assembly
// ---------------------------------------------------------------------------

export const buildOpenApiDocument = (
  app: Hono<AppEnv>,
  env: Env,
  locale: OpenApiLocale = "en",
): OpenApiDocument => {
  const typed = getTypedOperationMap();
  const i18n = loadDocsI18n(locale);
  const paths: Record<string, OpenApiPathItem> = {};
  const tags = new Set<string>();
  const routeMap = new Map<string, RouteEntry>();

  for (const route of app.routes as RouteEntry[]) {
    const method = route.method.toUpperCase();
    if (!DOCUMENTED_METHODS.has(method) || method === "OPTIONS") {
      continue;
    }
    if (method === "ALL" || route.path.includes("*")) {
      continue;
    }
    const routePath = normalizePath(route.path);
    routeMap.set(`${method} ${routePath}`, route);
  }

  for (const [key, route] of routeMap.entries()) {
    const [method, routePath] = key.split(" ");
    if (!method || !routePath || !route) {
      continue;
    }
    const typedOperation = typed.get(key);
    const family = errorFamilyForPath(routePath);
    const security =
      typedOperation?.security ?? securityForPath(routePath, method);
    const responses: Record<string, OpenApiResponse> = {
      ...(typedOperation?.responses ?? {}),
    };
    const successStatuses = Object.keys(responses).filter(
      (status) => status.startsWith("2") || status.startsWith("3"),
    );
    if (successStatuses.length === 0) {
      responses["200"] = {
        description: "Successful response",
        ...jsonContent(jsonValueRef()),
      };
    }
    const requestBody =
      typedOperation?.requestBody ??
      fallbackRequestBody(routePath, method);
    addErrorResponses(responses, family, { routePath, method, security });

    const tag = toTag(routePath);
    tags.add(tag);
    const operation: DocumentedOperation = {
      operationId: toOperationId(method, routePath),
      tags: [tag],
      summary: `${method} ${routePath}`,
      ...(typedOperation?.parameters && typedOperation.parameters.length > 0
        ? { parameters: typedOperation.parameters }
        : {}),
      ...(requestBody ? { requestBody } : {}),
      responses,
      ...(security ? { security } : {}),
    };
    if (!paths[routePath]) {
      paths[routePath] = {};
    }
    paths[routePath][method.toLowerCase()] = operation;
  }

  const componentSchemas: Record<string, OpenApiSchema> = {
    ...ERROR_COMPONENTS,
    ...ZOD_COMPONENTS,
  };
  for (const [name, description] of Object.entries(i18n.schemas)) {
    const schema = componentSchemas[name];
    if (schema) {
      componentSchemas[name] = { ...schema, description };
    }
  }
  const securitySchemes: Record<string, OpenApiSchema> = {};
  for (const [name, schema] of Object.entries(SECURITY_SCHEMES)) {
    const description = i18n.securitySchemes[name];
    securitySchemes[name] = description
      ? { ...schema, description }
      : schema;
  }

  return {
    openapi: "3.1.0",
    info: {
      title: i18n.title,
      description:
        localizedDoc("introduction", locale) ||
        "API specification generated from the Hono route table, TypeScript handler return types and the Zod request schemas used by each route.",
      version: "0.2.0",
    },
    servers: [
      {
        url: resolveServerUrl(env),
        description: i18n.server,
      },
    ],
    tags: [...tags]
      .sort((a, b) => a.localeCompare(b))
      .map((name) => {
        const description = tagDescription(name, locale);
        return {
          name,
          ...(description ? { description } : {}),
        };
      }),
    paths,
    components: {
      schemas: componentSchemas,
      securitySchemes,
    },
  };
};
