import { writeFile } from "node:fs/promises";
import { createApp } from "../src/app.js";
import { buildOpenApiDocument } from "../src/openapi.js";
import type { Env } from "../src/env.js";

const env = {
  APP_PUBLIC_URL: "https://api.rhythmeta.org",
  PORT: 8787,
} as Env;
const app = createApp();
const outputs = [
  ["en", "../openapi.generated.json"],
  ["zh-Hans", "../openapi.generated.zh-Hans.json"],
] as const;
for (const [locale, file] of outputs) {
  const document = buildOpenApiDocument(app, env, locale);
  await writeFile(
    new URL(file, import.meta.url),
    JSON.stringify(document, null, 2) + "\n",
  );
}
