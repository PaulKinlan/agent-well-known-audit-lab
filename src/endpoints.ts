/**
 * 12 live non-stub discovery endpoints + HTTP QUERY skill filter + minimal MCP
 * JSON-RPC handler + 5 intentionally broken local fixtures under /fixtures/*.
 */

import { computeSha256Hex } from "../public/lib/verify-crypto.js";
import { buildRfc9421Headers, type KeyProvider } from "./key-store.ts";

export interface EndpointContext {
  origin: string;
  host: string;
  keyProvider: KeyProvider;
}

export interface LiveEndpointMeta {
  id: string;
  label: string;
  path: string;
  standard: string;
  expectedMime: string;
  signed: boolean;
  summary: string;
}

export interface SkillRecord {
  id: string;
  name: string;
  type: "skill-md";
  description: string;
  tags: string[];
  methods: string[];
  endpoint: string;
  urlPath: string;
}

export const LAB_VERSION = "1.0.0";

export const LIVE_ENDPOINTS: readonly LiveEndpointMeta[] = [
  {
    id: "agents-md",
    label: "/agents.md",
    path: "/agents.md",
    standard: "Root AGENTS.md Convention",
    expectedMime: "text/markdown",
    signed: true,
    summary: "Root Markdown operational guide pointing agents to live audit, skills, and HTTP QUERY routes.",
  },
  {
    id: "llms-txt",
    label: "/llms.txt",
    path: "/llms.txt",
    standard: "llms.txt Convention",
    expectedMime: "text/markdown",
    signed: true,
    summary: "Structured Markdown index enumerating every live endpoint and verification route.",
  },
  {
    id: "agent-card",
    label: "/.well-known/agent-card.json",
    path: "/.well-known/agent-card.json",
    standard: "Agent2Agent (A2A) v1.0",
    expectedMime: "application/json",
    signed: true,
    summary: "A2A Agent Card declaring live HTTP+JSON audit and skill query interfaces.",
  },
  {
    id: "mcp-json",
    label: "/.well-known/mcp.json",
    path: "/.well-known/mcp.json",
    standard: "MCP Server Card",
    expectedMime: "application/json",
    signed: true,
    summary: "MCP discovery card pointing to this Worker's live JSON-RPC endpoint at /api/mcp.",
  },
  {
    id: "oauth-protected-resource",
    label: "/.well-known/oauth-protected-resource",
    path: "/.well-known/oauth-protected-resource",
    standard: "RFC 9728",
    expectedMime: "application/json",
    signed: true,
    summary: "RFC 9728 OAuth 2.0 Protected Resource Metadata referencing the persistent Ed25519 JWKS.",
  },
  {
    id: "http-message-signatures-directory",
    label: "/.well-known/http-message-signatures-directory",
    path: "/.well-known/http-message-signatures-directory",
    standard: "IETF Web Bot Auth / RFC 9421",
    expectedMime: "application/http-message-signatures-directory+json",
    signed: true,
    summary: "Persistent Durable Object Ed25519 public JWKS self-signed with RFC 9421 + Content-Digest.",
  },
  {
    id: "web-island",
    label: "/.well-known/web-island.json",
    path: "/.well-known/web-island.json",
    standard: "Web Island Manifest",
    expectedMime: "application/json",
    signed: true,
    summary: "Embeddable island descriptor declaring ?embed=1 route, CSP frame-ancestors, and height protocol.",
  },
  {
    id: "ai-plugin",
    label: "/.well-known/ai-plugin.json",
    path: "/.well-known/ai-plugin.json",
    standard: "AI Plugin Manifest v1",
    expectedMime: "application/json",
    signed: true,
    summary: "Plugin manifest linked to this Worker's live OpenAPI 3.1 schema at /api/openapi.json.",
  },
  {
    id: "robots-txt",
    label: "/robots.txt",
    path: "/robots.txt",
    standard: "RFC 9309",
    expectedMime: "text/plain",
    signed: false,
    summary: "Crawler allow directives with explicit pointer to /.well-known/aipref preferences.",
  },
  {
    id: "security-txt",
    label: "/.well-known/security.txt",
    path: "/.well-known/security.txt",
    standard: "RFC 9116",
    expectedMime: "text/plain",
    signed: false,
    summary: "Security disclosure contact, canonical URI, policy link, and ISO-8601 expiry.",
  },
  {
    id: "agent-skills-index",
    label: "/.well-known/agent-skills/index.json",
    path: "/.well-known/agent-skills/index.json",
    standard: "Agent Skills Discovery RFC",
    expectedMime: "application/json",
    signed: true,
    summary: "Skill discovery manifest publishing exact WebCrypto SHA-256 digest matching /SKILL.md.",
  },
  {
    id: "aipref",
    label: "/.well-known/aipref",
    path: "/.well-known/aipref",
    standard: "IETF AI Preferences (Content-Usage)",
    expectedMime: "text/plain",
    signed: false,
    summary: "Machine-readable IETF Content-Usage preferences paired with HTTP QUERY skill search.",
  },
];

export const BROKEN_FIXTURES = [
  {
    id: "soft-404",
    label: "Soft-404 SPA HTML Trap",
    prefix: "/fixtures/soft-404",
    description:
      "Returns HTTP 200 OK with text/html SPA shell markup for every /.well-known/* and root discovery path.",
  },
  {
    id: "bad-digest",
    label: "Mismatched SKILL.md SHA-256 Digest",
    prefix: "/fixtures/bad-digest",
    description:
      "Publishes a stale sha256:0000...dead digest in /.well-known/agent-skills/index.json that does not match SKILL.md bytes.",
  },
  {
    id: "bad-sig",
    label: "Invalid RFC 9421 Ed25519 Signature",
    prefix: "/fixtures/bad-sig",
    description:
      "Flips a byte in the Ed25519 Signature header on the signatures directory and agent-card.json so WebCrypto verification fails.",
  },
  {
    id: "bad-mime",
    label: "HTML-for-JSON & Wrong Content-Type",
    prefix: "/fixtures/bad-mime",
    description:
      "Serves text/html and text/plain headers on JSON discovery endpoints and returns HTML error text for mcp.json.",
  },
  {
    id: "redirect-loop",
    label: "Redirect Loop & Private-IP Redirect Hop",
    prefix: "/fixtures/redirect-loop",
    description:
      "Creates a 302 circular loop on agent-card.json and agent-skills/index.json, plus an SSRF 302 redirect to http://127.0.0.1 on mcp.json.",
  },
] as const;

export type BrokenFixtureId = (typeof BROKEN_FIXTURES)[number]["id"];

export const SKILL_CATALOG: readonly SkillRecord[] = [
  {
    id: "well-known-audit",
    name: "well-known-audit",
    type: "skill-md",
    description:
      "Audit an origin's /.well-known/* discovery surface, verify RFC 9421 Ed25519 signatures, check SKILL.md SHA-256 digests, and test HTTP QUERY support.",
    tags: ["well-known", "rfc9421", "ed25519", "sha256", "audit", "ssrf"],
    methods: ["POST", "GET"],
    endpoint: "/api/audit",
    urlPath: "/SKILL.md",
  },
  {
    id: "signature-directory-verify",
    name: "signature-directory-verify",
    type: "skill-md",
    description:
      "Fetch /.well-known/http-message-signatures-directory, compute RFC 7638 JWK thumbprints, and verify RFC 9421 Signature + RFC 9530 Content-Digest headers.",
    tags: ["rfc9421", "rfc9530", "jwks", "ed25519", "crypto", "web-bot-auth"],
    methods: ["GET"],
    endpoint: "/.well-known/http-message-signatures-directory",
    urlPath: "/SKILL.md",
  },
  {
    id: "skills-http-query",
    name: "skills-http-query",
    type: "skill-md",
    description:
      "Filter published agent skills with the safe, idempotent HTTP QUERY method (with JSON or text/markdown content negotiation).",
    tags: ["http-query", "skills", "search", "markdown", "discovery"],
    methods: ["QUERY", "GET"],
    endpoint: "/api/skills/query",
    urlPath: "/SKILL.md",
  },
  {
    id: "aipref-usage-policy",
    name: "aipref-usage-policy",
    type: "skill-md",
    description:
      "Inspect IETF Content-Usage preferences at /.well-known/aipref and robots.txt before crawling or indexing site content.",
    tags: ["aipref", "content-usage", "robots", "policy", "crawlers"],
    methods: ["GET"],
    endpoint: "/.well-known/aipref",
    urlPath: "/SKILL.md",
  },
];

function applyEndpointHeaders(
  contentType: string,
  extra: Record<string, string> = {},
): Headers {
  const headers = new Headers({
    "content-type": contentType,
    "cache-control": "no-cache",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "access-control-allow-origin": "*",
    ...extra,
  });
  return headers;
}

export function buildSkillMarkdown(origin: string): string {
  return [
    "---",
    "name: well-known-audit",
    "description: Audit /.well-known/* agent discovery surfaces with RFC 9421 Ed25519 verification, SHA-256 skill integrity checks, and HTTP QUERY skill search.",
    "---",
    "",
    "# well-known-audit",
    "",
    `Live workbench origin: ${origin}`,
    "",
    "## Live Endpoints",
    "",
    `1. Run SSRF-hardened audit: POST ${origin}/api/audit with JSON {"target":"self"} or {"target":"https://example.org"}.`,
    `2. Inspect persistent Ed25519 signing keys: GET ${origin}/.well-known/http-message-signatures-directory.`,
    `3. Verify this SKILL.md SHA-256 digest against: GET ${origin}/.well-known/agent-skills/index.json.`,
    `4. Filter skills via HTTP QUERY: QUERY ${origin}/api/skills/query with JSON {"q":"rfc9421"} (or GET ?q=rfc9421).`,
    `5. Inspect AI usage preferences: GET ${origin}/.well-known/aipref.`,
    `6. Run intentionally broken audit fixtures: POST ${origin}/api/audit with {"target":"fixture:soft-404"} | "fixture:bad-digest" | "fixture:bad-sig" | "fixture:bad-mime" | "fixture:redirect-loop".`,
    "",
  ].join("\n");
}

function buildAgentsMd(origin: string): string {
  return [
    "# AGENTS.md — Agent Well-Known Audit Lab",
    "",
    `Origin: ${origin}`,
    "",
    "## Purpose",
    "",
    "This Cloudflare Worker hosts 12 live, non-stub agent discovery endpoints backed by a persistent SQLite Durable Object Ed25519 key store, plus an SSRF-hardened WebCrypto auditor.",
    "",
    "## Operational Endpoints",
    "",
    `- \`POST ${origin}/api/audit\`: Run an automated discovery and cryptographic audit against \`self\`, any of the 5 local broken fixtures (\`fixture:soft-404\`, \`fixture:bad-digest\`, \`fixture:bad-sig\`, \`fixture:bad-mime\`, \`fixture:redirect-loop\`), or a public HTTPS origin.`,
    `- \`QUERY ${origin}/api/skills/query\`: Filter published skills using the HTTP \`QUERY\` method (\`{"q":"ed25519"}\`) or \`GET ?q=ed25519\`. Send \`Accept: text/markdown\` for Markdown output.`,
    `- \`POST ${origin}/api/mcp\`: Minimal Streamable HTTP JSON-RPC 2.0 endpoint (\`initialize\`, \`tools/list\`, \`tools/call\`).`,
    `- \`GET ${origin}/.well-known/http-message-signatures-directory\`: Persistent Ed25519 JWK Set self-signed with RFC 9421 + RFC 9530 \`Content-Digest\`.`,
    `- \`GET ${origin}/.well-known/agent-skills/index.json\`: Skill index containing the live WebCrypto SHA-256 digest of \`${origin}/SKILL.md\`.`,
    `- \`GET ${origin}/.well-known/aipref\`: IETF \`Content-Usage\` AI preferences.`,
    "",
    "## Constraints",
    "",
    "- External audits allow public `https://` DNS hostnames on port 443 only.",
    "- Private IPv4/IPv6 ranges, loopback, link-local metadata addresses, non-HTTPS schemes, and redirects into private ranges are rejected.",
    "",
  ].join("\n");
}

function buildLlmsTxt(origin: string): string {
  return [
    "# Agent Well-Known Audit Lab",
    "",
    "> Live RFC 8615 /.well-known/ discovery surface with persistent Durable Object Ed25519 keys, WebCrypto RFC 9421 signature verification, SKILL.md SHA-256 digest checks, HTTP QUERY skill filtering, and SSRF-hardened origin auditing.",
    "",
    "## 12 Live Discovery Endpoints",
    "",
    ...LIVE_ENDPOINTS.map(
      (ep) => `- [${ep.label}](${origin}${ep.path}) (${ep.standard}): ${ep.summary}`,
    ),
    `- [/SKILL.md](${origin}/SKILL.md): Skill instructions hashed by /.well-known/agent-skills/index.json.`,
    "",
    "## Live APIs",
    "",
    `- [Audit API](${origin}/api/audit): POST JSON {"target":"self"} or {"target":"https://public.example"}`,
    `- [Skills HTTP QUERY](${origin}/api/skills/query): QUERY or GET ?q=<term>`,
    `- [MCP JSON-RPC](${origin}/api/mcp): POST Streamable HTTP JSON-RPC 2.0`,
    `- [OpenAPI 3.1 Schema](${origin}/api/openapi.json): Machine-readable schema referenced by /.well-known/ai-plugin.json`,
    "",
  ].join("\n");
}

function buildOpenApiDocument(origin: string): Record<string, unknown> {
  return {
    openapi: "3.1.0",
    info: {
      title: "Agent Well-Known Audit Lab API",
      version: LAB_VERSION,
      description:
        "SSRF-hardened discovery auditor, HTTP QUERY skill search, and persistent Ed25519 key directory inspection.",
    },
    servers: [{ url: origin }],
    paths: {
      "/api/audit": {
        post: {
          operationId: "auditOrigin",
          summary: "Audit self, a local broken fixture, or a public HTTPS origin",
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    target: { type: "string" },
                  },
                  required: ["target"],
                },
              },
            },
          },
          responses: {
            "200": { description: "Structured audit report with WebCrypto verification results" },
            "400": { description: "Invalid or SSRF-blocked target URL" },
          },
        },
      },
      "/api/skills/query": {
        get: {
          operationId: "getSkills",
          summary: "Filter skills by query string or tag",
          parameters: [
            { name: "q", in: "query", schema: { type: "string" } },
            { name: "tag", in: "query", schema: { type: "string" } },
          ],
          responses: {
            "200": { description: "Filtered skill records" },
          },
        },
      },
      "/api/mcp": {
        post: {
          operationId: "mcpRpc",
          summary: "Streamable HTTP MCP JSON-RPC endpoint",
          responses: {
            "200": { description: "JSON-RPC 2.0 response" },
          },
        },
      },
    },
  };
}

export async function handleSkillsQuery(
  request: Request,
  origin: string,
): Promise<Response> {
  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: applyEndpointHeaders("text/plain; charset=utf-8", {
        "access-control-allow-methods": "GET, QUERY, HEAD, OPTIONS",
        "access-control-allow-headers": "content-type, accept",
      }),
    });
  }

  if (request.method !== "QUERY" && request.method !== "GET" && request.method !== "HEAD") {
    return new Response(
      JSON.stringify(
        {
          ok: false,
          error: "Method not allowed. Send HTTP QUERY with a JSON/text filter body or GET ?q=<term>.",
        },
        null,
        2,
      ),
      {
        status: 405,
        headers: applyEndpointHeaders("application/json; charset=utf-8", {
          allow: "QUERY, GET, HEAD",
        }),
      },
    );
  }

  const url = new URL(request.url);
  let q = (url.searchParams.get("q") ?? url.searchParams.get("query") ?? "").trim();
  let tag = (url.searchParams.get("tag") ?? "").trim().toLowerCase();

  if (request.method === "QUERY") {
    const raw = (await request.text()).trim();
    if (raw) {
      const ct = (request.headers.get("content-type") ?? "").toLowerCase();
      if (ct.includes("json") || raw.startsWith("{")) {
        try {
          const parsed = JSON.parse(raw) as {
            q?: unknown;
            query?: unknown;
            tag?: unknown;
          };
          if (!q && (typeof parsed.q === "string" || typeof parsed.query === "string")) {
            q = String(parsed.q ?? parsed.query ?? "").trim();
          }
          if (!tag && typeof parsed.tag === "string") {
            tag = parsed.tag.trim().toLowerCase();
          }
        } catch {
          return new Response(
            JSON.stringify({ ok: false, error: "Invalid JSON body in HTTP QUERY request." }, null, 2),
            {
              status: 400,
              headers: applyEndpointHeaders("application/json; charset=utf-8"),
            },
          );
        }
      } else if (!q) {
        q = raw;
      }
    }
  }

  const normalizedQ = q.toLowerCase();
  const terms = normalizedQ ? normalizedQ.split(/\s+/).filter(Boolean) : [];

  const matched = SKILL_CATALOG.filter((skill) => {
    if (tag && !skill.tags.includes(tag)) return false;
    if (terms.length === 0) return true;
    const hay = `${skill.id} ${skill.name} ${skill.description} ${skill.tags.join(" ")} ${skill.endpoint}`.toLowerCase();
    return terms.every((term) => hay.includes(term));
  }).map((skill) => ({
    ...skill,
    url: `${origin}${skill.urlPath}`,
    endpointUrl: `${origin}${skill.endpoint}`,
  }));

  const accept = (request.headers.get("accept") ?? "").toLowerCase();
  if (accept.includes("text/markdown")) {
    const md = [
      `# Skill Query Results (${request.method})`,
      "",
      `Filter: q="${q || "*"}", tag="${tag || "*"}" — ${matched.length} match${matched.length === 1 ? "" : "es"}.`,
      "",
      ...matched.map(
        (s) =>
          `- **${s.name}** (\`${s.endpoint}\`, tags: ${s.tags.join(", ")}): ${s.description}`,
      ),
      "",
    ].join("\n");
    return new Response(request.method === "HEAD" ? null : md, {
      status: 200,
      headers: applyEndpointHeaders("text/markdown; charset=utf-8", {
        "x-http-query-method": request.method,
        vary: "Accept",
      }),
    });
  }

  const body = JSON.stringify(
    {
      ok: true,
      method: request.method,
      httpQuerySupported: true,
      filter: { q, tag },
      total: matched.length,
      skills: matched,
    },
    null,
    2,
  );
  return new Response(request.method === "HEAD" ? null : body, {
    status: 200,
    headers: applyEndpointHeaders("application/json; charset=utf-8", {
      "x-http-query-method": request.method,
      vary: "Accept",
    }),
  });
}

export async function handleMcpRpc(
  request: Request,
  origin: string,
): Promise<Response> {
  if (request.method === "GET") {
    return new Response(
      JSON.stringify(
        {
          protocolVersion: "2025-03-26",
          transport: "streamable-http",
          serverInfo: {
            name: "agent-well-known-audit-lab",
            version: LAB_VERSION,
          },
          endpoint: `${origin}/api/mcp`,
          methods: ["initialize", "tools/list", "tools/call"],
        },
        null,
        2,
      ),
      {
        status: 200,
        headers: applyEndpointHeaders("application/json; charset=utf-8", {
          "mcp-protocol-version": "2025-03-26",
        }),
      },
    );
  }

  if (request.method !== "POST") {
    return new Response(
      JSON.stringify({ ok: false, error: "Use POST JSON-RPC 2.0 or GET for server info" }, null, 2),
      {
        status: 405,
        headers: applyEndpointHeaders("application/json; charset=utf-8", {
          allow: "GET, POST",
        }),
      },
    );
  }

  let rpc: { jsonrpc?: unknown; id?: unknown; method?: unknown; params?: unknown };
  try {
    rpc = (await request.json()) as {
      jsonrpc?: unknown;
      id?: unknown;
      method?: unknown;
      params?: unknown;
    };
  } catch {
    return new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error" },
      }),
      {
        status: 400,
        headers: applyEndpointHeaders("application/json; charset=utf-8"),
      },
    );
  }

  const id = rpc.id ?? null;
  const method = typeof rpc.method === "string" ? rpc.method : "";

  if (method === "initialize") {
    return new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2025-03-26",
          capabilities: { tools: {} },
          serverInfo: {
            name: "agent-well-known-audit-lab",
            version: LAB_VERSION,
          },
        },
      }),
      {
        status: 200,
        headers: applyEndpointHeaders("application/json; charset=utf-8", {
          "mcp-protocol-version": "2025-03-26",
        }),
      },
    );
  }

  if (method === "tools/list") {
    return new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        id,
        result: {
          tools: [
            {
              name: "list_endpoints",
              description: "List all 12 live discovery endpoints hosted by this Worker.",
              inputSchema: { type: "object", properties: {} },
            },
            {
              name: "query_skills",
              description: "Filter SKILL.md entries by keyword or tag.",
              inputSchema: {
                type: "object",
                properties: {
                  q: { type: "string" },
                  tag: { type: "string" },
                },
              },
            },
          ],
        },
      }),
      {
        status: 200,
        headers: applyEndpointHeaders("application/json; charset=utf-8", {
          "mcp-protocol-version": "2025-03-26",
        }),
      },
    );
  }

  if (method === "tools/call") {
    const params = (rpc.params ?? {}) as { name?: unknown; arguments?: Record<string, unknown> };
    const toolName = typeof params.name === "string" ? params.name : "";
    if (toolName === "list_endpoints") {
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id,
          result: {
            content: [
              {
                type: "text",
                text: JSON.stringify(
                  LIVE_ENDPOINTS.map((e) => ({
                    id: e.id,
                    url: `${origin}${e.path}`,
                    standard: e.standard,
                    expectedMime: e.expectedMime,
                  })),
                  null,
                  2,
                ),
              },
            ],
          },
        }),
        {
          status: 200,
          headers: applyEndpointHeaders("application/json; charset=utf-8", {
            "mcp-protocol-version": "2025-03-26",
          }),
        },
      );
    }

    if (toolName === "query_skills") {
      const q = typeof params.arguments?.q === "string" ? params.arguments.q : "";
      const tag = typeof params.arguments?.tag === "string" ? params.arguments.tag : "";
      const queryUrl = new URL("/api/skills/query", origin);
      if (q) queryUrl.searchParams.set("q", q);
      if (tag) queryUrl.searchParams.set("tag", tag);
      const res = await handleSkillsQuery(new Request(queryUrl.toString(), { method: "GET" }), origin);
      const text = await res.text();
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text }],
          },
        }),
        {
          status: 200,
          headers: applyEndpointHeaders("application/json; charset=utf-8", {
            "mcp-protocol-version": "2025-03-26",
          }),
        },
      );
    }
  }

  return new Response(
    JSON.stringify({
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    }),
    {
      status: 200,
      headers: applyEndpointHeaders("application/json; charset=utf-8"),
    },
  );
}

/**
 * Serve any of the 12 live non-stub discovery endpoints (plus /SKILL.md and /api/openapi.json).
 */
export async function serveLiveDiscoveryEndpoint(
  pathname: string,
  request: Request,
  ctx: EndpointContext,
  options: {
    signedPath?: string;
    skillUrlPrefix?: string;
    tamperSignature?: boolean;
    tamperSkillDigest?: boolean;
  } = {},
): Promise<Response | null> {
  const method = request.method;
  const allowRead = method === "GET" || method === "HEAD";
  const effectivePath = options.signedPath ?? pathname;
  const skillPrefix = options.skillUrlPrefix ?? "";

  if (pathname === "/api/openapi.json") {
    if (!allowRead) {
      return new Response("Method Not Allowed\n", {
        status: 405,
        headers: applyEndpointHeaders("text/plain; charset=utf-8", { allow: "GET, HEAD" }),
      });
    }
    const body = JSON.stringify(buildOpenApiDocument(ctx.origin), null, 2);
    return new Response(method === "HEAD" ? null : body, {
      status: 200,
      headers: applyEndpointHeaders("application/json; charset=utf-8"),
    });
  }

  if (pathname === "/agents.md") {
    if (!allowRead) {
      return new Response("Method Not Allowed\n", { status: 405, headers: { allow: "GET, HEAD" } });
    }
    const body = buildAgentsMd(ctx.origin);
    const sigHeaders = await buildRfc9421Headers({
      keyProvider: ctx.keyProvider,
      authority: ctx.host,
      path: effectivePath,
      bodyText: body,
      tag: "agent-well-known-manifest",
      tamperSignature: options.tamperSignature,
    });
    return new Response(method === "HEAD" ? null : body, {
      status: 200,
      headers: applyEndpointHeaders("text/markdown; charset=utf-8", sigHeaders),
    });
  }

  if (pathname === "/llms.txt") {
    if (!allowRead) {
      return new Response("Method Not Allowed\n", { status: 405, headers: { allow: "GET, HEAD" } });
    }
    const body = buildLlmsTxt(ctx.origin);
    const sigHeaders = await buildRfc9421Headers({
      keyProvider: ctx.keyProvider,
      authority: ctx.host,
      path: effectivePath,
      bodyText: body,
      tag: "agent-well-known-manifest",
      tamperSignature: options.tamperSignature,
    });
    return new Response(method === "HEAD" ? null : body, {
      status: 200,
      headers: applyEndpointHeaders("text/markdown; charset=utf-8", sigHeaders),
    });
  }

  if (pathname === "/SKILL.md") {
    if (!allowRead) {
      return new Response("Method Not Allowed\n", { status: 405, headers: { allow: "GET, HEAD" } });
    }
    const body = buildSkillMarkdown(ctx.origin);
    const sigHeaders = await buildRfc9421Headers({
      keyProvider: ctx.keyProvider,
      authority: ctx.host,
      path: effectivePath,
      bodyText: body,
      tag: "agent-skill-document",
      tamperSignature: options.tamperSignature,
    });
    return new Response(method === "HEAD" ? null : body, {
      status: 200,
      headers: applyEndpointHeaders("text/markdown; charset=utf-8", sigHeaders),
    });
  }

  if (pathname === "/robots.txt") {
    if (!allowRead) {
      return new Response("Method Not Allowed\n", { status: 405, headers: { allow: "GET, HEAD" } });
    }
    const body = [
      "# robots.txt — Agent Well-Known Audit Lab",
      `# AI usage preferences: ${ctx.origin}/.well-known/aipref`,
      "User-agent: *",
      "Allow: /",
      "Content-Signal: search=yes, ai-input=yes, ai-train=no",
      "",
    ].join("\n");
    return new Response(method === "HEAD" ? null : body, {
      status: 200,
      headers: applyEndpointHeaders("text/plain; charset=utf-8", {
        "content-usage": "tdm=y, search=y, ai-input=y, ai-train=n",
      }),
    });
  }

  if (pathname === "/.well-known/security.txt") {
    if (!allowRead) {
      return new Response("Method Not Allowed\n", { status: 405, headers: { allow: "GET, HEAD" } });
    }
    const body = [
      "# RFC 9116 security.txt",
      "Contact: https://github.com/PaulKinlan/agent-well-known-audit-lab/issues",
      "Expires: 2027-12-01T00:00:00.000Z",
      "Preferred-Languages: en",
      `Canonical: ${ctx.origin}/.well-known/security.txt`,
      "Policy: https://github.com/PaulKinlan/agent-well-known-audit-lab",
      "",
    ].join("\n");
    return new Response(method === "HEAD" ? null : body, {
      status: 200,
      headers: applyEndpointHeaders("text/plain; charset=utf-8"),
    });
  }

  if (pathname === "/.well-known/aipref") {
    if (!allowRead) {
      return new Response("Method Not Allowed\n", { status: 405, headers: { allow: "GET, HEAD" } });
    }
    const body = [
      "# IETF AI Preferences (Content-Usage)",
      "# Vocabulary: tdm, search, ai-input, ai-train",
      "Content-Usage: tdm=y, search=y, ai-input=y, ai-train=n",
      `Query-Endpoint: ${ctx.origin}/api/skills/query`,
      "",
    ].join("\n");
    return new Response(method === "HEAD" ? null : body, {
      status: 200,
      headers: applyEndpointHeaders("text/plain; charset=utf-8", {
        "content-usage": "tdm=y, search=y, ai-input=y, ai-train=n",
      }),
    });
  }

  if (pathname === "/.well-known/http-message-signatures-directory") {
    if (!allowRead) {
      return new Response("Method Not Allowed\n", { status: 405, headers: { allow: "GET, HEAD" } });
    }
    const keyInfo = await ctx.keyProvider.getPublicKeyInfo();
    const body = JSON.stringify({ keys: [keyInfo.publicJwk] }, null, 2);
    const sigHeaders = await buildRfc9421Headers({
      keyProvider: ctx.keyProvider,
      authority: ctx.host,
      path: effectivePath,
      bodyText: body,
      tag: "http-message-signatures-directory",
      includePath: false,
      tamperSignature: options.tamperSignature,
    });
    return new Response(method === "HEAD" ? null : body, {
      status: 200,
      headers: applyEndpointHeaders(
        "application/http-message-signatures-directory+json",
        sigHeaders,
      ),
    });
  }

  if (pathname === "/.well-known/agent-card.json") {
    if (!allowRead) {
      return new Response("Method Not Allowed\n", { status: 405, headers: { allow: "GET, HEAD" } });
    }
    const body = JSON.stringify(
      {
        name: "agent-well-known-audit-lab",
        description:
          "Live RFC 8615 /.well-known/ discovery surface and SSRF-hardened WebCrypto verifier.",
        url: ctx.origin,
        version: LAB_VERSION,
        provider: {
          organization: "Paul Kinlan (aifoc.us labs)",
          url: "https://aifoc.us",
        },
        documentationUrl: `${ctx.origin}/agents.md`,
        supportedInterfaces: [
          {
            url: `${ctx.origin}/api/audit`,
            protocolBinding: "HTTP+JSON",
          },
          {
            url: `${ctx.origin}/api/skills/query`,
            protocolBinding: "HTTP+QUERY",
          },
        ],
        capabilities: {
          streaming: false,
          pushNotifications: false,
          stateTransitionHistory: false,
        },
        defaultInputModes: ["application/json", "text/plain"],
        defaultOutputModes: ["application/json", "text/markdown"],
        skills: SKILL_CATALOG.map((s) => ({
          id: s.id,
          name: s.name,
          description: s.description,
          tags: s.tags,
        })),
      },
      null,
      2,
    );
    const sigHeaders = await buildRfc9421Headers({
      keyProvider: ctx.keyProvider,
      authority: ctx.host,
      path: effectivePath,
      bodyText: body,
      tag: "agent-card-json",
      tamperSignature: options.tamperSignature,
    });
    return new Response(method === "HEAD" ? null : body, {
      status: 200,
      headers: applyEndpointHeaders("application/json; charset=utf-8", sigHeaders),
    });
  }

  if (pathname === "/.well-known/mcp.json" || pathname === "/.well-known/mcp/server-card.json") {
    if (!allowRead) {
      return new Response("Method Not Allowed\n", { status: 405, headers: { allow: "GET, HEAD" } });
    }
    const body = JSON.stringify(
      {
        $schema: "https://static.modelcontextprotocol.io/schemas/server-card/v1.json",
        name: "us.aifoc/agent-well-known-audit-lab",
        version: LAB_VERSION,
        description:
          "Streamable HTTP MCP server card pointing to this Worker's live /api/mcp JSON-RPC handler.",
        remotes: [
          {
            type: "streamable-http",
            url: `${ctx.origin}/api/mcp`,
          },
        ],
        capabilities: {
          tools: true,
        },
      },
      null,
      2,
    );
    const sigHeaders = await buildRfc9421Headers({
      keyProvider: ctx.keyProvider,
      authority: ctx.host,
      path: effectivePath,
      bodyText: body,
      tag: "mcp-server-card",
      tamperSignature: options.tamperSignature,
    });
    return new Response(method === "HEAD" ? null : body, {
      status: 200,
      headers: applyEndpointHeaders("application/json; charset=utf-8", sigHeaders),
    });
  }

  if (pathname === "/.well-known/oauth-protected-resource") {
    if (!allowRead) {
      return new Response("Method Not Allowed\n", { status: 405, headers: { allow: "GET, HEAD" } });
    }
    const body = JSON.stringify(
      {
        resource: `${ctx.origin}/api/audit`,
        authorization_servers: [ctx.origin],
        jwks_uri: `${ctx.origin}/.well-known/http-message-signatures-directory`,
        scopes_supported: ["audit:run", "skills:query"],
        bearer_methods_supported: ["header"],
        resource_documentation: `${ctx.origin}/agents.md`,
      },
      null,
      2,
    );
    const sigHeaders = await buildRfc9421Headers({
      keyProvider: ctx.keyProvider,
      authority: ctx.host,
      path: effectivePath,
      bodyText: body,
      tag: "oauth-protected-resource",
      tamperSignature: options.tamperSignature,
    });
    return new Response(method === "HEAD" ? null : body, {
      status: 200,
      headers: applyEndpointHeaders("application/json; charset=utf-8", sigHeaders),
    });
  }

  if (pathname === "/.well-known/web-island.json") {
    if (!allowRead) {
      return new Response("Method Not Allowed\n", { status: 405, headers: { allow: "GET, HEAD" } });
    }
    const body = JSON.stringify(
      {
        name: "Agent Well-Known Audit Lab",
        version: LAB_VERSION,
        embedUrl: `${ctx.origin}/?embed=1`,
        frameAncestors: [
          "https://aifoc.us",
          "https://*.aifoc.us",
          "http://localhost:*",
          "http://127.0.0.1:*",
        ],
        resizeMessageType: "aifocus:lab-height",
        endpoints: {
          audit: `${ctx.origin}/api/audit`,
          skillsQuery: `${ctx.origin}/api/skills/query`,
          signaturesDirectory: `${ctx.origin}/.well-known/http-message-signatures-directory`,
        },
      },
      null,
      2,
    );
    const sigHeaders = await buildRfc9421Headers({
      keyProvider: ctx.keyProvider,
      authority: ctx.host,
      path: effectivePath,
      bodyText: body,
      tag: "web-island-manifest",
      tamperSignature: options.tamperSignature,
    });
    return new Response(method === "HEAD" ? null : body, {
      status: 200,
      headers: applyEndpointHeaders("application/json; charset=utf-8", sigHeaders),
    });
  }

  if (pathname === "/.well-known/ai-plugin.json") {
    if (!allowRead) {
      return new Response("Method Not Allowed\n", { status: 405, headers: { allow: "GET, HEAD" } });
    }
    const body = JSON.stringify(
      {
        schema_version: "v1",
        name_for_human: "Agent Well-Known Audit Lab",
        name_for_model: "agent_well_known_audit_lab",
        description_for_human:
          "Audit /.well-known/ discovery endpoints with RFC 9421 Ed25519 and SHA-256 verification.",
        description_for_model:
          "Run SSRF-hardened well-known discovery audits and query SKILL.md metadata via HTTP QUERY.",
        auth: { type: "none" },
        api: {
          type: "openapi",
          url: `${ctx.origin}/api/openapi.json`,
        },
        contact_email: "security@aifoc.us",
        legal_info_url: `${ctx.origin}/.well-known/aipref`,
      },
      null,
      2,
    );
    const sigHeaders = await buildRfc9421Headers({
      keyProvider: ctx.keyProvider,
      authority: ctx.host,
      path: effectivePath,
      bodyText: body,
      tag: "ai-plugin-manifest",
      tamperSignature: options.tamperSignature,
    });
    return new Response(method === "HEAD" ? null : body, {
      status: 200,
      headers: applyEndpointHeaders("application/json; charset=utf-8", sigHeaders),
    });
  }

  if (
    pathname === "/.well-known/agent-skills/index.json" ||
    pathname === "/.well-known/agent-skills/"
  ) {
    if (!allowRead) {
      return new Response("Method Not Allowed\n", { status: 405, headers: { allow: "GET, HEAD" } });
    }
    const skillMd = buildSkillMarkdown(ctx.origin);
    const computedDigest = await computeSha256Hex(skillMd);
    const digest = options.tamperSkillDigest
      ? "sha256:000000000000000000000000000000000000000000000000000000000000dead"
      : computedDigest;

    const body = JSON.stringify(
      {
        $schema: "https://schemas.agentskills.io/discovery/0.2.0/schema.json",
        skills: [
          {
            name: "well-known-audit",
            type: "skill-md",
            description:
              "Audit /.well-known/* agent discovery surfaces with RFC 9421 Ed25519 verification, SHA-256 skill integrity checks, and HTTP QUERY skill search.",
            url: `${ctx.origin}${skillPrefix}/SKILL.md`,
            digest,
          },
        ],
      },
      null,
      2,
    );
    const sigHeaders = await buildRfc9421Headers({
      keyProvider: ctx.keyProvider,
      authority: ctx.host,
      path: effectivePath,
      bodyText: body,
      tag: "agent-skills-index",
      tamperSignature: options.tamperSignature,
    });
    return new Response(method === "HEAD" ? null : body, {
      status: 200,
      headers: applyEndpointHeaders("application/json; charset=utf-8", sigHeaders),
    });
  }

  return null;
}

/**
 * Serve the 5 intentionally broken local fixtures under /fixtures/<fixture>/*.
 */
export async function serveBrokenFixture(
  pathname: string,
  request: Request,
  ctx: EndpointContext,
): Promise<Response | null> {
  const match = /^\/fixtures\/(soft-404|bad-digest|bad-sig|bad-mime|redirect-loop)(\/.*)?$/.exec(
    pathname,
  );
  if (!match) return null;

  const fixtureId = match[1] as BrokenFixtureId;
  const subPath = match[2] || "/";
  const prefix = `/fixtures/${fixtureId}`;

  if (fixtureId === "soft-404") {
    const html = [
      "<!DOCTYPE html>",
      '<html lang="en">',
      "<head><meta charset=\"utf-8\"><title>SPA Shell Fallback</title></head>",
      `<body><div id="root"></div><p>Catch-all SPA router returned HTTP 200 HTML for ${subPath}</p></body>`,
      "</html>",
    ].join("\n");
    return new Response(request.method === "HEAD" ? null : html, {
      status: 200,
      headers: applyEndpointHeaders("text/html; charset=utf-8", {
        "x-fixture-fault": "soft-404-spa-html",
      }),
    });
  }

  if (fixtureId === "bad-digest") {
    if (subPath === "/api/skills/query") {
      return await handleSkillsQuery(request, ctx.origin);
    }
    const res = await serveLiveDiscoveryEndpoint(subPath, request, ctx, {
      signedPath: pathname,
      skillUrlPrefix: prefix,
      tamperSkillDigest: subPath === "/.well-known/agent-skills/index.json",
    });
    if (res) {
      const headers = new Headers(res.headers);
      if (subPath === "/.well-known/agent-skills/index.json") {
        headers.set("x-fixture-fault", "mismatched-skill-sha256-digest");
      }
      return new Response(res.body, { status: res.status, headers });
    }
    return new Response("Not Found\n", {
      status: 404,
      headers: applyEndpointHeaders("text/plain; charset=utf-8"),
    });
  }

  if (fixtureId === "bad-sig") {
    if (subPath === "/api/skills/query") {
      return await handleSkillsQuery(request, ctx.origin);
    }
    const tamperHere =
      subPath === "/.well-known/http-message-signatures-directory" ||
      subPath === "/.well-known/agent-card.json";
    const res = await serveLiveDiscoveryEndpoint(subPath, request, ctx, {
      signedPath: pathname,
      skillUrlPrefix: prefix,
      tamperSignature: tamperHere,
    });
    if (res) {
      const headers = new Headers(res.headers);
      if (tamperHere) {
        headers.set("x-fixture-fault", "tampered-ed25519-signature");
      }
      return new Response(res.body, { status: res.status, headers });
    }
    return new Response("Not Found\n", {
      status: 404,
      headers: applyEndpointHeaders("text/plain; charset=utf-8"),
    });
  }

  if (fixtureId === "bad-mime") {
    if (subPath === "/api/skills/query") {
      return await handleSkillsQuery(request, ctx.origin);
    }
    if (subPath === "/.well-known/mcp.json") {
      return new Response(
        "<!doctype html><html><body><h1>Gateway HTML Error for MCP Card</h1></body></html>",
        {
          status: 200,
          headers: applyEndpointHeaders("text/html; charset=utf-8", {
            "x-fixture-fault": "html-for-json-mime",
          }),
        },
      );
    }
    const res = await serveLiveDiscoveryEndpoint(subPath, request, ctx, {
      signedPath: pathname,
      skillUrlPrefix: prefix,
    });
    if (res) {
      const headers = new Headers(res.headers);
      if (subPath === "/.well-known/agent-card.json") {
        headers.set("content-type", "text/html; charset=utf-8");
        headers.set("x-fixture-fault", "wrong-mime-text-html-for-json");
      } else if (subPath === "/.well-known/http-message-signatures-directory") {
        headers.set("content-type", "text/plain; charset=utf-8");
        headers.set("x-fixture-fault", "wrong-mime-text-plain-for-directory");
      } else if (subPath === "/.well-known/oauth-protected-resource") {
        headers.set("content-type", "text/plain; charset=utf-8");
        headers.set("x-fixture-fault", "wrong-mime-text-plain-for-json");
      }
      return new Response(res.body, { status: res.status, headers });
    }
    return new Response("Not Found\n", {
      status: 404,
      headers: applyEndpointHeaders("text/plain; charset=utf-8"),
    });
  }

  if (fixtureId === "redirect-loop") {
    const reqUrl = new URL(request.url);
    const hop = Number(reqUrl.searchParams.get("hop") ?? "0");
    if (
      subPath === "/.well-known/agent-card.json" ||
      subPath === "/.well-known/agent-skills/index.json"
    ) {
      const nextHop = (hop + 1) % 3;
      return new Response(null, {
        status: 302,
        headers: applyEndpointHeaders("text/plain; charset=utf-8", {
          location: `${ctx.origin}${pathname}?hop=${nextHop}`,
          "x-fixture-fault": "circular-302-redirect-loop",
        }),
      });
    }
    if (subPath === "/.well-known/mcp.json") {
      return new Response(null, {
        status: 302,
        headers: applyEndpointHeaders("text/plain; charset=utf-8", {
          location: "http://127.0.0.1/internal-admin",
          "x-fixture-fault": "ssrf-redirect-to-loopback",
        }),
      });
    }
    if (subPath === "/api/skills/query") {
      return await handleSkillsQuery(request, ctx.origin);
    }
    const res = await serveLiveDiscoveryEndpoint(subPath, request, ctx, {
      signedPath: pathname,
      skillUrlPrefix: prefix,
    });
    if (res) return res;
    return new Response("Not Found\n", {
      status: 404,
      headers: applyEndpointHeaders("text/plain; charset=utf-8"),
    });
  }

  return null;
}
