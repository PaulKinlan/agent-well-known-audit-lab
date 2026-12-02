import { runAudit } from "./auditor.ts";
import {
  BROKEN_FIXTURES,
  type EndpointContext,
  handleMcpRpc,
  handleSkillsQuery,
  LAB_VERSION,
  LIVE_ENDPOINTS,
  serveBrokenFixture,
  serveLiveDiscoveryEndpoint,
} from "./endpoints.ts";
import { createDoKeyProvider, WellKnownKeyStore } from "./key-store.ts";

export { WellKnownKeyStore };

const CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*",
].join("; ");

const MAX_AUDIT_BODY_BYTES = 4096;

function applySecurityHeaders(headers: Headers, isHtml = false): void {
  headers.delete("X-Frame-Options");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  if (!headers.has("Cache-Control")) {
    headers.set("Cache-Control", "no-cache");
  }
  if (isHtml) {
    headers.set("Content-Security-Policy", CSP_HEADER);
  }
}

function finalizeResponse(res: Response, isHtml = false, forceNoCache = true): Response {
  const headers = new Headers(res.headers);
  if (forceNoCache) {
    headers.set("Cache-Control", "no-cache");
  }
  applySecurityHeaders(headers, isHtml);
  return new Response(res.body, {
    status: res.status,
    statusText: res.statusText,
    headers,
  });
}

function jsonResponse(
  body: unknown,
  status: number,
  extraHeaders: Record<string, string> = {},
  method = "GET",
): Response {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-cache",
    ...extraHeaders,
  });
  applySecurityHeaders(headers, false);
  const serialized = method === "HEAD" ? null : JSON.stringify(body, null, 2);
  return new Response(serialized, { status, headers });
}

export interface WorkerRuntimeOptions {
  fetchFn?: typeof fetch;
  timeoutMs?: number;
}

export async function handleWorkerFetch(
  request: Request,
  env: Env,
  runtimeOpts: WorkerRuntimeOptions = {},
): Promise<Response> {
  try {
    const url = new URL(request.url);
    const { pathname } = url;
    const keyProvider = createDoKeyProvider(env);
    const endpointCtx: EndpointContext = {
      origin: url.origin,
      host: url.host,
      keyProvider,
    };

    // Main workbench HTML
    if (pathname === "/" || pathname === "/index.html") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return jsonResponse(
          { ok: false, error: "Method not allowed" },
          405,
          { Allow: "GET, HEAD" },
        );
      }
      const assetReq = new Request(new URL("/index.html", url.origin).toString(), {
        method: request.method,
        headers: request.headers,
      });
      const assetRes = await env.ASSETS.fetch(assetReq);
      const headers = new Headers(assetRes.headers);
      headers.set("Cache-Control", "no-cache");
      applySecurityHeaders(headers, true);
      return new Response(request.method === "HEAD" ? null : assetRes.body, {
        status: assetRes.status,
        statusText: assetRes.statusText,
        headers,
      });
    }

    // Lab metadata + persistent Durable Object public key details
    if (pathname === "/api/meta") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return jsonResponse(
          { ok: false, error: "Method not allowed" },
          405,
          { Allow: "GET, HEAD" },
        );
      }
      const keyInfo = await keyProvider.getPublicKeyInfo();
      return jsonResponse(
        {
          ok: true,
          version: LAB_VERSION,
          origin: url.origin,
          keyStore: {
            durableObject: "WellKnownKeyStore",
            storage: "sqlite",
            persisted: keyInfo.persisted,
            kid: keyInfo.kid,
            thumbprint: keyInfo.thumbprint,
            createdAt: keyInfo.createdAt,
            publicJwk: keyInfo.publicJwk,
          },
          endpoints: LIVE_ENDPOINTS,
          fixtures: BROKEN_FIXTURES,
        },
        200,
        {},
        request.method,
      );
    }

    // SSRF-hardened discovery & WebCrypto auditor
    if (pathname === "/api/audit") {
      if (request.method === "OPTIONS") {
        return new Response(null, {
          status: 204,
          headers: {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "POST, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type",
            "Cache-Control": "no-cache",
            "X-Content-Type-Options": "nosniff",
          },
        });
      }
      if (request.method !== "POST") {
        return jsonResponse(
          { ok: false, error: "Method not allowed; send POST /api/audit with JSON {\"target\":\"...\"}" },
          405,
          { Allow: "POST" },
        );
      }
      const contentLen = request.headers.get("content-length");
      if (contentLen && Number(contentLen) > MAX_AUDIT_BODY_BYTES) {
        return jsonResponse(
          { ok: false, code: "PAYLOAD_TOO_LARGE", error: "Audit request body exceeds 4096 bytes." },
          413,
        );
      }
      const rawBytes = new Uint8Array(await request.arrayBuffer());
      if (rawBytes.byteLength > MAX_AUDIT_BODY_BYTES) {
        return jsonResponse(
          { ok: false, code: "PAYLOAD_TOO_LARGE", error: "Audit request body exceeds 4096 bytes." },
          413,
        );
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(new TextDecoder().decode(rawBytes));
      } catch {
        return jsonResponse(
          { ok: false, code: "INVALID_JSON", error: "Request body must be valid JSON." },
          400,
        );
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return jsonResponse(
          { ok: false, code: "INVALID_BODY", error: "Request body must be a JSON object." },
          400,
        );
      }
      const obj = parsed as { target?: unknown; url?: unknown };
      const rawTarget =
        typeof obj.target === "string"
          ? obj.target
          : typeof obj.url === "string"
            ? obj.url
            : "";

      const report = await runAudit(rawTarget, {
        selfOrigin: url.origin,
        selfHost: url.host,
        endpointCtx,
        fetchFn: runtimeOpts.fetchFn,
        timeoutMs: runtimeOpts.timeoutMs,
      });

      if (!report.ok) {
        return jsonResponse(report, 400);
      }
      return jsonResponse(report, 200);
    }

    // Live HTTP QUERY + GET skill filter endpoint
    if (pathname === "/api/skills/query") {
      return finalizeResponse(await handleSkillsQuery(request, url.origin));
    }

    // Live Streamable HTTP MCP JSON-RPC endpoint (referenced by /.well-known/mcp.json)
    if (pathname === "/api/mcp") {
      return finalizeResponse(await handleMcpRpc(request, url.origin));
    }

    // Intentionally broken local test fixtures
    if (pathname.startsWith("/fixtures/")) {
      const fixtureRes = await serveBrokenFixture(pathname, request, endpointCtx);
      if (fixtureRes) {
        return finalizeResponse(fixtureRes);
      }
      return jsonResponse(
        { ok: false, error: "Unknown fixture path", path: pathname },
        404,
        {},
        request.method,
      );
    }

    // 12 live non-stub discovery endpoints + /SKILL.md + /api/openapi.json
    const liveRes = await serveLiveDiscoveryEndpoint(pathname, request, endpointCtx);
    if (liveRes) {
      return finalizeResponse(liveRes);
    }

    // Unregistered /.well-known/* must return plain 404 (never HTML soft-404)
    if (pathname.startsWith("/.well-known/")) {
      return finalizeResponse(
        new Response("404: well-known endpoint not published on this host\n", {
          status: 404,
          headers: { "content-type": "text/plain; charset=utf-8" },
        }),
      );
    }

    if (pathname.startsWith("/api/")) {
      return jsonResponse(
        { ok: false, error: "Unknown API endpoint", path: pathname },
        404,
        {},
        request.method,
      );
    }

    // Static assets (styles.css, app.js, lib/*)
    const assetRes = await env.ASSETS.fetch(request);
    const headers = new Headers(assetRes.headers);
    headers.set("Cache-Control", "no-cache");
    applySecurityHeaders(headers, false);
    return new Response(request.method === "HEAD" ? null : assetRes.body, {
      status: assetRes.status,
      statusText: assetRes.statusText,
      headers,
    });
  } catch (err) {
    console.error(
      JSON.stringify({
        message: "unhandled worker error",
        error: err instanceof Error ? err.message : String(err),
      }),
    );
    return jsonResponse({ ok: false, error: "Internal server error" }, 500);
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    return await handleWorkerFetch(request, env);
  },
} satisfies ExportedHandler<Env>;
