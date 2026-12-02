/**
 * SSRF-hardened /.well-known/ discovery & WebCrypto verifier.
 *
 * Performs real WebCrypto verification of:
 *  1. RFC 9421 Ed25519 Signature + RFC 9530 Content-Digest against
 *     /.well-known/http-message-signatures-directory
 *  2. SKILL.md SHA-256 digest against /.well-known/agent-skills/index.json
 *  3. Content-Type / JSON schema validity / soft-404 HTML traps
 *  4. Redirect loops and private-IP redirect hops
 *  5. HTTP QUERY method support (/api/skills/query)
 */

import {
  computeJwkThumbprint,
  computeSha256Hex,
  type Rfc9421VerificationResult,
  verifyRfc9421Response,
} from "../public/lib/verify-crypto.js";
import {
  BROKEN_FIXTURES,
  type BrokenFixtureId,
  type EndpointContext,
  handleSkillsQuery,
  LIVE_ENDPOINTS,
  serveBrokenFixture,
  serveLiveDiscoveryEndpoint,
} from "./endpoints.ts";
import {
  validateExternalAuditUrl,
  validateRedirectTarget,
} from "./ssrf.ts";

export type ProbeOutcome = "pass" | "warn" | "fail" | "missing";

export interface EndpointAuditResult {
  id: string;
  label: string;
  path: string;
  url: string;
  standard: string;
  expectedMime: string;
  outcome: ProbeOutcome;
  httpStatus: number | null;
  contentType: string;
  durationMs: number;
  redirectChain: string[];
  faultCodes: string[];
  warnings: string[];
  summary: string;
  headers: Record<string, string>;
  preview: string;
  signatureVerification: Rfc9421VerificationResult | null;
}

export interface SkillDigestCheck {
  checked: boolean;
  ok: boolean;
  skillName: string | null;
  skillUrl: string | null;
  declaredDigest: string | null;
  computedDigest: string | null;
  httpStatus: number | null;
  reason: string;
}

export interface HttpQueryProbeResult {
  testedUrl: string;
  method: "QUERY";
  ok: boolean;
  outcome: ProbeOutcome;
  httpStatus: number | null;
  contentType: string;
  matchCount: number | null;
  durationMs: number;
  reason: string;
  preview: string;
}

export interface Rfc9421SummaryCheck {
  checked: boolean;
  ok: boolean;
  directoryKeyCount: number;
  primaryThumbprint: string | null;
  directorySelfVerify: Rfc9421VerificationResult | null;
  manifestChecks: Array<{
    endpointId: string;
    path: string;
    result: Rfc9421VerificationResult;
  }>;
  reason: string;
}

export interface AuditReport {
  ok: true;
  target: string;
  mode: "self" | "fixture" | "external";
  fixtureId: BrokenFixtureId | null;
  origin: string;
  checkedAt: string;
  overallStatus: "pass" | "warn" | "fail";
  detectedFaults: string[];
  summary: {
    totalEndpoints: number;
    pass: number;
    warn: number;
    fail: number;
    missing: number;
  };
  cryptoChecks: {
    rfc9421: Rfc9421SummaryCheck;
    skillDigest: SkillDigestCheck;
  };
  httpQueryProbe: HttpQueryProbeResult;
  endpoints: EndpointAuditResult[];
}

export interface AuditError {
  ok: false;
  code: string;
  error: string;
}

export interface AuditOptions {
  selfOrigin: string;
  selfHost: string;
  endpointCtx: EndpointContext;
  fetchFn?: typeof fetch;
  timeoutMs?: number;
}

const MAX_BODY_BYTES = 128 * 1024;
const MAX_REDIRECTS = 4;
const PREVIEW_LIMIT = 1400;
const USER_AGENT = "agent-well-known-audit-lab/1.0 (+https://aifoc.us/labs/)";

const FIXTURE_IDS = new Set<string>(BROKEN_FIXTURES.map((f) => f.id));

interface FetchedResponse {
  ok: true;
  finalUrl: URL;
  status: number;
  headers: Headers;
  bodyBytes: Uint8Array;
  bodyText: string;
  truncated: boolean;
  redirectChain: string[];
  durationMs: number;
}

interface FetchFailure {
  ok: false;
  errorCode: string;
  error: string;
  redirectChain: string[];
  durationMs: number;
}

function isHtmlPayload(contentType: string, bodyText: string): boolean {
  const ct = contentType.toLowerCase();
  if (ct.includes("text/html") || ct.includes("application/xhtml")) return true;
  const trimmed = bodyText.trimStart().slice(0, 64).toLowerCase();
  return (
    trimmed.startsWith("<!doctype html") ||
    trimmed.startsWith("<html") ||
    trimmed.startsWith("<head") ||
    trimmed.startsWith("<body")
  );
}

function parseJsonSafe(text: string): { ok: true; value: unknown } | { ok: false } {
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch {
    return { ok: false };
  }
}

async function readCappedBytes(
  res: Response,
  maxBytes: number,
): Promise<{ bytes: Uint8Array; truncated: boolean }> {
  if (!res.body) return { bytes: new Uint8Array(0), truncated: false };
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  try {
    while (total < maxBytes) {
      const { value, done } = await reader.read();
      if (done || !value) break;
      const remaining = maxBytes - total;
      if (value.byteLength <= remaining) {
        chunks.push(value);
        total += value.byteLength;
      } else {
        chunks.push(value.subarray(0, remaining));
        total += remaining;
        truncated = true;
        break;
      }
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { bytes: combined, truncated };
}

function serializeHeaders(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((value, key) => {
    out[key.toLowerCase()] = value;
  });
  return out;
}

async function dispatchInProcess(
  req: Request,
  ctx: EndpointContext,
): Promise<Response> {
  const url = new URL(req.url);
  if (url.pathname.startsWith("/fixtures/")) {
    const fixtureRes = await serveBrokenFixture(url.pathname, req, ctx);
    if (fixtureRes) return fixtureRes;
  }
  if (url.pathname === "/api/skills/query") {
    return await handleSkillsQuery(req, ctx.origin);
  }
  const liveRes = await serveLiveDiscoveryEndpoint(url.pathname, req, ctx);
  if (liveRes) return liveRes;
  return new Response("Not Found\n", {
    status: 404,
    headers: { "content-type": "text/plain; charset=utf-8" },
  });
}

async function safeFetchWithRedirects(opts: {
  initialUrl: URL;
  method?: string;
  body?: string;
  headers?: Record<string, string>;
  inProcess: boolean;
  localOrigin?: string;
  localPrefix?: string;
  endpointCtx: EndpointContext;
  fetchFn?: typeof fetch;
  timeoutMs: number;
}): Promise<FetchedResponse | FetchFailure> {
  const started = Date.now();
  const redirectChain: string[] = [];
  const visited = new Set<string>();
  let currentUrl = opts.initialUrl;
  let currentIsLocal = opts.inProcess;
  const method = opts.method ?? "GET";

  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    const canonical = currentUrl.toString();
    if (visited.has(canonical)) {
      return {
        ok: false,
        errorCode: "REDIRECT_LOOP",
        error: `Circular redirect loop detected at ${canonical}`,
        redirectChain,
        durationMs: Date.now() - started,
      };
    }
    visited.add(canonical);

    let res: Response;
    try {
      const reqHeaders: Record<string, string> = {
        "user-agent": USER_AGENT,
        accept: "*/*",
        ...(opts.headers ?? {}),
      };
      if (currentIsLocal) {
        const req = new Request(canonical, {
          method,
          headers: reqHeaders,
          body: method === "GET" || method === "HEAD" ? undefined : opts.body,
        });
        res = await dispatchInProcess(req, opts.endpointCtx);
      } else {
        const fetcher = opts.fetchFn ?? fetch;
        res = await fetcher(canonical, {
          method,
          redirect: "manual",
          headers: reqHeaders,
          body: method === "GET" || method === "HEAD" ? undefined : opts.body,
          signal: AbortSignal.timeout(opts.timeoutMs),
        });
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const isTimeout =
        msg.toLowerCase().includes("timeout") || msg.toLowerCase().includes("abort");
      return {
        ok: false,
        errorCode: isTimeout ? "TIMEOUT" : "FETCH_ERROR",
        error: isTimeout
          ? `Request timed out after ${opts.timeoutMs}ms`
          : `Network fetch failed: ${msg.slice(0, 140)}`,
        redirectChain,
        durationMs: Date.now() - started,
      };
    }

    if (res.status >= 300 && res.status < 400) {
      await res.body?.cancel().catch(() => {});
      const location = res.headers.get("location");
      if (!location) {
        return {
          ok: false,
          errorCode: "REDIRECT_MISSING_LOCATION",
          error: `HTTP ${res.status} redirect returned without Location header`,
          redirectChain,
          durationMs: Date.now() - started,
        };
      }
      redirectChain.push(`${res.status} -> ${location}`);
      if (hop >= MAX_REDIRECTS) {
        return {
          ok: false,
          errorCode: "REDIRECT_LOOP",
          error: `Exceeded maximum ${MAX_REDIRECTS} redirect hops`,
          redirectChain,
          durationMs: Date.now() - started,
        };
      }
      const nextCheck = validateRedirectTarget(
        canonical,
        location,
        opts.localOrigin,
        opts.localPrefix,
      );
      if (!nextCheck.ok) {
        return {
          ok: false,
          errorCode: nextCheck.code,
          error: nextCheck.error,
          redirectChain,
          durationMs: Date.now() - started,
        };
      }
      if (visited.has(nextCheck.nextUrl.toString())) {
        return {
          ok: false,
          errorCode: "REDIRECT_LOOP",
          error: `Circular redirect loop back to ${nextCheck.nextUrl.toString()}`,
          redirectChain,
          durationMs: Date.now() - started,
        };
      }
      currentUrl = nextCheck.nextUrl;
      currentIsLocal = nextCheck.isLocal;
      continue;
    }

    const { bytes, truncated } = await readCappedBytes(res, MAX_BODY_BYTES);
    const bodyText = new TextDecoder().decode(bytes);
    return {
      ok: true,
      finalUrl: currentUrl,
      status: res.status,
      headers: res.headers,
      bodyBytes: bytes,
      bodyText,
      truncated,
      redirectChain,
      durationMs: Date.now() - started,
    };
  }

  return {
    ok: false,
    errorCode: "REDIRECT_LOOP",
    error: `Exceeded maximum ${MAX_REDIRECTS} redirect hops`,
    redirectChain,
    durationMs: Date.now() - started,
  };
}

function validateEndpointBody(
  endpointId: string,
  contentType: string,
  bodyText: string,
  headers: Headers,
): { faultCodes: string[]; warnings: string[]; summary: string } {
  const faultCodes: string[] = [];
  const warnings: string[] = [];
  const ctLower = contentType.toLowerCase();

  const jsonEndpoints = new Set([
    "agent-card",
    "mcp-json",
    "oauth-protected-resource",
    "http-message-signatures-directory",
    "web-island",
    "ai-plugin",
    "agent-skills-index",
  ]);

  const isJsonEndpoint = jsonEndpoints.has(endpointId);

  // Soft-404 / HTML-for-JSON / HTML-for-discovery detection
  if (isHtmlPayload(contentType, bodyText)) {
    const trimmed = bodyText.trimStart();
    if (isJsonEndpoint && !trimmed.startsWith("{") && !trimmed.startsWith("[")) {
      faultCodes.push("SOFT_404_HTML");
      if (ctLower.includes("text/html")) {
        faultCodes.push("BAD_MIME");
      }
      return {
        faultCodes,
        warnings: [
          `Returned HTML (${contentType || "no content-type"}) instead of ${
            isJsonEndpoint ? "JSON" : "plain/markdown discovery data"
          } (soft-404 catch-all or error page).`,
        ],
        summary: "Failed: HTTP 200 returned HTML instead of discovery document",
      };
    }
    if (isJsonEndpoint && ctLower.includes("text/html")) {
      faultCodes.push("BAD_MIME");
      warnings.push(
        `Returned Content-Type "${contentType}" on a JSON discovery endpoint (expected JSON media type).`,
      );
    } else if (!isJsonEndpoint) {
      faultCodes.push("SOFT_404_HTML");
      return {
        faultCodes,
        warnings: [
          `Returned HTML (${contentType || "no content-type"}) with HTTP 200 on ${endpointId} (SPA soft-404 trap).`,
        ],
        summary: "Failed: HTTP 200 returned HTML soft-404 shell",
      };
    }
  }

  if (endpointId === "http-message-signatures-directory") {
    if (!ctLower.includes("application/http-message-signatures-directory+json")) {
      faultCodes.push("BAD_MIME");
      warnings.push(
        `Expected Content-Type "application/http-message-signatures-directory+json", received "${contentType || "(empty)"}".`,
      );
    }
  } else if (isJsonEndpoint) {
    if (!ctLower.includes("json")) {
      if (!faultCodes.includes("BAD_MIME")) faultCodes.push("BAD_MIME");
      warnings.push(
        `Expected a JSON Content-Type, received "${contentType || "(empty)"}".`,
      );
    }
  }

  if (isJsonEndpoint) {
    const parsed = parseJsonSafe(bodyText);
    if (!parsed.ok || typeof parsed.value !== "object" || parsed.value === null) {
      faultCodes.push("INVALID_JSON");
      return {
        faultCodes,
        warnings: [...warnings, "Response body is not valid JSON."],
        summary: "Failed: invalid JSON payload",
      };
    }
    const obj = parsed.value as Record<string, unknown>;

    if (endpointId === "agent-card") {
      if (typeof obj.name !== "string") {
        faultCodes.push("INVALID_SCHEMA");
        warnings.push("A2A agent-card.json missing required string field \"name\".");
      }
      if (!Array.isArray(obj.skills)) {
        faultCodes.push("INVALID_SCHEMA");
        warnings.push("A2A agent-card.json missing required array \"skills\".");
      }
      return {
        faultCodes,
        warnings,
        summary:
          typeof obj.name === "string"
            ? `A2A Agent Card: ${obj.name} (${Array.isArray(obj.skills) ? obj.skills.length : 0} skills)`
            : "A2A Agent Card",
      };
    }

    if (endpointId === "mcp-json") {
      if (typeof obj.name !== "string") {
        faultCodes.push("INVALID_SCHEMA");
        warnings.push("mcp.json missing string field \"name\".");
      }
      const remotes = Array.isArray(obj.remotes) ? obj.remotes : null;
      if (!remotes || remotes.length === 0) {
        warnings.push("mcp.json has no remotes[] transport entries.");
      }
      return {
        faultCodes,
        warnings,
        summary: remotes
          ? `MCP Server Card (${remotes.length} remote transport${remotes.length === 1 ? "" : "s"})`
          : "MCP Server Card",
      };
    }

    if (endpointId === "oauth-protected-resource") {
      if (typeof obj.resource !== "string") {
        faultCodes.push("INVALID_SCHEMA");
        warnings.push("RFC 9728 metadata missing string \"resource\" field.");
      }
      if (!Array.isArray(obj.authorization_servers)) {
        faultCodes.push("INVALID_SCHEMA");
        warnings.push("RFC 9728 metadata missing \"authorization_servers\" array.");
      }
      return {
        faultCodes,
        warnings,
        summary:
          typeof obj.resource === "string"
            ? `RFC 9728 resource: ${obj.resource}`
            : "RFC 9728 metadata",
      };
    }

    if (endpointId === "http-message-signatures-directory") {
      const keys = Array.isArray(obj.keys) ? obj.keys : null;
      if (!keys || keys.length === 0) {
        faultCodes.push("INVALID_SCHEMA");
        warnings.push("Signatures directory missing non-empty \"keys\" JWK array.");
      }
      return {
        faultCodes,
        warnings,
        summary: keys
          ? `Signatures directory (${keys.length} JWK${keys.length === 1 ? "" : "s"})`
          : "Signatures directory",
      };
    }

    if (endpointId === "web-island") {
      if (typeof obj.embedUrl !== "string") {
        faultCodes.push("INVALID_SCHEMA");
        warnings.push("web-island.json missing string \"embedUrl\" field.");
      }
      return {
        faultCodes,
        warnings,
        summary:
          typeof obj.embedUrl === "string"
            ? `Web Island embed: ${obj.embedUrl}`
            : "Web Island manifest",
      };
    }

    if (endpointId === "ai-plugin") {
      if (typeof obj.schema_version !== "string") {
        faultCodes.push("INVALID_SCHEMA");
        warnings.push("ai-plugin.json missing \"schema_version\".");
      }
      const api = obj.api as Record<string, unknown> | undefined;
      if (!api || typeof api.url !== "string") {
        faultCodes.push("INVALID_SCHEMA");
        warnings.push("ai-plugin.json missing \"api.url\".");
      }
      return {
        faultCodes,
        warnings,
        summary:
          typeof obj.name_for_model === "string"
            ? `AI Plugin: ${obj.name_for_model}`
            : "AI Plugin manifest",
      };
    }

    if (endpointId === "agent-skills-index") {
      const skills = Array.isArray(obj.skills) ? obj.skills : null;
      if (!skills || skills.length === 0) {
        faultCodes.push("INVALID_SCHEMA");
        warnings.push("agent-skills/index.json missing non-empty \"skills\" array.");
      }
      return {
        faultCodes,
        warnings,
        summary: skills
          ? `Agent Skills index (${skills.length} skill${skills.length === 1 ? "" : "s"})`
          : "Agent Skills index",
      };
    }
  }

  // Plain text & Markdown endpoints
  if (endpointId === "security-txt") {
    if (!/^Contact:/mi.test(bodyText)) {
      faultCodes.push("INVALID_SCHEMA");
      warnings.push("security.txt missing required Contact: directive (RFC 9116).");
    }
    if (!/^Expires:/mi.test(bodyText)) {
      warnings.push("security.txt missing required Expires: directive (RFC 9116).");
    }
    return {
      faultCodes,
      warnings,
      summary: "RFC 9116 security.txt",
    };
  }

  if (endpointId === "robots-txt") {
    if (!/^User-agent:/mi.test(bodyText)) {
      faultCodes.push("INVALID_SCHEMA");
      warnings.push("robots.txt missing User-agent: directive.");
    }
    return {
      faultCodes,
      warnings,
      summary: "RFC 9309 robots.txt",
    };
  }

  if (endpointId === "aipref") {
    const hasHeader = Boolean(headers.get("content-usage"));
    const hasBodyDirective = /content-usage\s*:/i.test(bodyText);
    if (!hasHeader && !hasBodyDirective) {
      warnings.push("aipref response missing Content-Usage header or directive.");
    }
    return {
      faultCodes,
      warnings,
      summary: hasHeader
        ? `IETF Content-Usage: ${headers.get("content-usage")}`
        : "IETF AI Preferences",
    };
  }

  if (endpointId === "agents-md" || endpointId === "llms-txt") {
    if (!bodyText.trim()) {
      faultCodes.push("EMPTY_BODY");
      warnings.push("Document body is empty.");
    }
    const firstHeading = bodyText.split(/\r?\n/).find((line) => line.startsWith("# "));
    return {
      faultCodes,
      warnings,
      summary: firstHeading ? firstHeading.replace(/^#\s+/, "") : `Markdown (${bodyText.length} bytes)`,
    };
  }

  return { faultCodes, warnings, summary: "OK" };
}

export async function runAudit(
  rawTarget: string,
  opts: AuditOptions,
): Promise<AuditReport | AuditError> {
  const trimmed = rawTarget.trim();
  if (!trimmed) {
    return {
      ok: false,
      code: "EMPTY_TARGET",
      error: "Provide a target: \"self\", \"fixture:<name>\", or a public https:// URL.",
    };
  }

  let mode: "self" | "fixture" | "external" = "external";
  let fixtureId: BrokenFixtureId | null = null;
  let targetOrigin = opts.selfOrigin;
  let basePrefix = "";

  if (trimmed === "self" || trimmed === opts.selfOrigin || trimmed === `${opts.selfOrigin}/`) {
    mode = "self";
    targetOrigin = opts.selfOrigin;
    basePrefix = "";
  } else if (trimmed.startsWith("fixture:")) {
    const id = trimmed.slice("fixture:".length).trim();
    if (!FIXTURE_IDS.has(id)) {
      return {
        ok: false,
        code: "UNKNOWN_FIXTURE",
        error: `Unknown fixture "${id}". Valid fixtures: ${Array.from(FIXTURE_IDS).join(", ")}.`,
      };
    }
    mode = "fixture";
    fixtureId = id as BrokenFixtureId;
    targetOrigin = opts.selfOrigin;
    basePrefix = `/fixtures/${fixtureId}`;
  } else if (trimmed.startsWith(`${opts.selfOrigin}/fixtures/`)) {
    const rel = trimmed.slice(`${opts.selfOrigin}/fixtures/`.length).split("/")[0];
    if (!FIXTURE_IDS.has(rel)) {
      return {
        ok: false,
        code: "UNKNOWN_FIXTURE",
        error: `Unknown fixture "${rel}".`,
      };
    }
    mode = "fixture";
    fixtureId = rel as BrokenFixtureId;
    targetOrigin = opts.selfOrigin;
    basePrefix = `/fixtures/${fixtureId}`;
  } else {
    const validated = validateExternalAuditUrl(trimmed);
    if (!validated.ok) {
      return {
        ok: false,
        code: validated.code,
        error: validated.error,
      };
    }
    if (validated.hostname === opts.selfHost.toLowerCase()) {
      mode = "self";
      targetOrigin = opts.selfOrigin;
      basePrefix = "";
    } else {
      mode = "external";
      targetOrigin = validated.origin;
      basePrefix = "";
    }
  }

  const inProcess = mode === "self" || mode === "fixture";
  const timeoutMs = opts.timeoutMs ?? 4000;

  // 1. Fetch all 12 discovery endpoints in parallel
  const rawResults = await Promise.all(
    LIVE_ENDPOINTS.map(async (ep) => {
      const fullPath = `${basePrefix}${ep.path}`;
      const initialUrl = new URL(fullPath, targetOrigin);
      const fetched = await safeFetchWithRedirects({
        initialUrl,
        inProcess,
        localOrigin: inProcess ? opts.selfOrigin : undefined,
        localPrefix: mode === "fixture" ? basePrefix : inProcess ? "/" : undefined,
        endpointCtx: opts.endpointCtx,
        fetchFn: opts.fetchFn,
        timeoutMs,
      });
      return { ep, fullPath, initialUrl, fetched };
    }),
  );

  // Build initial endpoint results
  const endpoints: EndpointAuditResult[] = rawResults.map(({ ep, fullPath, initialUrl, fetched }) => {
    if (!fetched.ok) {
      const isHardFault =
        fetched.errorCode === "REDIRECT_LOOP" ||
        fetched.errorCode === "SSRF_REDIRECT_BLOCKED";
      return {
        id: ep.id,
        label: ep.label,
        path: fullPath,
        url: initialUrl.toString(),
        standard: ep.standard,
        expectedMime: ep.expectedMime,
        outcome: isHardFault ? "fail" : "missing",
        httpStatus: null,
        contentType: "",
        durationMs: fetched.durationMs,
        redirectChain: fetched.redirectChain,
        faultCodes: [fetched.errorCode],
        warnings: [fetched.error],
        summary: fetched.error,
        headers: {},
        preview: "",
        signatureVerification: null,
      };
    }

    const ct = fetched.headers.get("content-type") ?? "";
    const headersObj = serializeHeaders(fetched.headers);
    const preview =
      fetched.bodyText.length > PREVIEW_LIMIT
        ? `${fetched.bodyText.slice(0, PREVIEW_LIMIT)}\n...`
        : fetched.bodyText;

    if (fetched.status === 404 || fetched.status === 410) {
      return {
        id: ep.id,
        label: ep.label,
        path: fullPath,
        url: fetched.finalUrl.toString(),
        standard: ep.standard,
        expectedMime: ep.expectedMime,
        outcome: "missing",
        httpStatus: fetched.status,
        contentType: ct,
        durationMs: fetched.durationMs,
        redirectChain: fetched.redirectChain,
        faultCodes: [],
        warnings: [],
        summary: `HTTP ${fetched.status} Not Found`,
        headers: headersObj,
        preview: "",
        signatureVerification: null,
      };
    }

    if (fetched.status >= 400) {
      return {
        id: ep.id,
        label: ep.label,
        path: fullPath,
        url: fetched.finalUrl.toString(),
        standard: ep.standard,
        expectedMime: ep.expectedMime,
        outcome: "warn",
        httpStatus: fetched.status,
        contentType: ct,
        durationMs: fetched.durationMs,
        redirectChain: fetched.redirectChain,
        faultCodes: [`HTTP_${fetched.status}`],
        warnings: [`Returned HTTP ${fetched.status}.`],
        summary: `HTTP ${fetched.status}`,
        headers: headersObj,
        preview,
        signatureVerification: null,
      };
    }

    const validation = validateEndpointBody(ep.id, ct, fetched.bodyText, fetched.headers);
    const outcome: ProbeOutcome =
      validation.faultCodes.length > 0
        ? "fail"
        : validation.warnings.length > 0
          ? "warn"
          : "pass";

    return {
      id: ep.id,
      label: ep.label,
      path: fullPath,
      url: fetched.finalUrl.toString(),
      standard: ep.standard,
      expectedMime: ep.expectedMime,
      outcome,
      httpStatus: fetched.status,
      contentType: ct,
      durationMs: fetched.durationMs,
      redirectChain: fetched.redirectChain,
      faultCodes: validation.faultCodes,
      warnings: validation.warnings,
      summary: validation.summary,
      headers: headersObj,
      preview,
      signatureVerification: null,
    };
  });

  // Index raw fetched responses by endpoint id for WebCrypto checks
  const fetchedById = new Map(rawResults.map((r) => [r.ep.id, r]));
  const resultById = new Map(endpoints.map((r) => [r.id, r]));

  // 2. Real WebCrypto RFC 9421 Ed25519 verification against /.well-known/http-message-signatures-directory
  const dirEntry = fetchedById.get("http-message-signatures-directory");
  const dirResult = resultById.get("http-message-signatures-directory");
  let directoryKeys: JsonWebKey[] = [];
  let primaryThumbprint: string | null = null;

  if (dirEntry?.fetched.ok && dirEntry.fetched.status === 200) {
    const parsedDir = parseJsonSafe(dirEntry.fetched.bodyText);
    if (
      parsedDir.ok &&
      parsedDir.value &&
      typeof parsedDir.value === "object" &&
      Array.isArray((parsedDir.value as { keys?: unknown }).keys)
    ) {
      directoryKeys = (parsedDir.value as { keys: JsonWebKey[] }).keys;
      for (const k of directoryKeys) {
        if (k && k.kty === "OKP" && k.crv === "Ed25519") {
          try {
            primaryThumbprint = await computeJwkThumbprint(k);
            break;
          } catch {
            // continue
          }
        }
      }
    }
  }

  let rfc9421Check: Rfc9421SummaryCheck = {
    checked: false,
    ok: false,
    directoryKeyCount: directoryKeys.length,
    primaryThumbprint,
    directorySelfVerify: null,
    manifestChecks: [],
    reason: "No /.well-known/http-message-signatures-directory JWK Set found on target.",
  };

  if (dirEntry?.fetched.ok && dirEntry.fetched.status === 200 && directoryKeys.length > 0) {
    const authority = dirEntry.fetched.finalUrl.host;
    const dirVerify = await verifyRfc9421Response({
      authority,
      path: dirEntry.fetched.finalUrl.pathname,
      headers: dirEntry.fetched.headers,
      bodyBytes: dirEntry.fetched.bodyBytes,
      directoryKeys,
    });
    if (dirResult) {
      dirResult.signatureVerification = dirVerify;
      if (!dirVerify.ok) {
        if (!dirResult.faultCodes.includes("BAD_SIGNATURE")) {
          dirResult.faultCodes.push("BAD_SIGNATURE");
        }
        dirResult.warnings.push(`RFC 9421 verification failed: ${dirVerify.reason}`);
        dirResult.outcome = "fail";
      }
    }

    const manifestChecks: Rfc9421SummaryCheck["manifestChecks"] = [];
    for (const signedId of ["agent-card", "agent-skills-index", "mcp-json"]) {
      const entry = fetchedById.get(signedId);
      const resRow = resultById.get(signedId);
      if (!entry?.fetched.ok || entry.fetched.status !== 200) continue;
      if (!entry.fetched.headers.get("signature") && !entry.fetched.headers.get("signature-input")) {
        continue;
      }
      const verifyRes = await verifyRfc9421Response({
        authority: entry.fetched.finalUrl.host,
        path: entry.fetched.finalUrl.pathname,
        headers: entry.fetched.headers,
        bodyBytes: entry.fetched.bodyBytes,
        directoryKeys,
      });
      manifestChecks.push({
        endpointId: signedId,
        path: entry.fetched.finalUrl.pathname,
        result: verifyRes,
      });
      if (resRow) {
        resRow.signatureVerification = verifyRes;
        if (!verifyRes.ok) {
          if (!resRow.faultCodes.includes("BAD_SIGNATURE")) {
            resRow.faultCodes.push("BAD_SIGNATURE");
          }
          resRow.warnings.push(`RFC 9421 verification failed: ${verifyRes.reason}`);
          resRow.outcome = "fail";
        }
      }
    }

    const allOk = dirVerify.ok && manifestChecks.every((m) => m.result.ok);
    rfc9421Check = {
      checked: true,
      ok: allOk,
      directoryKeyCount: directoryKeys.length,
      primaryThumbprint,
      directorySelfVerify: dirVerify,
      manifestChecks,
      reason: allOk
        ? `Verified Ed25519 directory self-signature and ${manifestChecks.length} signed manifest(s) via WebCrypto.`
        : `RFC 9421 Ed25519 verification failed (${!dirVerify.ok ? dirVerify.reason : manifestChecks.find((m) => !m.result.ok)?.result.reason ?? "invalid signature"}).`,
    };
  }

  // 3. Real WebCrypto SKILL.md SHA-256 Digest Verification
  let skillDigestCheck: SkillDigestCheck = {
    checked: false,
    ok: false,
    skillName: null,
    skillUrl: null,
    declaredDigest: null,
    computedDigest: null,
    httpStatus: null,
    reason: "No /.well-known/agent-skills/index.json manifest with skill digest found.",
  };

  const skillsEntry = fetchedById.get("agent-skills-index");
  const skillsResult = resultById.get("agent-skills-index");
  if (skillsEntry?.fetched.ok && skillsEntry.fetched.status === 200) {
    const parsedSkills = parseJsonSafe(skillsEntry.fetched.bodyText);
    if (
      parsedSkills.ok &&
      parsedSkills.value &&
      typeof parsedSkills.value === "object" &&
      Array.isArray((parsedSkills.value as { skills?: unknown }).skills)
    ) {
      const firstSkill = (parsedSkills.value as { skills: Array<Record<string, unknown>> })
        .skills[0];
      if (
        firstSkill &&
        typeof firstSkill.url === "string" &&
        typeof firstSkill.digest === "string"
      ) {
        const skillName = typeof firstSkill.name === "string" ? firstSkill.name : "skill";
        const declaredDigest = firstSkill.digest.trim().toLowerCase();
        const urlCheck = validateRedirectTarget(
          skillsEntry.fetched.finalUrl.toString(),
          firstSkill.url,
          inProcess ? opts.selfOrigin : undefined,
          mode === "fixture" ? basePrefix : inProcess ? "/" : undefined,
        );
        if (!urlCheck.ok) {
          skillDigestCheck = {
            checked: true,
            ok: false,
            skillName,
            skillUrl: firstSkill.url,
            declaredDigest,
            computedDigest: null,
            httpStatus: null,
            reason: `Skill URL blocked by SSRF guard: ${urlCheck.error}`,
          };
          if (skillsResult) {
            skillsResult.faultCodes.push("SSRF_SKILL_URL_BLOCKED");
            skillsResult.warnings.push(skillDigestCheck.reason);
            skillsResult.outcome = "fail";
          }
        } else {
          const skillFetch = await safeFetchWithRedirects({
            initialUrl: urlCheck.nextUrl,
            inProcess: urlCheck.isLocal,
            localOrigin: inProcess ? opts.selfOrigin : undefined,
            localPrefix: mode === "fixture" ? basePrefix : inProcess ? "/" : undefined,
            endpointCtx: opts.endpointCtx,
            fetchFn: opts.fetchFn,
            timeoutMs,
          });
          if (!skillFetch.ok) {
            skillDigestCheck = {
              checked: true,
              ok: false,
              skillName,
              skillUrl: urlCheck.nextUrl.toString(),
              declaredDigest,
              computedDigest: null,
              httpStatus: null,
              reason: `Failed to fetch SKILL.md: ${skillFetch.error}`,
            };
            if (skillsResult) {
              skillsResult.faultCodes.push("BAD_SKILL_DIGEST");
              skillsResult.warnings.push(skillDigestCheck.reason);
              skillsResult.outcome = "fail";
            }
          } else if (
            skillFetch.status !== 200 ||
            isHtmlPayload(skillFetch.headers.get("content-type") ?? "", skillFetch.bodyText)
          ) {
            skillDigestCheck = {
              checked: true,
              ok: false,
              skillName,
              skillUrl: skillFetch.finalUrl.toString(),
              declaredDigest,
              computedDigest: null,
              httpStatus: skillFetch.status,
              reason: `SKILL.md fetch returned HTTP ${skillFetch.status} (${skillFetch.headers.get("content-type") ?? "unknown"}) instead of Markdown.`,
            };
            if (skillsResult) {
              skillsResult.faultCodes.push("BAD_SKILL_DIGEST");
              skillsResult.warnings.push(skillDigestCheck.reason);
              skillsResult.outcome = "fail";
            }
          } else {
            const computedDigest = (await computeSha256Hex(skillFetch.bodyBytes)).toLowerCase();
            const match = computedDigest === declaredDigest;
            skillDigestCheck = {
              checked: true,
              ok: match,
              skillName,
              skillUrl: skillFetch.finalUrl.toString(),
              declaredDigest,
              computedDigest,
              httpStatus: skillFetch.status,
              reason: match
                ? `Verified exact WebCrypto SHA-256 digest of ${skillName} SKILL.md.`
                : `SHA-256 mismatch: index.json declared ${declaredDigest}, computed ${computedDigest}.`,
            };
            if (!match && skillsResult) {
              skillsResult.faultCodes.push("BAD_SKILL_DIGEST");
              skillsResult.warnings.push(skillDigestCheck.reason);
              skillsResult.outcome = "fail";
            }
          }
        }
      }
    }
  }

  // 4. HTTP QUERY Method Support Probe
  const queryPath = `${basePrefix}/api/skills/query`;
  const queryUrl = new URL(queryPath, targetOrigin);
  let queryFetch = await safeFetchWithRedirects({
    initialUrl: queryUrl,
    method: "QUERY",
    headers: {
      "content-type": "application/json",
      accept: "application/json",
    },
    body: JSON.stringify({ q: "audit" }),
    inProcess,
    localOrigin: inProcess ? opts.selfOrigin : undefined,
    localPrefix: mode === "fixture" ? basePrefix : inProcess ? "/" : undefined,
    endpointCtx: opts.endpointCtx,
    fetchFn: opts.fetchFn,
    timeoutMs,
  });

  // For external origins without /api/skills/query, also try /.well-known/search with HTTP QUERY
  let testedQueryUrl = queryUrl.toString();
  if (mode === "external" && (!queryFetch.ok || queryFetch.status === 404)) {
    const fallbackUrl = new URL("/.well-known/search", targetOrigin);
    const fallbackFetch = await safeFetchWithRedirects({
      initialUrl: fallbackUrl,
      method: "QUERY",
      headers: {
        "content-type": "application/json",
        accept: "application/json",
      },
      body: JSON.stringify({ query: "well-known" }),
      inProcess: false,
      endpointCtx: opts.endpointCtx,
      fetchFn: opts.fetchFn,
      timeoutMs,
    });
    if (fallbackFetch.ok && fallbackFetch.status === 200) {
      queryFetch = fallbackFetch;
      testedQueryUrl = fallbackUrl.toString();
    }
  }

  let httpQueryProbe: HttpQueryProbeResult;
  if (!queryFetch.ok) {
    httpQueryProbe = {
      testedUrl: testedQueryUrl,
      method: "QUERY",
      ok: false,
      outcome: "missing",
      httpStatus: null,
      contentType: "",
      matchCount: null,
      durationMs: queryFetch.durationMs,
      reason: `HTTP QUERY probe failed: ${queryFetch.error}`,
      preview: "",
    };
  } else {
    const qCt = queryFetch.headers.get("content-type") ?? "";
    const qPreview =
      queryFetch.bodyText.length > PREVIEW_LIMIT
        ? `${queryFetch.bodyText.slice(0, PREVIEW_LIMIT)}\n...`
        : queryFetch.bodyText;
    if (queryFetch.status === 200 && isHtmlPayload(qCt, queryFetch.bodyText)) {
      httpQueryProbe = {
        testedUrl: testedQueryUrl,
        method: "QUERY",
        ok: false,
        outcome: "fail",
        httpStatus: queryFetch.status,
        contentType: qCt,
        matchCount: null,
        durationMs: queryFetch.durationMs,
        reason: "HTTP QUERY returned HTML soft-404 instead of structured JSON.",
        preview: qPreview,
      };
    } else if (queryFetch.status === 200 && qCt.toLowerCase().includes("json")) {
      const parsedQ = parseJsonSafe(queryFetch.bodyText);
      let matchCount: number | null = null;
      if (parsedQ.ok && parsedQ.value && typeof parsedQ.value === "object") {
        const obj = parsedQ.value as { skills?: unknown[]; results?: unknown[]; total?: unknown };
        if (Array.isArray(obj.skills)) matchCount = obj.skills.length;
        else if (Array.isArray(obj.results)) matchCount = obj.results.length;
        else if (typeof obj.total === "number") matchCount = obj.total;
      }
      httpQueryProbe = {
        testedUrl: testedQueryUrl,
        method: "QUERY",
        ok: true,
        outcome: "pass",
        httpStatus: 200,
        contentType: qCt,
        matchCount,
        durationMs: queryFetch.durationMs,
        reason: `HTTP QUERY accepted (HTTP 200 JSON${matchCount !== null ? `, ${matchCount} matching record${matchCount === 1 ? "" : "s"}` : ""}).`,
        preview: qPreview,
      };
    } else {
      httpQueryProbe = {
        testedUrl: testedQueryUrl,
        method: "QUERY",
        ok: false,
        outcome: queryFetch.status === 404 || queryFetch.status === 405 || queryFetch.status === 501 ? "missing" : "warn",
        httpStatus: queryFetch.status,
        contentType: qCt,
        matchCount: null,
        durationMs: queryFetch.durationMs,
        reason: `HTTP QUERY not supported on target (HTTP ${queryFetch.status}).`,
        preview: qPreview,
      };
    }
  }

  // Aggregate summary & detected faults
  const passCount = endpoints.filter((e) => e.outcome === "pass").length;
  const warnCount = endpoints.filter((e) => e.outcome === "warn").length;
  const failCount = endpoints.filter((e) => e.outcome === "fail").length;
  const missingCount = endpoints.filter((e) => e.outcome === "missing").length;

  const detectedFaultSet = new Set<string>();
  for (const ep of endpoints) {
    for (const code of ep.faultCodes) detectedFaultSet.add(code);
  }
  if (rfc9421Check.checked && !rfc9421Check.ok) detectedFaultSet.add("BAD_SIGNATURE");
  if (skillDigestCheck.checked && !skillDigestCheck.ok) detectedFaultSet.add("BAD_SKILL_DIGEST");
  if (httpQueryProbe.outcome === "fail") detectedFaultSet.add("HTTP_QUERY_SOFT_404");

  const overallStatus: "pass" | "warn" | "fail" =
    failCount > 0 || detectedFaultSet.size > 0
      ? "fail"
      : warnCount > 0 || (mode === "self" && (!rfc9421Check.ok || !skillDigestCheck.ok || !httpQueryProbe.ok))
        ? "warn"
        : "pass";

  return {
    ok: true,
    target: trimmed,
    mode,
    fixtureId,
    origin: targetOrigin,
    checkedAt: new Date().toISOString(),
    overallStatus,
    detectedFaults: Array.from(detectedFaultSet),
    summary: {
      totalEndpoints: endpoints.length,
      pass: passCount,
      warn: warnCount,
      fail: failCount,
      missing: missingCount,
    },
    cryptoChecks: {
      rfc9421: rfc9421Check,
      skillDigest: skillDigestCheck,
    },
    httpQueryProbe,
    endpoints,
  };
}
