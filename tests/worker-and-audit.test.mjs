import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  computeSha256Hex,
  verifyRfc9421Response,
} from "../public/lib/verify-crypto.js";
import {
  handleWorkerFetch,
  WellKnownKeyStore,
} from "../src/worker.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const ORIGIN = "https://agent-well-known-audit-lab.kinlan-test.workers.dev";

/**
 * In-memory SQLite DurableObjectStorage mock preserving rows across DO restarts.
 */
function createSharedSqliteStorage() {
  let row = null;
  return {
    sql: {
      exec(query, ...params) {
        const normalized = query.trim().toUpperCase();
        if (normalized.startsWith("CREATE TABLE")) {
          return { toArray: () => [] };
        }
        if (normalized.startsWith("SELECT")) {
          return { toArray: () => (row ? [{ ...row }] : []) };
        }
        if (normalized.startsWith("INSERT")) {
          if (!row) {
            row = {
              kid: params[0],
              private_jwk: params[1],
              public_jwk: params[2],
              created_at: params[3],
            };
          }
          return { toArray: () => [] };
        }
        return { toArray: () => [] };
      },
    },
  };
}

function createMockEnv(sharedStorage = createSharedSqliteStorage()) {
  let keyStoreInstance = new WellKnownKeyStore({ storage: sharedStorage }, {});

  const env = {
    WELL_KNOWN_KEY_STORE: {
      idFromName(name) {
        return name;
      },
      get() {
        return {
          fetch(req) {
            return keyStoreInstance.fetch(req);
          },
        };
      },
    },
    ASSETS: {
      async fetch(request) {
        const url = new URL(request.url);
        if (url.pathname === "/index.html") {
          const html = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
          return new Response(html, {
            status: 200,
            headers: {
              "Content-Type": "text/html; charset=utf-8",
              "X-Frame-Options": "DENY",
            },
          });
        }
        if (url.pathname === "/styles.css") {
          return new Response("body {}", {
            status: 200,
            headers: { "Content-Type": "text/css; charset=utf-8" },
          });
        }
        if (url.pathname.endsWith(".js")) {
          return new Response("export {};", {
            status: 200,
            headers: { "Content-Type": "application/javascript; charset=utf-8" },
          });
        }
        return new Response("Not Found", { status: 404 });
      },
    },
    _simulateIsolateRestart() {
      keyStoreInstance = new WellKnownKeyStore({ storage: sharedStorage }, {});
    },
  };
  return env;
}

describe("Durable Object WellKnownKeyStore persistence", () => {
  it("persists the Ed25519 keypair in SQLite across isolate restarts and verifies cross-isolate signatures", async () => {
    const sharedStorage = createSharedSqliteStorage();
    const do1 = new WellKnownKeyStore({ storage: sharedStorage }, {});
    const res1 = await do1.fetch(new Request("https://key-store.internal/internal/public-jwk"));
    assert.equal(res1.status, 200);
    const key1 = await res1.json();
    assert.equal(key1.persisted, true);
    assert.equal(key1.publicJwk.kty, "OKP");
    assert.equal(key1.publicJwk.crv, "Ed25519");

    // Sign a payload in isolate #1
    const signRes = await do1.fetch(
      new Request("https://key-store.internal/internal/sign", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ payload: "cross-isolate-proof" }),
      }),
    );
    const signed1 = await signRes.json();

    // Instantiate brand-new Durable Object (cold memory, shared SQLite)
    const do2 = new WellKnownKeyStore({ storage: sharedStorage }, {});
    const res2 = await do2.fetch(new Request("https://key-store.internal/internal/public-jwk"));
    const key2 = await res2.json();

    assert.equal(key2.kid, key1.kid);
    assert.equal(key2.thumbprint, key1.thumbprint);
    assert.equal(key2.publicJwk.x, key1.publicJwk.x);
    assert.equal(signed1.kid, key2.kid);

    // Verify signature produced by do1 using public key returned by do2
    const pubKey = await crypto.subtle.importKey(
      "jwk",
      { kty: "OKP", crv: "Ed25519", x: key2.publicJwk.x },
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    const sigBytes = Uint8Array.from(atob(signed1.signatureB64), (c) => c.charCodeAt(0));
    const valid = await crypto.subtle.verify(
      { name: "Ed25519" },
      pubKey,
      sigBytes,
      new TextEncoder().encode("cross-isolate-proof"),
    );
    assert.equal(valid, true);
  });
});

describe("12 live non-stub endpoints & HTTP QUERY", () => {
  it("serves all 12 live endpoints + /SKILL.md + /api/openapi.json + /api/mcp with zero /demo/ stubs", async () => {
    const env = createMockEnv();
    const expectedEndpoints = [
      ["/agents.md", "text/markdown"],
      ["/llms.txt", "text/markdown"],
      ["/.well-known/agent-card.json", "application/json"],
      ["/.well-known/mcp.json", "application/json"],
      ["/.well-known/oauth-protected-resource", "application/json"],
      [
        "/.well-known/http-message-signatures-directory",
        "application/http-message-signatures-directory+json",
      ],
      ["/.well-known/web-island.json", "application/json"],
      ["/.well-known/ai-plugin.json", "application/json"],
      ["/robots.txt", "text/plain"],
      ["/.well-known/security.txt", "text/plain"],
      ["/.well-known/agent-skills/index.json", "application/json"],
      ["/SKILL.md", "text/markdown"],
      ["/.well-known/aipref", "text/plain"],
      ["/api/openapi.json", "application/json"],
    ];

    for (const [epPath, mimePrefix] of expectedEndpoints) {
      const res = await handleWorkerFetch(new Request(`${ORIGIN}${epPath}`), env);
      assert.equal(res.status, 200, `Expected 200 on ${epPath}`);
      const ct = res.headers.get("content-type") || "";
      assert.ok(ct.includes(mimePrefix), `Expected ${mimePrefix} on ${epPath}, got ${ct}`);
      assert.equal(res.headers.get("cache-control"), "no-cache");
      assert.equal(res.headers.get("x-content-type-options"), "nosniff");
      assert.equal(res.headers.get("x-frame-options"), null);
      const body = await res.text();
      assert.equal(body.includes("/demo/"), false, `${epPath} must not contain /demo/ stubs`);
    }

    // Verify exact SKILL.md SHA-256 digest match
    const idxRes = await handleWorkerFetch(
      new Request(`${ORIGIN}/.well-known/agent-skills/index.json`),
      env,
    );
    const idxJson = await idxRes.json();
    const skillRes = await handleWorkerFetch(new Request(`${ORIGIN}/SKILL.md`), env);
    const skillBytes = new Uint8Array(await skillRes.arrayBuffer());
    const computed = await computeSha256Hex(skillBytes);
    assert.equal(idxJson.skills[0].digest, computed);

    // Verify live /api/mcp JSON-RPC referenced by /.well-known/mcp.json
    const mcpRes = await handleWorkerFetch(
      new Request(`${ORIGIN}/api/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      }),
      env,
    );
    assert.equal(mcpRes.status, 200);
    const mcpJson = await mcpRes.json();
    assert.ok(Array.isArray(mcpJson.result.tools));
    assert.ok(mcpJson.result.tools.length >= 2);
  });

  it("handles HTTP QUERY on /api/skills/query with JSON & Markdown negotiation and returns 405 on DELETE", async () => {
    const env = createMockEnv();
    const qRes = await handleWorkerFetch(
      new Request(`${ORIGIN}/api/skills/query`, {
        method: "QUERY",
        headers: {
          "content-type": "application/json",
          accept: "application/json",
        },
        body: JSON.stringify({ q: "ed25519" }),
      }),
      env,
    );
    assert.equal(qRes.status, 200);
    const qData = await qRes.json();
    assert.equal(qData.ok, true);
    assert.equal(qData.method, "QUERY");
    assert.ok(qData.skills.length >= 1);

    const mdRes = await handleWorkerFetch(
      new Request(`${ORIGIN}/api/skills/query`, {
        method: "QUERY",
        headers: {
          "content-type": "application/json",
          accept: "text/markdown",
        },
        body: JSON.stringify({ tag: "aipref" }),
      }),
      env,
    );
    assert.equal(mdRes.status, 200);
    assert.match(mdRes.headers.get("content-type") || "", /text\/markdown/);
    assert.match(await mdRes.text(), /aipref-usage-policy/);

    const delRes = await handleWorkerFetch(
      new Request(`${ORIGIN}/api/skills/query`, { method: "DELETE" }),
      env,
    );
    assert.equal(delRes.status, 405);
    assert.match(delRes.headers.get("allow") || "", /QUERY/);
  });

  it("verifies signed responses across a simulated Worker isolate restart", async () => {
    const env = createMockEnv();
    const dirRes = await handleWorkerFetch(
      new Request(`${ORIGIN}/.well-known/http-message-signatures-directory`),
      env,
    );
    const dirJson = await dirRes.json();

    // Restart Worker DO in-memory instance (reloading from SQLite)
    env._simulateIsolateRestart();

    const cardRes = await handleWorkerFetch(
      new Request(`${ORIGIN}/.well-known/agent-card.json`),
      env,
    );
    const cardBytes = new Uint8Array(await cardRes.arrayBuffer());
    const verify = await verifyRfc9421Response({
      authority: new URL(ORIGIN).host,
      path: "/.well-known/agent-card.json",
      headers: cardRes.headers,
      bodyBytes: cardBytes,
      directoryKeys: dirJson.keys,
    });
    assert.equal(verify.ok, true, `Expected cross-isolate WebCrypto verify pass: ${verify.reason}`);
    assert.equal(verify.contentDigestOk, true);
    assert.equal(verify.signatureOk, true);
  });
});

describe("SSRF-hardened auditor (POST /api/audit)", () => {
  it("passes all 12 endpoints, RFC 9421 Ed25519, SKILL.md SHA-256, and HTTP QUERY on live self target", async () => {
    const env = createMockEnv();
    const res = await handleWorkerFetch(
      new Request(`${ORIGIN}/api/audit`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ target: "self" }),
      }),
      env,
    );
    assert.equal(res.status, 200);
    const report = await res.json();
    assert.equal(report.ok, true);
    assert.equal(report.mode, "self");
    assert.equal(report.overallStatus, "pass");
    assert.equal(report.summary.totalEndpoints, 12);
    assert.equal(report.summary.pass, 12);
    assert.equal(report.summary.fail, 0);
    assert.deepEqual(report.detectedFaults, []);
    assert.equal(report.cryptoChecks.rfc9421.checked, true);
    assert.equal(report.cryptoChecks.rfc9421.ok, true);
    assert.equal(report.cryptoChecks.rfc9421.directorySelfVerify.ok, true);
    assert.equal(report.cryptoChecks.skillDigest.checked, true);
    assert.equal(report.cryptoChecks.skillDigest.ok, true);
    assert.equal(
      report.cryptoChecks.skillDigest.declaredDigest,
      report.cryptoChecks.skillDigest.computedDigest,
    );
    assert.equal(report.httpQueryProbe.ok, true);
  });

  it("catches all 5 intentionally broken fixtures with exact fault codes", async () => {
    const env = createMockEnv();

    // 1. soft-404
    const softRes = await handleWorkerFetch(
      new Request(`${ORIGIN}/api/audit`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ target: "fixture:soft-404" }),
      }),
      env,
    );
    const soft = await softRes.json();
    assert.equal(soft.overallStatus, "fail");
    assert.ok(soft.detectedFaults.includes("SOFT_404_HTML"));
    assert.equal(soft.httpQueryProbe.outcome, "fail");

    // 2. bad-digest
    const digRes = await handleWorkerFetch(
      new Request(`${ORIGIN}/api/audit`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ target: "fixture:bad-digest" }),
      }),
      env,
    );
    const dig = await digRes.json();
    assert.equal(dig.overallStatus, "fail");
    assert.equal(dig.cryptoChecks.skillDigest.checked, true);
    assert.equal(dig.cryptoChecks.skillDigest.ok, false);
    assert.notEqual(
      dig.cryptoChecks.skillDigest.declaredDigest,
      dig.cryptoChecks.skillDigest.computedDigest,
    );
    assert.ok(dig.detectedFaults.includes("BAD_SKILL_DIGEST"));

    // 3. bad-sig
    const sigRes = await handleWorkerFetch(
      new Request(`${ORIGIN}/api/audit`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ target: "fixture:bad-sig" }),
      }),
      env,
    );
    const sig = await sigRes.json();
    assert.equal(sig.overallStatus, "fail");
    assert.equal(sig.cryptoChecks.rfc9421.checked, true);
    assert.equal(sig.cryptoChecks.rfc9421.ok, false);
    assert.equal(sig.cryptoChecks.rfc9421.directorySelfVerify.signatureOk, false);
    assert.ok(sig.detectedFaults.includes("BAD_SIGNATURE"));

    // 4. bad-mime
    const mimeRes = await handleWorkerFetch(
      new Request(`${ORIGIN}/api/audit`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ target: "fixture:bad-mime" }),
      }),
      env,
    );
    const mime = await mimeRes.json();
    assert.equal(mime.overallStatus, "fail");
    assert.ok(mime.detectedFaults.includes("BAD_MIME"));
    const mcpRow = mime.endpoints.find((e) => e.id === "mcp-json");
    assert.equal(mcpRow.outcome, "fail");
    assert.ok(mcpRow.faultCodes.includes("SOFT_404_HTML"));

    // 5. redirect-loop (catches both REDIRECT_LOOP and SSRF_REDIRECT_BLOCKED)
    const loopRes = await handleWorkerFetch(
      new Request(`${ORIGIN}/api/audit`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ target: "fixture:redirect-loop" }),
      }),
      env,
    );
    const loop = await loopRes.json();
    assert.equal(loop.overallStatus, "fail");
    assert.ok(loop.detectedFaults.includes("REDIRECT_LOOP"));
    assert.ok(loop.detectedFaults.includes("SSRF_REDIRECT_BLOCKED"));
  });

  it("rejects SSRF targets with HTTP 400 and blocks external redirect hops into metadata IPs", async () => {
    const env = createMockEnv();
    for (const blockedTarget of [
      "http://127.0.0.1",
      "https://169.254.169.254/latest/meta-data",
      "https://[::1]/",
      "file:///etc/passwd",
      "https://localhost/.well-known/agent-card.json",
    ]) {
      const res = await handleWorkerFetch(
        new Request(`${ORIGIN}/api/audit`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ target: blockedTarget }),
        }),
        env,
      );
      assert.equal(res.status, 400, `Expected HTTP 400 for ${blockedTarget}`);
      const body = await res.json();
      assert.equal(body.ok, false);
    }

    // Mock external site redirecting to AWS/GCP metadata IP
    const fakeFetch = async () =>
      new Response(null, {
        status: 302,
        headers: { location: "http://169.254.169.254/latest/meta-data/" },
      });

    const extRes = await handleWorkerFetch(
      new Request(`${ORIGIN}/api/audit`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ target: "https://evil-redirect.example.org" }),
      }),
      env,
      { fetchFn: fakeFetch },
    );
    assert.equal(extRes.status, 200);
    const extReport = await extRes.json();
    assert.equal(extReport.overallStatus, "fail");
    assert.ok(extReport.detectedFaults.includes("SSRF_REDIRECT_BLOCKED"));
  });
});

describe("Security headers, wrangler config, DOM/SVG/CSP & tone hygiene", () => {
  it("enforces strict CSP frame-ancestors, no-cache, nosniff, no X-Frame-Options, and run_worker_first", async () => {
    const env = createMockEnv();
    const res = await handleWorkerFetch(new Request(`${ORIGIN}/`), env);
    assert.equal(res.status, 200);
    const csp = res.headers.get("Content-Security-Policy") || "";
    assert.match(
      csp,
      /frame-ancestors 'self' https:\/\/aifoc\.us https:\/\/\*\.aifoc\.us http:\/\/localhost:\* http:\/\/127\.0\.0\.1:\*/,
    );
    assert.equal(res.headers.get("X-Frame-Options"), null);
    assert.equal(res.headers.get("Cache-Control"), "no-cache");
    assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");

    const wranglerCfg = JSON.parse(
      fs.readFileSync(path.join(root, "wrangler.jsonc"), "utf8"),
    );
    assert.deepEqual(wranglerCfg.migrations?.[0]?.new_sqlite_classes, [
      "WellKnownKeyStore",
    ]);
    const rwf = wranglerCfg.assets?.run_worker_first || [];
    for (const required of [
      "/",
      "/index.html",
      "/styles.css",
      "/app.js",
      "/lib/*",
      "/.well-known/*",
      "/agents.md",
      "/llms.txt",
      "/SKILL.md",
      "/robots.txt",
      "/api/*",
      "/fixtures/*",
    ]) {
      assert.ok(rwf.includes(required), `run_worker_first missing ${required}`);
    }
  });

  it("enforces zero unsafe DOM/JS sinks, responsive @container arch-diagram, dark tokens, embed mode, and zero anthropomorphism", () => {
    const html = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
    const css = fs.readFileSync(path.join(root, "public/styles.css"), "utf8");
    const appJs = fs.readFileSync(path.join(root, "public/app.js"), "utf8");
    const verifyJs = fs.readFileSync(path.join(root, "public/lib/verify-crypto.js"), "utf8");
    const readme = fs.readFileSync(path.join(root, "README.md"), "utf8");

    // Responsive @container arch-diagram & zero SVG <text> / inline style
    const diagramMatch = html.match(/<figure class="diagram-card"[\s\S]*?<\/figure>/);
    assert.ok(diagramMatch, "Missing arch-diagram figure");
    assert.equal(/<text\b/i.test(diagramMatch[0]), false, "SVG must not contain <text>");
    assert.equal(/\sstyle=/i.test(diagramMatch[0]), false, "Diagram must not use inline style");
    assert.match(css, /container:\s*arch-diagram\s*\/\s*inline-size/);
    assert.match(css, /@container\s+arch-diagram\s*\(min-width:\s*960px\)/);

    // Embed mode & dark tokens & rel="noopener noreferrer"
    assert.match(css, /#1c1a17/);
    assert.match(css, /\[data-embed="1"\]/);
    assert.match(appJs, /aifocus:lab-height/);
    assert.match(appJs, /ResizeObserver/);
    const blankLinks = html.match(/<a\b[^>]*target="_blank"[^>]*>/gi) || [];
    assert.ok(blankLinks.length > 0);
    for (const tag of blankLinks) {
      assert.match(tag, /rel="noopener noreferrer"/, `Missing rel on ${tag}`);
    }

    // Zero inline scripts or on*= attributes in HTML
    assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), false, "No inline <script>");
    assert.equal(/\son[a-z]+\s*=/i.test(html), false, "No inline on*= handlers");

    // Zero unsafe sinks across all client JS
    for (const [name, content] of [
      ["public/app.js", appJs],
      ["public/lib/verify-crypto.js", verifyJs],
    ]) {
      for (const sink of [
        /\binnerHTML\b/,
        /\bouterHTML\b/,
        /\binsertAdjacentHTML\b/,
        /\bsetHTMLUnsafe\b/,
        /\bdocument\.write\b/,
        /\beval\s*\(/,
        /\bnew\s+Function\b/,
      ]) {
        assert.equal(sink.test(content), false, `Forbidden sink ${sink} in ${name}`);
      }
    }

    // Zero anthropomorphism across source, UI, and docs
    const anthroRe = /\b(thinks|believes|knows|understands|wants|learns|remembers|brain)\b/i;
    const filesToScan = [
      ["public/index.html", html],
      ["public/app.js", appJs],
      ["README.md", readme],
      ["src/worker.ts", fs.readFileSync(path.join(root, "src/worker.ts"), "utf8")],
      ["src/endpoints.ts", fs.readFileSync(path.join(root, "src/endpoints.ts"), "utf8")],
      ["src/auditor.ts", fs.readFileSync(path.join(root, "src/auditor.ts"), "utf8")],
      ["src/ssrf.ts", fs.readFileSync(path.join(root, "src/ssrf.ts"), "utf8")],
      ["src/key-store.ts", fs.readFileSync(path.join(root, "src/key-store.ts"), "utf8")],
    ];
    for (const [fileName, text] of filesToScan) {
      const m = anthroRe.exec(text);
      assert.equal(m, null, `Anthropomorphic word "${m?.[0]}" found in ${fileName}`);
    }
  });
});
