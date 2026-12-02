import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { validateExternalAuditUrl, validateRedirectTarget } from "../src/ssrf.ts";

describe("SSRF external URL validator", () => {
  it("allows valid public HTTPS origins", () => {
    for (const url of [
      "https://well-known.page",
      "https://aifoc.us/",
      "https://example.org:443/.well-known/agent-card.json",
      "https://sub.domain.cloudflare.com",
    ]) {
      const res = validateExternalAuditUrl(url);
      assert.equal(res.ok, true, `Expected ${url} to be allowed`);
    }
  });

  it("blocks non-HTTPS schemes including http:, file:, ftp:, data:, javascript:", () => {
    for (const url of [
      "http://well-known.page",
      "file:///etc/passwd",
      "ftp://example.org/resource",
      "data:text/html,<h1>hi</h1>",
      "javascript:alert(1)",
    ]) {
      const res = validateExternalAuditUrl(url);
      assert.equal(res.ok, false, `Expected ${url} to be blocked`);
      assert.equal(res.code, "BLOCKED_SCHEME");
    }
  });

  it("blocks private IPv4, loopback, link-local, metadata, CGNAT, and obfuscated IPs", () => {
    for (const url of [
      "https://127.0.0.1",
      "https://127.0.0.53/",
      "https://10.0.0.1",
      "https://172.16.0.5",
      "https://172.31.255.254",
      "https://192.168.1.1",
      "https://169.254.169.254/latest/meta-data/",
      "https://100.64.0.1",
      "https://0.0.0.0",
      "https://2130706433",
      "https://0x7f000001",
      "https://0177.0.0.1",
      "https://127.1",
      "https://8.8.8.8",
    ]) {
      const res = validateExternalAuditUrl(url);
      assert.equal(res.ok, false, `Expected ${url} to be blocked`);
      assert.equal(res.code, "BLOCKED_IP_LITERAL");
    }
  });

  it("blocks IPv6 literals including loopback, ULA, link-local, and IPv4-mapped", () => {
    for (const url of [
      "https://[::1]/",
      "https://[::ffff:127.0.0.1]/",
      "https://[fe80::1]/",
      "https://[fc00::1]/",
      "https://[fd12:3456:789a::1]/",
    ]) {
      const res = validateExternalAuditUrl(url);
      assert.equal(res.ok, false, `Expected ${url} to be blocked`);
      assert.equal(res.code, "BLOCKED_IP_LITERAL");
    }
  });

  it("blocks localhost, metadata hosts, internal TLDs, credentials, and non-443 ports", () => {
    for (const [url, expectedCode] of [
      ["https://localhost", "BLOCKED_PRIVATE_HOST"],
      ["https://api.localhost", "BLOCKED_PRIVATE_HOST"],
      ["https://metadata.google.internal", "BLOCKED_PRIVATE_HOST"],
      ["https://service.local", "BLOCKED_PRIVATE_HOST"],
      ["https://intranet.internal", "BLOCKED_PRIVATE_HOST"],
      ["https://printer.lan", "BLOCKED_PRIVATE_HOST"],
      ["https://user:pass@well-known.page", "BLOCKED_CREDENTIALS"],
      ["https://well-known.page:8443", "BLOCKED_PORT"],
      ["https://well-known.page:80", "BLOCKED_PORT"],
    ]) {
      const res = validateExternalAuditUrl(url);
      assert.equal(res.ok, false, `Expected ${url} to be blocked`);
      assert.equal(res.code, expectedCode, `Unexpected code for ${url}`);
    }
  });

  it("blocks redirect hops escaping into private networks or non-HTTPS schemes", () => {
    for (const location of [
      "http://127.0.0.1/admin",
      "https://169.254.169.254/latest/meta-data/",
      "https://[::1]/secret",
      "file:///etc/passwd",
      "http://well-known.page/.well-known/agent-card.json",
    ]) {
      const res = validateRedirectTarget(
        "https://public.example.org/.well-known/agent-card.json",
        location,
      );
      assert.equal(res.ok, false, `Expected redirect to ${location} to be blocked`);
      assert.equal(res.code, "SSRF_REDIRECT_BLOCKED");
    }
  });
});
