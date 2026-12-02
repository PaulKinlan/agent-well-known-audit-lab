# Agent Well-Known Audit Lab

Standalone Cloudflare Worker lab (Track 9: `agent-bridges-and-discovery`) hosting 12 live non-stub agent discovery endpoints, a SQLite Durable Object Ed25519 key store (`WellKnownKeyStore`), five intentionally broken test fixtures, an HTTP `QUERY` skill filter, and an SSRF-hardened WebCrypto auditor (`POST /api/audit`).

## Architecture

- **Persistent Ed25519 Key Store (`WellKnownKeyStore`, SQLite Durable Object):** Stores a single Ed25519 keypair in SQLite (`well_known_keys`) so `/.well-known/http-message-signatures-directory` matches RFC 9421 `Signature` / `Signature-Input` and RFC 9530 `Content-Digest` headers across Worker isolates.
- **12 Live Non-Stub Endpoints:**
  1. `/agents.md`
  2. `/llms.txt`
  3. `/.well-known/agent-card.json` (A2A v1.0)
  4. `/.well-known/mcp.json` (linked to live `POST /api/mcp` JSON-RPC)
  5. `/.well-known/oauth-protected-resource` (RFC 9728)
  6. `/.well-known/http-message-signatures-directory` (Ed25519 JWKS + RFC 9421 self-signature)
  7. `/.well-known/web-island.json`
  8. `/.well-known/ai-plugin.json` (linked to live `/api/openapi.json`)
  9. `/robots.txt`
  10. `/.well-known/security.txt` (RFC 9116)
  11. `/.well-known/agent-skills/index.json` + `/SKILL.md` (exact WebCrypto SHA-256 digest match)
  12. `/.well-known/aipref` (IETF `Content-Usage`) + HTTP `QUERY` handler at `/api/skills/query`
- **5 Intentionally Broken Fixtures (`/fixtures/*`):**
  - `/fixtures/soft-404/*` — SPA HTTP 200 `text/html` soft-404 trap
  - `/fixtures/bad-digest/*` — mismatched `SKILL.md` SHA-256 digest in `agent-skills/index.json`
  - `/fixtures/bad-sig/*` — tampered Ed25519 RFC 9421 signature bytes
  - `/fixtures/bad-mime/*` — HTML-for-JSON and wrong `Content-Type` headers
  - `/fixtures/redirect-loop/*` — circular 302 redirect loops and a 302 redirect hop to `http://127.0.0.1`
- **SSRF-Hardened Auditor (`POST /api/audit`):** Blocks private/loopback/link-local/metadata IPs, IPv6 literals, non-HTTPS schemes, non-443 ports, internal DNS suffixes, and redirect hops into private networks. Verifies RFC 9421 Ed25519 signatures, RFC 9530 `Content-Digest`, `SKILL.md` SHA-256 digests, MIME/schema validity, and HTTP `QUERY` support using WebCrypto (`public/lib/verify-crypto.js`).

## Verification Commands

```bash
npx wrangler types
npm run check
npx wrangler deploy
```
