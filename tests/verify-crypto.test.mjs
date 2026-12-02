import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  bytesToBase64,
  computeContentDigestHeader,
  computeJwkThumbprint,
  computeSha256Hex,
  verifyContentDigest,
  verifyRfc9421Response,
} from "../public/lib/verify-crypto.js";

async function signTestResponse({ authority, path, bodyText, expiresOffset = 300 }) {
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
    "sign",
    "verify",
  ]);
  const rawPub = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const thumb = await computeJwkThumbprint(rawPub);
  const publicJwk = {
    kty: "OKP",
    crv: "Ed25519",
    x: rawPub.x,
    kid: thumb,
    alg: "EdDSA",
    use: "sig",
  };
  const now = Math.floor(Date.now() / 1000);
  const contentDigest = await computeContentDigestHeader(bodyText);
  const sigParams = `("@authority" "@path" "content-digest");alg="ed25519";created=${now};expires=${now + expiresOffset};keyid="${thumb}";nonce="testnonce";tag="unit-test"`;
  const sigBase = [
    `"@authority": ${authority}`,
    `"@path": ${path}`,
    `"content-digest": ${contentDigest}`,
    `"@signature-params": ${sigParams}`,
  ].join("\n");
  const sigBuf = await crypto.subtle.sign(
    { name: "Ed25519" },
    pair.privateKey,
    new TextEncoder().encode(sigBase),
  );
  const headers = new Headers({
    "content-digest": contentDigest,
    "signature-input": `sig1=${sigParams}`,
    signature: `sig1=:${bytesToBase64(new Uint8Array(sigBuf))}:`,
  });
  return { publicJwk, thumb, headers, sigBuf: new Uint8Array(sigBuf) };
}

describe("WebCrypto RFC 9421 + RFC 9530 + SHA-256 verification", () => {
  it("computes deterministic sha256:<hex> and verifies RFC 9530 Content-Digest", async () => {
    const digest = await computeSha256Hex("hello world");
    assert.equal(
      digest,
      "sha256:b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9",
    );
    const cd = await computeContentDigestHeader("hello world");
    const okCheck = await verifyContentDigest(cd, "hello world");
    assert.equal(okCheck.ok, true);
    const badCheck = await verifyContentDigest(cd, "tampered world");
    assert.equal(badCheck.ok, false);
  });

  it("verifies valid RFC 9421 Ed25519 signatures and rejects tampered body, tampered signature, or expired timestamp", async () => {
    const bodyText = JSON.stringify({ name: "test-agent" });
    const { publicJwk, headers, sigBuf } = await signTestResponse({
      authority: "example.org",
      path: "/.well-known/agent-card.json",
      bodyText,
    });

    const pass = await verifyRfc9421Response({
      authority: "example.org",
      path: "/.well-known/agent-card.json",
      headers,
      bodyBytes: new TextEncoder().encode(bodyText),
      directoryKeys: [publicJwk],
    });
    assert.equal(pass.ok, true);
    assert.equal(pass.contentDigestOk, true);
    assert.equal(pass.signatureOk, true);

    // Tampered body fails Content-Digest
    const badBody = await verifyRfc9421Response({
      authority: "example.org",
      path: "/.well-known/agent-card.json",
      headers,
      bodyBytes: new TextEncoder().encode(JSON.stringify({ name: "evil-agent" })),
      directoryKeys: [publicJwk],
    });
    assert.equal(badBody.ok, false);
    assert.equal(badBody.contentDigestOk, false);

    // Tampered signature fails Ed25519 verify
    const badSigBytes = new Uint8Array(sigBuf);
    badSigBytes[0] ^= 0xff;
    const tamperedHeaders = new Headers(headers);
    tamperedHeaders.set("signature", `sig1=:${bytesToBase64(badSigBytes)}:`);
    const badSig = await verifyRfc9421Response({
      authority: "example.org",
      path: "/.well-known/agent-card.json",
      headers: tamperedHeaders,
      bodyBytes: new TextEncoder().encode(bodyText),
      directoryKeys: [publicJwk],
    });
    assert.equal(badSig.ok, false);
    assert.equal(badSig.signatureOk, false);

    // Expired signature fails
    const expired = await signTestResponse({
      authority: "example.org",
      path: "/.well-known/agent-card.json",
      bodyText,
      expiresOffset: -600,
    });
    const expCheck = await verifyRfc9421Response({
      authority: "example.org",
      path: "/.well-known/agent-card.json",
      headers: expired.headers,
      bodyBytes: new TextEncoder().encode(bodyText),
      directoryKeys: [expired.publicJwk],
    });
    assert.equal(expCheck.ok, false);
    assert.equal(expCheck.expired, true);
  });
});
