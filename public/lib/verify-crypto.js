// Pure WebCrypto RFC 9421 Ed25519 + RFC 9530 Content-Digest + RFC 7638 JWK Thumbprint helpers.
// Runs identically in Cloudflare Workers, Node.js, and modern browsers.

const TEXT_ENCODER = new TextEncoder();

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToBase64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/**
 * @param {string} b64
 * @returns {Uint8Array}
 */
export function base64ToBytes(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

/**
 * @param {Uint8Array | string} input
 * @returns {Uint8Array}
 */
function toBytes(input) {
  if (typeof input === "string") {
    return TEXT_ENCODER.encode(input);
  }
  return input;
}

/**
 * Compute raw SHA-256 digest bytes via WebCrypto.
 * @param {Uint8Array | string} input
 * @returns {Promise<Uint8Array>}
 */
export async function computeSha256Bytes(input) {
  const bytes = toBytes(input);
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return new Uint8Array(digest);
}

/**
 * Compute "sha256:<hex>" digest string matching Agent Skills Discovery RFC.
 * @param {Uint8Array | string} input
 * @returns {Promise<string>}
 */
export async function computeSha256Hex(input) {
  const digest = await computeSha256Bytes(input);
  return `sha256:${bytesToHex(digest)}`;
}

/**
 * Compute RFC 9530 Content-Digest header value: sha-256=:<base64>:
 * @param {Uint8Array | string} input
 * @returns {Promise<string>}
 */
export async function computeContentDigestHeader(input) {
  const digest = await computeSha256Bytes(input);
  return `sha-256=:${bytesToBase64(digest)}:`;
}

/**
 * Verify RFC 9530 Content-Digest header against actual response body bytes.
 * @param {string | null} headerValue
 * @param {Uint8Array | string} body
 * @returns {Promise<{ ok: boolean, expected: string | null, actual: string, reason: string }>}
 */
export async function verifyContentDigest(headerValue, body) {
  const actual = await computeContentDigestHeader(body);
  if (!headerValue || !headerValue.trim()) {
    return {
      ok: false,
      expected: null,
      actual,
      reason: "Missing Content-Digest header",
    };
  }
  const match = /(?:^|,)\s*sha-256=:([A-Za-z0-9+/=]+):/.exec(headerValue);
  if (!match) {
    return {
      ok: false,
      expected: headerValue.trim(),
      actual,
      reason: "Content-Digest header does not contain a valid sha-256=:<base64>: member",
    };
  }
  const expected = `sha-256=:${match[1]}:`;
  const ok = expected === actual;
  return {
    ok,
    expected,
    actual,
    reason: ok
      ? "SHA-256 Content-Digest matches response body bytes"
      : "Content-Digest mismatch against response body bytes",
  };
}

/**
 * Compute RFC 7638 JWK SHA-256 thumbprint for OKP Ed25519 keys.
 * @param {JsonWebKey} jwk
 * @returns {Promise<string>}
 */
export async function computeJwkThumbprint(jwk) {
  if (!jwk || jwk.kty !== "OKP" || typeof jwk.crv !== "string" || typeof jwk.x !== "string") {
    throw new Error("Expected OKP JWK with crv and x members");
  }
  const canonical = JSON.stringify({
    crv: jwk.crv,
    kty: jwk.kty,
    x: jwk.x,
  });
  const digest = await computeSha256Bytes(canonical);
  return bytesToBase64Url(digest);
}

/**
 * Parse RFC 9421 Signature-Input header (single named signature entry, e.g. sig1=...).
 * @param {string | null} headerValue
 * @returns {{
 *   ok: true,
 *   label: string,
 *   components: string[],
 *   paramsRaw: string,
 *   alg: string | null,
 *   keyid: string | null,
 *   created: number | null,
 *   expires: number | null,
 *   nonce: string | null,
 *   tag: string | null,
 * } | { ok: false, reason: string }}
 */
export function parseSignatureInput(headerValue) {
  if (!headerValue || !headerValue.trim()) {
    return { ok: false, reason: "Missing Signature-Input header" };
  }
  const trimmed = headerValue.trim();
  const match = /^([a-z0-9_.-]+)=(\(([^)]*)\)(.*))$/.exec(trimmed);
  if (!match) {
    return { ok: false, reason: "Malformed Signature-Input structured field syntax" };
  }
  const label = match[1];
  const paramsRaw = match[2];
  const componentListRaw = match[3].trim();
  const paramTail = match[4];

  /** @type {string[]} */
  const components = [];
  if (componentListRaw.length > 0) {
    const compRe = /"([^"]+)"/g;
    let compMatch;
    while ((compMatch = compRe.exec(componentListRaw)) !== null) {
      components.push(compMatch[1]);
    }
  }
  if (components.length === 0) {
    return { ok: false, reason: "Signature-Input covers zero components" };
  }

  /** @type {string | null} */
  let alg = null;
  /** @type {string | null} */
  let keyid = null;
  /** @type {number | null} */
  let created = null;
  /** @type {number | null} */
  let expires = null;
  /** @type {string | null} */
  let nonce = null;
  /** @type {string | null} */
  let tag = null;

  const paramRe = /;([a-z0-9_-]+)=(?:"([^"]*)"|(-?\d+))/g;
  let pMatch;
  while ((pMatch = paramRe.exec(paramTail)) !== null) {
    const key = pMatch[1];
    const strVal = pMatch[2];
    const intVal = pMatch[3];
    if (key === "alg" && strVal !== undefined) alg = strVal;
    else if (key === "keyid" && strVal !== undefined) keyid = strVal;
    else if (key === "nonce" && strVal !== undefined) nonce = strVal;
    else if (key === "tag" && strVal !== undefined) tag = strVal;
    else if (key === "created" && intVal !== undefined) created = Number(intVal);
    else if (key === "expires" && intVal !== undefined) expires = Number(intVal);
  }

  return {
    ok: true,
    label,
    components,
    paramsRaw,
    alg,
    keyid,
    created,
    expires,
    nonce,
    tag,
  };
}

/**
 * Parse RFC 9421 Signature header value for a given label (e.g. sig1=:<base64>:).
 * @param {string | null} headerValue
 * @param {string} label
 * @returns {{ ok: true, bytes: Uint8Array, base64: string } | { ok: false, reason: string }}
 */
export function parseSignatureHeader(headerValue, label) {
  if (!headerValue || !headerValue.trim()) {
    return { ok: false, reason: "Missing Signature header" };
  }
  const escaped = label.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`(?:^|,)\\s*${escaped}=:([A-Za-z0-9+/=]+):`);
  const match = re.exec(headerValue);
  if (!match) {
    return {
      ok: false,
      reason: `Signature header missing byte sequence for label "${label}"`,
    };
  }
  try {
    const bytes = base64ToBytes(match[1]);
    return { ok: true, bytes, base64: match[1] };
  } catch {
    return { ok: false, reason: "Signature header contains invalid base64 bytes" };
  }
}

/**
 * Reconstruct RFC 9421 Section 2.5 signature base string.
 * @param {string[]} components
 * @param {Record<string, string | null | undefined>} values
 * @param {string} paramsRaw
 * @returns {{ ok: true, base: string } | { ok: false, reason: string }}
 */
export function buildSignatureBase(components, values, paramsRaw) {
  /** @type {string[]} */
  const lines = [];
  for (const comp of components) {
    const val = values[comp];
    if (typeof val !== "string") {
      return {
        ok: false,
        reason: `Covered component "${comp}" is missing from response`,
      };
    }
    lines.push(`"${comp}": ${val}`);
  }
  lines.push(`"@signature-params": ${paramsRaw}`);
  return { ok: true, base: lines.join("\n") };
}

/**
 * Verify an HTTP response signed with RFC 9421 Ed25519 + optional RFC 9530 Content-Digest.
 * @param {{
 *   authority: string,
 *   path: string,
 *   headers: Headers | Record<string, string>,
 *   bodyBytes: Uint8Array | string,
 *   directoryKeys: JsonWebKey[],
 *   nowSec?: number,
 * }} opts
 * @returns {Promise<{
 *   ok: boolean,
 *   label: string | null,
 *   alg: string | null,
 *   keyid: string | null,
 *   matchedKid: string | null,
 *   coveredComponents: string[],
 *   signatureBase: string | null,
 *   contentDigestChecked: boolean,
 *   contentDigestOk: boolean,
 *   signatureOk: boolean,
 *   expired: boolean,
 *   reason: string,
 * }>}
 */
export async function verifyRfc9421Response(opts) {
  const getHeader = (name) => {
    const lower = name.toLowerCase();
    if (opts.headers instanceof Headers) {
      return opts.headers.get(lower);
    }
    for (const [k, v] of Object.entries(opts.headers)) {
      if (k.toLowerCase() === lower) return v;
    }
    return null;
  };

  const sigInputRaw = getHeader("signature-input");
  const sigRaw = getHeader("signature");
  const contentDigestRaw = getHeader("content-digest");

  const parsedInput = parseSignatureInput(sigInputRaw);
  if (!parsedInput.ok) {
    return {
      ok: false,
      label: null,
      alg: null,
      keyid: null,
      matchedKid: null,
      coveredComponents: [],
      signatureBase: null,
      contentDigestChecked: false,
      contentDigestOk: false,
      signatureOk: false,
      expired: false,
      reason: parsedInput.reason,
    };
  }

  const parsedSig = parseSignatureHeader(sigRaw, parsedInput.label);
  if (!parsedSig.ok) {
    return {
      ok: false,
      label: parsedInput.label,
      alg: parsedInput.alg,
      keyid: parsedInput.keyid,
      matchedKid: null,
      coveredComponents: parsedInput.components,
      signatureBase: null,
      contentDigestChecked: false,
      contentDigestOk: false,
      signatureOk: false,
      expired: false,
      reason: parsedSig.reason,
    };
  }

  if (parsedInput.alg && parsedInput.alg.toLowerCase() !== "ed25519") {
    return {
      ok: false,
      label: parsedInput.label,
      alg: parsedInput.alg,
      keyid: parsedInput.keyid,
      matchedKid: null,
      coveredComponents: parsedInput.components,
      signatureBase: null,
      contentDigestChecked: false,
      contentDigestOk: false,
      signatureOk: false,
      expired: false,
      reason: `Unsupported RFC 9421 algorithm "${parsedInput.alg}" (expected ed25519)`,
    };
  }

  const nowSec = typeof opts.nowSec === "number" ? opts.nowSec : Math.floor(Date.now() / 1000);
  const expired =
    typeof parsedInput.expires === "number" && Number.isFinite(parsedInput.expires)
      ? nowSec > parsedInput.expires + 30
      : false;

  let contentDigestChecked = false;
  let contentDigestOk = true;
  if (parsedInput.components.includes("content-digest") || contentDigestRaw) {
    contentDigestChecked = true;
    const digestCheck = await verifyContentDigest(contentDigestRaw, opts.bodyBytes);
    contentDigestOk = digestCheck.ok;
    if (!digestCheck.ok) {
      return {
        ok: false,
        label: parsedInput.label,
        alg: parsedInput.alg,
        keyid: parsedInput.keyid,
        matchedKid: null,
        coveredComponents: parsedInput.components,
        signatureBase: null,
        contentDigestChecked: true,
        contentDigestOk: false,
        signatureOk: false,
        expired,
        reason: digestCheck.reason,
      };
    }
  }

  /** @type {Record<string, string | null | undefined>} */
  const componentValues = {
    "@authority": opts.authority,
    "@path": opts.path,
    "content-digest": contentDigestRaw,
    "content-type": getHeader("content-type"),
  };

  const built = buildSignatureBase(
    parsedInput.components,
    componentValues,
    parsedInput.paramsRaw,
  );
  if (!built.ok) {
    return {
      ok: false,
      label: parsedInput.label,
      alg: parsedInput.alg,
      keyid: parsedInput.keyid,
      matchedKid: null,
      coveredComponents: parsedInput.components,
      signatureBase: null,
      contentDigestChecked,
      contentDigestOk,
      signatureOk: false,
      expired,
      reason: built.reason,
    };
  }

  const keys = Array.isArray(opts.directoryKeys) ? opts.directoryKeys : [];
  if (keys.length === 0) {
    return {
      ok: false,
      label: parsedInput.label,
      alg: parsedInput.alg,
      keyid: parsedInput.keyid,
      matchedKid: null,
      coveredComponents: parsedInput.components,
      signatureBase: built.base,
      contentDigestChecked,
      contentDigestOk,
      signatureOk: false,
      expired,
      reason: "No public Ed25519 keys available in signatures directory",
    };
  }

  /** @type {JsonWebKey | null} */
  let matchedKey = null;
  /** @type {string | null} */
  let matchedKid = null;

  for (const candidate of keys) {
    if (!candidate || candidate.kty !== "OKP" || candidate.crv !== "Ed25519") continue;
    let thumb = "";
    try {
      thumb = await computeJwkThumbprint(candidate);
    } catch {
      continue;
    }
    const jwkKid = typeof /** @type {Record<string, unknown>} */ (candidate).kid === "string"
      ? String(/** @type {Record<string, unknown>} */ (candidate).kid)
      : null;
    if (!parsedInput.keyid || parsedInput.keyid === thumb || (jwkKid && parsedInput.keyid === jwkKid)) {
      matchedKey = candidate;
      matchedKid = thumb;
      break;
    }
  }

  if (!matchedKey) {
    return {
      ok: false,
      label: parsedInput.label,
      alg: parsedInput.alg,
      keyid: parsedInput.keyid,
      matchedKid: null,
      coveredComponents: parsedInput.components,
      signatureBase: built.base,
      contentDigestChecked,
      contentDigestOk,
      signatureOk: false,
      expired,
      reason: `No directory key matches keyid "${parsedInput.keyid ?? "(none)"}"`,
    };
  }

  let cryptoKey;
  try {
    cryptoKey = await crypto.subtle.importKey(
      "jwk",
      {
        kty: matchedKey.kty,
        crv: matchedKey.crv,
        x: matchedKey.x,
      },
      { name: "Ed25519" },
      false,
      ["verify"],
    );
  } catch (err) {
    return {
      ok: false,
      label: parsedInput.label,
      alg: parsedInput.alg,
      keyid: parsedInput.keyid,
      matchedKid,
      coveredComponents: parsedInput.components,
      signatureBase: built.base,
      contentDigestChecked,
      contentDigestOk,
      signatureOk: false,
      expired,
      reason: `Failed to import Ed25519 public key: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  const baseBytes = TEXT_ENCODER.encode(built.base);
  const sigCopy = new Uint8Array(parsedSig.bytes.byteLength);
  sigCopy.set(parsedSig.bytes);
  const baseCopy = new Uint8Array(baseBytes.byteLength);
  baseCopy.set(baseBytes);

  let signatureOk = false;
  try {
    signatureOk = await crypto.subtle.verify(
      { name: "Ed25519" },
      cryptoKey,
      sigCopy,
      baseCopy,
    );
  } catch {
    signatureOk = false;
  }

  if (!signatureOk) {
    return {
      ok: false,
      label: parsedInput.label,
      alg: parsedInput.alg,
      keyid: parsedInput.keyid,
      matchedKid,
      coveredComponents: parsedInput.components,
      signatureBase: built.base,
      contentDigestChecked,
      contentDigestOk,
      signatureOk: false,
      expired,
      reason: "Ed25519 cryptographic signature verification returned false",
    };
  }

  if (expired) {
    return {
      ok: false,
      label: parsedInput.label,
      alg: parsedInput.alg,
      keyid: parsedInput.keyid,
      matchedKid,
      coveredComponents: parsedInput.components,
      signatureBase: built.base,
      contentDigestChecked,
      contentDigestOk,
      signatureOk: true,
      expired: true,
      reason: "Signature is cryptographically valid but past its expires timestamp",
    };
  }

  return {
    ok: true,
    label: parsedInput.label,
    alg: parsedInput.alg ?? "ed25519",
    keyid: parsedInput.keyid,
    matchedKid,
    coveredComponents: parsedInput.components,
    signatureBase: built.base,
    contentDigestChecked,
    contentDigestOk,
    signatureOk: true,
    expired: false,
    reason: contentDigestChecked
      ? "Verified Ed25519 RFC 9421 Signature and SHA-256 Content-Digest via WebCrypto"
      : "Verified Ed25519 RFC 9421 Signature via WebCrypto",
  };
}
