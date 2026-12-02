/**
 * Strict SSRF guard for auditing public HTTPS origins and redirect hops.
 *
 * Rejects non-HTTPS schemes (http:, file:, ftp:, data:, javascript:, etc.),
 * credentials, non-443 ports, raw IPv4/IPv6 literals (including loopback,
 * RFC 1918 private ranges, CGNAT, link-local / cloud metadata 169.254.169.254,
 * hex/octal/integer encodings, IPv4-mapped IPv6), and internal/reserved DNS suffixes.
 */

export type SsrfValidationResult =
  | {
      ok: true;
      url: URL;
      origin: string;
      hostname: string;
    }
  | {
      ok: false;
      code:
        | "EMPTY_URL"
        | "INVALID_URL"
        | "BLOCKED_SCHEME"
        | "BLOCKED_CREDENTIALS"
        | "BLOCKED_PORT"
        | "BLOCKED_IP_LITERAL"
        | "BLOCKED_PRIVATE_HOST"
        | "INVALID_HOSTNAME";
      error: string;
    };

const BLOCKED_TLDS = new Set([
  "localhost",
  "local",
  "internal",
  "arpa",
  "localdomain",
  "lan",
  "home",
  "corp",
  "intranet",
  "invalid",
  "test",
  "example",
]);

const BLOCKED_EXACT_HOSTS = new Set([
  "localhost",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
  "metadata.aws.internal",
  "instance-data",
]);

function classifyIpv4(ip: string): string | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const octets = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : Number.NaN));
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  const [a, b] = octets;
  if (a === 127) return "loopback (127.0.0.0/8)";
  if (a === 10) return "private RFC 1918 (10.0.0.0/8)";
  if (a === 172 && b >= 16 && b <= 31) return "private RFC 1918 (172.16.0.0/12)";
  if (a === 192 && b === 168) return "private RFC 1918 (192.168.0.0/16)";
  if (a === 169 && b === 254) return "link-local / cloud metadata (169.254.0.0/16)";
  if (a === 100 && b >= 64 && b <= 127) return "carrier-grade NAT (100.64.0.0/10)";
  if (a === 0) return "unspecified (0.0.0.0/8)";
  if (a >= 224) return "multicast/reserved (224.0.0.0/4+)";
  return "raw IPv4 literal";
}

function looksLikeNumericOrObfuscatedIp(hostname: string): boolean {
  if (/^\d+(?:\.\d+)*$/.test(hostname)) return true;
  if (/^0x[0-9a-f]+$/i.test(hostname)) return true;
  const parts = hostname.split(".");
  if (
    parts.length >= 2 &&
    parts.length <= 4 &&
    parts.every((p) => /^(?:0x[0-9a-f]+|0[0-7]*|\d+)$/i.test(p))
  ) {
    return true;
  }
  return false;
}

export function validateExternalAuditUrl(rawInput: string): SsrfValidationResult {
  const raw = rawInput.trim();
  if (!raw) {
    return {
      ok: false,
      code: "EMPTY_URL",
      error: "Enter a public HTTPS URL (for example https://well-known.page).",
    };
  }
  if (raw.length > 2048 || /[\u0000-\u001f\u007f\s]/.test(raw)) {
    return {
      ok: false,
      code: "INVALID_URL",
      error: "URL contains invalid whitespace or control characters.",
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return {
      ok: false,
      code: "INVALID_URL",
      error: "Invalid URL syntax. Provide a full https:// URL.",
    };
  }

  if (parsed.protocol !== "https:") {
    return {
      ok: false,
      code: "BLOCKED_SCHEME",
      error: `Blocked scheme "${parsed.protocol}". Only https:// public targets are permitted.`,
    };
  }

  if (parsed.username || parsed.password) {
    return {
      ok: false,
      code: "BLOCKED_CREDENTIALS",
      error: "Embedded URL credentials (user:pass@host) are blocked.",
    };
  }

  if (parsed.port !== "" && parsed.port !== "443") {
    return {
      ok: false,
      code: "BLOCKED_PORT",
      error: `Non-standard port ":${parsed.port}" is blocked. Only default HTTPS port 443 is permitted.`,
    };
  }

  const rawHost = parsed.hostname.toLowerCase();
  const hostname = rawHost.replace(/\.$/, "");

  if (hostname.includes(":") || rawHost.startsWith("[") || rawHost.endsWith("]")) {
    return {
      ok: false,
      code: "BLOCKED_IP_LITERAL",
      error: `Blocked IPv6 literal "${hostname}". Raw IP targets (loopback, link-local, ULA, mapped IPv4) are forbidden.`,
    };
  }

  const ipv4Class = classifyIpv4(hostname);
  if (ipv4Class) {
    return {
      ok: false,
      code: "BLOCKED_IP_LITERAL",
      error: `Blocked IPv4 address "${hostname}" (${ipv4Class}). Enter a public DNS hostname.`,
    };
  }

  if (looksLikeNumericOrObfuscatedIp(hostname)) {
    return {
      ok: false,
      code: "BLOCKED_IP_LITERAL",
      error: `Blocked numeric/obfuscated IP literal "${hostname}". Enter a public DNS hostname.`,
    };
  }

  if (BLOCKED_EXACT_HOSTS.has(hostname)) {
    return {
      ok: false,
      code: "BLOCKED_PRIVATE_HOST",
      error: `Blocked reserved or metadata host "${hostname}".`,
    };
  }

  if (hostname.length > 253) {
    return {
      ok: false,
      code: "INVALID_HOSTNAME",
      error: "Hostname exceeds 253 characters.",
    };
  }

  const labels = hostname.split(".");
  if (labels.length < 2) {
    return {
      ok: false,
      code: "INVALID_HOSTNAME",
      error: `Single-label hostname "${hostname}" is not a public DNS domain.`,
    };
  }

  const labelRe = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  for (const label of labels) {
    if (!labelRe.test(label)) {
      return {
        ok: false,
        code: "INVALID_HOSTNAME",
        error: `Invalid DNS label "${label}".`,
      };
    }
  }

  const tld = labels[labels.length - 1];
  if (BLOCKED_TLDS.has(tld) || labels.includes("localhost")) {
    return {
      ok: false,
      code: "BLOCKED_PRIVATE_HOST",
      error: `Blocked private or reserved domain suffix ".${tld}".`,
    };
  }

  if (!/^[a-z]{2,63}$/.test(tld) && !/^xn--[a-z0-9-]{2,59}$/.test(tld)) {
    return {
      ok: false,
      code: "INVALID_HOSTNAME",
      error: `Invalid top-level domain ".${tld}".`,
    };
  }

  return {
    ok: true,
    url: parsed,
    origin: `https://${hostname}`,
    hostname,
  };
}

/**
 * Validate a redirect Location header against SSRF rules.
 * For in-process local fixtures, relative paths or same-origin paths within the
 * fixture prefix are permitted so local redirect loops can be detected explicitly,
 * while any redirect escaping to private IPs / non-HTTPS schemes is blocked.
 */
export function validateRedirectTarget(
  currentUrl: string,
  locationHeader: string,
  localFixtureOrigin?: string,
  localFixturePrefix?: string,
): { ok: true; nextUrl: URL; isLocal: boolean } | { ok: false; code: string; error: string } {
  let resolved: URL;
  try {
    resolved = new URL(locationHeader, currentUrl);
  } catch {
    return {
      ok: false,
      code: "INVALID_REDIRECT",
      error: `Malformed Location header "${locationHeader}"`,
    };
  }

  if (
    localFixtureOrigin &&
    localFixturePrefix &&
    resolved.origin === localFixtureOrigin &&
    resolved.pathname.startsWith(localFixturePrefix)
  ) {
    return { ok: true, nextUrl: resolved, isLocal: true };
  }

  const check = validateExternalAuditUrl(resolved.toString());
  if (!check.ok) {
    return {
      ok: false,
      code: "SSRF_REDIRECT_BLOCKED",
      error: `Redirect hop blocked by SSRF guard (${check.code}): ${check.error}`,
    };
  }

  return { ok: true, nextUrl: check.url, isLocal: false };
}
