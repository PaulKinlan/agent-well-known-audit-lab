export function bytesToBase64(bytes: Uint8Array): string;
export function base64ToBytes(b64: string): Uint8Array;
export function bytesToBase64Url(bytes: Uint8Array): string;
export function bytesToHex(bytes: Uint8Array): string;
export function computeSha256Bytes(input: Uint8Array | string): Promise<Uint8Array>;
export function computeSha256Hex(input: Uint8Array | string): Promise<string>;
export function computeContentDigestHeader(input: Uint8Array | string): Promise<string>;

export interface ContentDigestCheck {
  ok: boolean;
  expected: string | null;
  actual: string;
  reason: string;
}

export function verifyContentDigest(
  headerValue: string | null,
  body: Uint8Array | string,
): Promise<ContentDigestCheck>;

export function computeJwkThumbprint(jwk: JsonWebKey): Promise<string>;

export type ParsedSignatureInput =
  | {
      ok: true;
      label: string;
      components: string[];
      paramsRaw: string;
      alg: string | null;
      keyid: string | null;
      created: number | null;
      expires: number | null;
      nonce: string | null;
      tag: string | null;
    }
  | { ok: false; reason: string };

export function parseSignatureInput(headerValue: string | null): ParsedSignatureInput;

export type ParsedSignatureHeader =
  | { ok: true; bytes: Uint8Array; base64: string }
  | { ok: false; reason: string };

export function parseSignatureHeader(
  headerValue: string | null,
  label: string,
): ParsedSignatureHeader;

export type SignatureBaseResult =
  | { ok: true; base: string }
  | { ok: false; reason: string };

export function buildSignatureBase(
  components: string[],
  values: Record<string, string | null | undefined>,
  paramsRaw: string,
): SignatureBaseResult;

export interface Rfc9421VerificationResult {
  ok: boolean;
  label: string | null;
  alg: string | null;
  keyid: string | null;
  matchedKid: string | null;
  coveredComponents: string[];
  signatureBase: string | null;
  contentDigestChecked: boolean;
  contentDigestOk: boolean;
  signatureOk: boolean;
  expired: boolean;
  reason: string;
}

export function verifyRfc9421Response(opts: {
  authority: string;
  path: string;
  headers: Headers | Record<string, string>;
  bodyBytes: Uint8Array | string;
  directoryKeys: JsonWebKey[];
  nowSec?: number;
}): Promise<Rfc9421VerificationResult>;
