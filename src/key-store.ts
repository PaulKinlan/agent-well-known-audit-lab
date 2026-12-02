/**
 * Durable Object persistent Ed25519 key store (SQLite-backed).
 *
 * Keeps a single Ed25519 signing keypair durable across Worker isolates so
 * /.well-known/http-message-signatures-directory always matches signed
 * responses without isolate-local key drift.
 */

import {
  bytesToBase64,
  computeContentDigestHeader,
  computeJwkThumbprint,
} from "../public/lib/verify-crypto.js";

export interface PublicKeyInfo {
  kid: string;
  thumbprint: string;
  createdAt: number;
  publicJwk: JsonWebKey & { kid: string; alg: string; use: string };
  persisted: boolean;
}

export interface SignResult {
  kid: string;
  thumbprint: string;
  createdAt: number;
  signatureB64: string;
  publicJwk: JsonWebKey & { kid: string; alg: string; use: string };
}

export interface KeyProvider {
  getPublicKeyInfo(): Promise<PublicKeyInfo>;
  signPayload(payload: string): Promise<SignResult>;
}

interface StoredKeyRow {
  [key: string]: SqlStorageValue;
  kid: string;
  private_jwk: string;
  public_jwk: string;
  created_at: number;
}

interface LoadedKeyMaterial {
  kid: string;
  createdAt: number;
  privateKey: CryptoKey;
  publicJwk: JsonWebKey & { kid: string; alg: string; use: string };
}

export const SINGLETON_KEY_DO_NAME = "well-known-ed25519-v1";

export class WellKnownKeyStore implements DurableObject {
  private readonly ctx: DurableObjectState;
  private cached: LoadedKeyMaterial | null = null;
  private initPromise: Promise<LoadedKeyMaterial> | null = null;

  constructor(ctx: DurableObjectState, _env: Env) {
    this.ctx = ctx;
  }

  private ensureSchema(): void {
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS well_known_keys (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        kid TEXT NOT NULL,
        private_jwk TEXT NOT NULL,
        public_jwk TEXT NOT NULL,
        created_at INTEGER NOT NULL
      )
    `);
  }

  private async ensureKeypair(): Promise<LoadedKeyMaterial> {
    if (this.cached) return this.cached;
    if (!this.initPromise) {
      this.initPromise = this.loadOrCreateKeypair();
    }
    try {
      const material = await this.initPromise;
      this.cached = material;
      return material;
    } catch (err) {
      this.initPromise = null;
      throw err;
    }
  }

  private async loadOrCreateKeypair(): Promise<LoadedKeyMaterial> {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec<StoredKeyRow>(
        "SELECT kid, private_jwk, public_jwk, created_at FROM well_known_keys WHERE id = 1",
      )
      .toArray();

    if (rows.length > 0) {
      const row = rows[0];
      const privateJwk = JSON.parse(row.private_jwk) as JsonWebKey;
      const publicJwk = JSON.parse(row.public_jwk) as JsonWebKey & {
        kid: string;
        alg: string;
        use: string;
      };
      const privateKey = await crypto.subtle.importKey(
        "jwk",
        privateJwk,
        { name: "Ed25519" },
        false,
        ["sign"],
      );
      return {
        kid: row.kid,
        createdAt: Number(row.created_at),
        privateKey,
        publicJwk,
      };
    }

    const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const rawPrivateJwk = (await crypto.subtle.exportKey(
      "jwk",
      pair.privateKey,
    )) as JsonWebKey;
    const rawPublicJwk = (await crypto.subtle.exportKey(
      "jwk",
      pair.publicKey,
    )) as JsonWebKey;
    const kid = await computeJwkThumbprint(rawPublicJwk);
    const publicJwk: JsonWebKey & { kid: string; alg: string; use: string } = {
      kty: "OKP",
      crv: "Ed25519",
      x: rawPublicJwk.x,
      kid,
      alg: "EdDSA",
      use: "sig",
    };
    const createdAt = Math.floor(Date.now() / 1000);

    this.ctx.storage.sql.exec(
      `INSERT OR IGNORE INTO well_known_keys (id, kid, private_jwk, public_jwk, created_at)
       VALUES (1, ?, ?, ?, ?)`,
      kid,
      JSON.stringify(rawPrivateJwk),
      JSON.stringify(publicJwk),
      createdAt,
    );

    // Re-read row 1 to guarantee single-winner consistency across concurrent cold starts.
    const verified = this.ctx.storage.sql
      .exec<StoredKeyRow>(
        "SELECT kid, private_jwk, public_jwk, created_at FROM well_known_keys WHERE id = 1",
      )
      .toArray();

    if (verified.length > 0 && verified[0].kid !== kid) {
      const winner = verified[0];
      const winnerPriv = await crypto.subtle.importKey(
        "jwk",
        JSON.parse(winner.private_jwk) as JsonWebKey,
        { name: "Ed25519" },
        false,
        ["sign"],
      );
      return {
        kid: winner.kid,
        createdAt: Number(winner.created_at),
        privateKey: winnerPriv,
        publicJwk: JSON.parse(winner.public_jwk) as JsonWebKey & {
          kid: string;
          alg: string;
          use: string;
        },
      };
    }

    return {
      kid,
      createdAt,
      privateKey: pair.privateKey,
      publicJwk,
    };
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/internal/public-jwk") {
      const material = await this.ensureKeypair();
      const body: PublicKeyInfo = {
        kid: material.kid,
        thumbprint: material.kid,
        createdAt: material.createdAt,
        publicJwk: material.publicJwk,
        persisted: true,
      };
      return Response.json(body, {
        headers: { "cache-control": "no-store" },
      });
    }

    if (request.method === "POST" && url.pathname === "/internal/sign") {
      let parsed: unknown;
      try {
        parsed = await request.json();
      } catch {
        return Response.json({ error: "Invalid JSON payload" }, { status: 400 });
      }
      const payload =
        parsed && typeof parsed === "object" && "payload" in parsed
          ? (parsed as { payload?: unknown }).payload
          : null;
      if (typeof payload !== "string") {
        return Response.json(
          { error: "Expected string payload field" },
          { status: 400 },
        );
      }
      const material = await this.ensureKeypair();
      const rawBytes = new TextEncoder().encode(payload);
      const copy = new Uint8Array(rawBytes.byteLength);
      copy.set(rawBytes);
      const sigBuf = await crypto.subtle.sign(
        { name: "Ed25519" },
        material.privateKey,
        copy,
      );
      const result: SignResult = {
        kid: material.kid,
        thumbprint: material.kid,
        createdAt: material.createdAt,
        signatureB64: bytesToBase64(new Uint8Array(sigBuf)),
        publicJwk: material.publicJwk,
      };
      return Response.json(result, {
        headers: { "cache-control": "no-store" },
      });
    }

    return Response.json({ error: "Unknown KeyStore route" }, { status: 404 });
  }
}

export function createDoKeyProvider(env: Env): KeyProvider {
  const getStub = () => {
    const id = env.WELL_KNOWN_KEY_STORE.idFromName(SINGLETON_KEY_DO_NAME);
    return env.WELL_KNOWN_KEY_STORE.get(id);
  };

  return {
    async getPublicKeyInfo(): Promise<PublicKeyInfo> {
      const res = await getStub().fetch(
        new Request("https://key-store.internal/internal/public-jwk", {
          method: "GET",
        }),
      );
      if (!res.ok) {
        throw new Error(`KeyStore public-jwk failed with HTTP ${res.status}`);
      }
      return (await res.json()) as PublicKeyInfo;
    },

    async signPayload(payload: string): Promise<SignResult> {
      const res = await getStub().fetch(
        new Request("https://key-store.internal/internal/sign", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ payload }),
        }),
      );
      if (!res.ok) {
        throw new Error(`KeyStore sign failed with HTTP ${res.status}`);
      }
      return (await res.json()) as SignResult;
    },
  };
}

/**
 * Produce real RFC 9530 Content-Digest + RFC 9421 Ed25519 Signature headers
 * backed by the persistent WellKnownKeyStore Durable Object.
 */
export async function buildRfc9421Headers(opts: {
  keyProvider: KeyProvider;
  authority: string;
  path: string;
  bodyText: string;
  tag: string;
  includePath?: boolean;
  tamperSignature?: boolean;
}): Promise<Record<string, string>> {
  const keyInfo = await opts.keyProvider.getPublicKeyInfo();
  const contentDigest = await computeContentDigestHeader(opts.bodyText);
  const now = Math.floor(Date.now() / 1000);
  const expires = now + 300;
  const nonce = crypto.randomUUID().replace(/-/g, "");
  const components = opts.includePath === false
    ? ["@authority", "content-digest"]
    : ["@authority", "@path", "content-digest"];
  const compList = components.map((c) => `"${c}"`).join(" ");
  const sigParams =
    `(${compList});alg="ed25519";created=${now};expires=${expires};keyid="${keyInfo.thumbprint}";nonce="${nonce}";tag="${opts.tag}"`;

  const lines = components.map((comp) => {
    if (comp === "@authority") return `"@authority": ${opts.authority}`;
    if (comp === "@path") return `"@path": ${opts.path}`;
    if (comp === "content-digest") return `"content-digest": ${contentDigest}`;
    return `"${comp}": `;
  });
  lines.push(`"@signature-params": ${sigParams}`);
  const sigBase = lines.join("\n");

  const signed = await opts.keyProvider.signPayload(sigBase);
  let signatureB64 = signed.signatureB64;

  if (opts.tamperSignature) {
    const raw = atob(signatureB64);
    const bytes = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i += 1) {
      bytes[i] = raw.charCodeAt(i);
    }
    bytes[0] ^= 0xff;
    signatureB64 = bytesToBase64(bytes);
  }

  return {
    "content-digest": contentDigest,
    "signature-input": `sig1=${sigParams}`,
    signature: `sig1=:${signatureB64}:`,
  };
}
