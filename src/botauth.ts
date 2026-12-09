// Web Bot Auth verification for the paywall Worker.
// Uses only Web APIs (fetch, crypto.subtle), so it runs in Workers.
import { LABEL, buildSignatureBase, componentValue } from "../shared/httpsig";

const DIRECTORY_PATH = "/.well-known/http-message-signatures-directory";
const MAX_SIGNATURE_LIFETIME_SECONDS = 300; // reject signatures valid for "forever"
const CLOCK_SKEW_SECONDS = 5; // tolerate small clock differences
const DIRECTORY_TIMEOUT_MS = 2000; // a slow directory must not hang the paywall

export type BotAuthResult =
  | { ok: true; keyid: string; directory: string; nonce: string; expires: number }
  | { ok: false; status: 401 | 403; reason: string };

interface ParsedSignatureInput {
  components: string[];
  params: Record<string, string | number>;
  raw: string; // the exact serialized value after "sig1=" (last line of the signature base)
}

// Parses `sig1=("a" "b");created=1;keyid="x";...` for our label only.
// A deliberately strict subset of RFC 8941 structured fields: anything else is rejected.
export function parseSignatureInput(header: string): ParsedSignatureInput | null {
  const prefix = `${LABEL}=`;
  if (!header.startsWith(prefix)) return null;
  const raw = header.slice(prefix.length);

  const list = raw.match(/^\(((?:"[^"\\]*"(?: "[^"\\]*")*)?)\)((?:;[a-z][a-z0-9_.*-]*=(?:\d+|"[^"\\]*"))*)$/);
  if (!list) return null;

  const components = list[1] ? list[1].split(" ").map((c) => c.slice(1, -1)) : [];
  const params: Record<string, string | number> = {};
  for (const [, key, num, str] of list[2].matchAll(/;([a-z][a-z0-9_.*-]*)=(?:(\d+)|"([^"\\]*)")/g)) {
    if (key in params) return null; // duplicate parameter
    params[key] = num !== undefined ? Number(num) : str;
  }
  return { components, params, raw };
}

// `sig1=:base64:` -> bytes
function parseSignature(header: string): Uint8Array | null {
  const m = header.match(new RegExp(`^${LABEL}=:([A-Za-z0-9+/]+={0,2}):$`));
  if (!m) return null;
  return Uint8Array.from(atob(m[1]), (ch) => ch.charCodeAt(0));
}

// `"https://agent.example"` -> https://agent.example (structured-field string)
function parseSignatureAgent(header: string): string | null {
  const m = header.match(/^"([^"\\]*)"$/);
  return m ? m[1] : null;
}

// RFC 7638 thumbprint with Web Crypto (same result as the agent's Node version).
export async function jwkThumbprint(jwk: { crv: string; kty: string; x: string }): Promise<string> {
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x });
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonical));
  return btoa(String.fromCharCode(...new Uint8Array(digest)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

// Fetches the agent's directory and returns the key whose thumbprint equals keyid.
async function findKey(directory: string, keyid: string) {
  let res: Response;
  try {
    res = await fetch(new URL(DIRECTORY_PATH, directory), {
      signal: AbortSignal.timeout(DIRECTORY_TIMEOUT_MS),
      headers: { accept: "application/http-message-signatures-directory+json" },
    });
  } catch {
    return null; // unreachable or too slow
  }
  if (!res.ok) return null;

  let body: unknown;
  try {
    body = await res.json();
  } catch {
    return null;
  }
  const keys = (body as { keys?: unknown }).keys;
  if (!Array.isArray(keys)) return null;

  for (const k of keys) {
    if (k?.kty !== "OKP" || k?.crv !== "Ed25519" || typeof k?.x !== "string") continue;
    if ((await jwkThumbprint(k)) === keyid) return { kty: k.kty, crv: k.crv, x: k.x };
  }
  return null;
}

export async function verifyBotAuth(
  request: Request,
  trustedDirectories: string[],
  now = Math.floor(Date.now() / 1000),
): Promise<BotAuthResult> {
  const fail = (status: 401 | 403, reason: string): BotAuthResult => ({ ok: false, status, reason });
  const h = request.headers;

  // 1. The three headers must be present and well-formed.
  const inputHeader = h.get("signature-input");
  const signatureHeader = h.get("signature");
  const agentHeader = h.get("signature-agent");
  if (!inputHeader || !signatureHeader || !agentHeader) return fail(401, "request is not signed");

  const input = parseSignatureInput(inputHeader);
  const signature = parseSignature(signatureHeader);
  const directory = parseSignatureAgent(agentHeader);
  if (!input || !signature || !directory) return fail(401, "malformed signature headers");

  // 2. Parameters required by Web Bot Auth.
  const { created, expires, keyid, nonce, tag, alg } = input.params;
  if (tag !== "web-bot-auth") return fail(401, "wrong signature tag");
  if (alg !== undefined && alg !== "ed25519") return fail(401, "unsupported algorithm");
  if (typeof keyid !== "string" || typeof nonce !== "string") return fail(401, "missing keyid or nonce");
  if (typeof created !== "number" || typeof expires !== "number") return fail(401, "missing created or expires");

  // 3. Freshness: not from the future, not expired, not valid for too long.
  if (created > now + CLOCK_SKEW_SECONDS) return fail(401, "signature created in the future");
  if (expires <= now) return fail(401, "signature expired");
  if (expires - created > MAX_SIGNATURE_LIFETIME_SECONDS) return fail(401, "signature lifetime too long");

  // 4. Our policy on WHAT must be signed.
  const covers = (c: string) => input.components.includes(c);
  if (!covers("@target-uri")) return fail(401, "signature must cover @target-uri");
  if (!covers("signature-agent")) return fail(401, "signature must cover signature-agent");
  if (h.has("payment-signature") && !covers("payment-signature")) {
    return fail(401, "signature must cover payment-signature"); // binds the payment to this agent
  }

  // 5. Only fetch keys from directories we trust (no SSRF, no slow/hostile servers).
  if (!trustedDirectories.includes(directory)) return fail(403, "untrusted agent directory");

  // 6. Find the agent's public key and verify the signature.
  const jwk = await findKey(directory, keyid);
  if (!jwk) return fail(401, "signing key not found in agent directory");

  let base: string;
  try {
    base = buildSignatureBase(input.components, (c) => componentValue(c, new URL(request.url), h), input.raw);
  } catch {
    return fail(401, "covered component missing");
  }

  const key = await crypto.subtle.importKey("jwk", jwk, { name: "Ed25519" }, false, ["verify"]);
  const valid = await crypto.subtle.verify("Ed25519", key, signature, new TextEncoder().encode(base));
  if (!valid) return fail(401, "invalid signature");

  return { ok: true, keyid, directory, nonce, expires };
}
