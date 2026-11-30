import { generateKeyPairSync, createHash } from "node:crypto";
import { pathToFileURL } from "node:url";

// Public Ed25519 JWK: only the fields that are safe to publish (allowlist, never "copy minus d").
export function toPublicJwk(jwk: { kty?: string; crv?: string; x?: string }) {
  if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || !jwk.x) {
    throw new Error("expected an Ed25519 JWK");
  }
  return { crv: jwk.crv, kty: jwk.kty, x: jwk.x };
}

// RFC 7638 thumbprint: SHA-256 over the required members (crv, kty, x)
// in lexicographic order with no whitespace, base64url-encoded.
// Web Bot Auth uses it as the keyid.
export function jwkThumbprint(jwk: { kty?: string; crv?: string; x?: string }): string {
  const { crv, kty, x } = toPublicJwk(jwk);
  const canonical = JSON.stringify({ crv, kty, x });
  return createHash("sha256").update(canonical).digest("base64url");
}

// Only generate a key when run directly (so tests can import the helpers above).
if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  // Refuse to silently replace the agent's identity.
  if (process.env.AGENT_JWK) {
    console.error("AGENT_JWK is already set: running keygen again would create a new agent identity.");
    console.error("Remove it from .env first if you really want a new key.");
    process.exit(1);
  }

  const { privateKey } = generateKeyPairSync("ed25519");
  const privateJwk = privateKey.export({ format: "jwk" });
  const publicJwk = toPublicJwk(privateJwk);

  console.log("# Secret: add this line to .env (never commit it)");
  console.log(`AGENT_JWK=${JSON.stringify(privateJwk)}`);
  console.log();
  console.log("# Public JWK (safe to publish in the key directory)");
  console.log(JSON.stringify(publicJwk));
  console.log();
  console.log("# keyid (JWK thumbprint)");
  console.log(jwkThumbprint(publicJwk));
}
