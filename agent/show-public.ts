// Prints the agent's public key (for the key directory) and its keyid.
// Run: npx tsx --env-file=.env agent/show-public.ts
import { jwkThumbprint, toPublicJwk } from "./keygen";

const raw = process.env.AGENT_JWK;
if (!raw) throw new Error("Missing AGENT_JWK: run with --env-file=.env");

// toPublicJwk keeps only crv, kty and x (never d) and throws if the key isn't Ed25519.
const publicJwk = toPublicJwk(JSON.parse(raw));

console.log(JSON.stringify(publicJwk)); // paste into directory/wrangler.jsonc as AGENT_PUBLIC_JWK
console.log(jwkThumbprint(publicJwk)); // the keyid the agent signs with
