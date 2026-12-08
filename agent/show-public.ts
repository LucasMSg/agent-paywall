// little helper to get keys
import "dotenv/config";
import {toPublicJwk, jwkThumbprint} from "./keygen";

const raw = process.env.AGENT_JWK;
if (!raw) throw new Error("Missing env variable: AGENT_JWK");

const jwk = JSON.parse(raw) as { kty?: string; crv?: string; x?: string; d?: string };

if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || !jwk.x) {
	throw new Error("AGENT_JWK is not a valid Ed25519 JWK");
  }

console.log(JSON.stringify(toPublicJwk(jwk)));
console.log(jwkThumbprint(jwk));
