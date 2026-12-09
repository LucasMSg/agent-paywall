// Self-check: sign a request, then verify it the way the paywall will.
// Run: npx tsx --env-file=.env agent/selfcheck.ts
import { createPublicKey, verify } from "node:crypto";
import { createRequestSigner } from "./sign";
import { LABEL, buildSignatureBase, componentValue } from "../shared/httpsig";

function verifyRequest(url: URL, headers: Headers, publicKey: ReturnType<typeof createPublicKey>) {
  const params = headers.get("signature-input")!.slice(`${LABEL}=`.length);
  const components = params
    .slice(1, params.indexOf(")"))
    .split(" ")
    .map((c) => c.slice(1, -1));
  const signature = headers.get("signature")!.match(/^sig1=:(.+):$/)![1];
  const base = buildSignatureBase(components, (c) => componentValue(c, url, headers), params);
  return { ok: verify(null, Buffer.from(base), publicKey, Buffer.from(signature, "base64")), base };
}

const jwkJson = process.env.AGENT_JWK;
if (!jwkJson) throw new Error("Set AGENT_JWK in .env");
const publicKey = createPublicKey({ key: JSON.parse(jwkJson), format: "jwk" });
const signRequest = createRequestSigner(jwkJson, "http://localhost:8788");

const url = new URL("http://localhost:8787/premium");
const headers = new Headers({ "payment-signature": "eyJleGFtcGxlIjoicGF5bWVudCJ9" });
signRequest(url, headers);

console.log("Headers sent:");
for (const name of ["signature-agent", "signature-input", "signature"]) {
  console.log(`  ${name}: ${headers.get(name)}`);
}

const good = verifyRequest(url, headers, publicKey);
console.log(`\nSignature base:\n${good.base}\n`);
console.log(`Untouched request verifies:      ${good.ok ? "PASS" : "FAIL"}`);

const tampered = new Headers(headers);
tampered.set("payment-signature", "eyJleGFtcGxlIjoicGF5bWVudCJ8");
const bad = verifyRequest(url, tampered, publicKey);
console.log(`Tampered payment is rejected:    ${!bad.ok ? "PASS" : "FAIL"}`);

const otherUrl = verifyRequest(new URL("http://localhost:8787/other"), headers, publicKey);
console.log(`Signature can't move to /other:  ${!otherUrl.ok ? "PASS" : "FAIL"}`);
