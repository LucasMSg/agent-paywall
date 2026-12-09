import { createPrivateKey, randomBytes, sign } from "node:crypto";
import { jwkThumbprint, toPublicJwk } from "./keygen";
import {
  LABEL,
  buildSignatureBase,
  componentValue,
  serializeSignatureParams,
} from "../shared/httpsig";

const SIGNATURE_TTL_SECONDS = 60;

// Returns a function that adds Web Bot Auth headers to a request's headers.
export function createRequestSigner(privateJwkJson: string, directoryUrl: string) {
  const jwk = JSON.parse(privateJwkJson);
  const privateKey = createPrivateKey({ key: jwk, format: "jwk" });
  const keyid = jwkThumbprint(toPublicJwk(jwk));

  return function signRequest(url: URL, headers: Headers): void {
    // Where verifiers find our public key (structured-field string: quotes included).
    headers.set("signature-agent", `"${directoryUrl}"`);

    // What we sign: the exact URL, the directory pointer, and the payment if there is one.
    const components = ["@target-uri", "signature-agent"];
    if (headers.has("payment-signature")) components.push("payment-signature");

    const created = Math.floor(Date.now() / 1000);
    const params = serializeSignatureParams(components, {
      created,
      expires: created + SIGNATURE_TTL_SECONDS,
      keyid,
      alg: "ed25519",
      nonce: randomBytes(32).toString("base64"),
      tag: "web-bot-auth",
    });

    const base = buildSignatureBase(components, (c) => componentValue(c, url, headers), params);
    const signature = sign(null, Buffer.from(base), privateKey).toString("base64"); // Ed25519: algorithm is null

    headers.set("signature-input", `${LABEL}=${params}`);
    headers.set("signature", `${LABEL}=:${signature}:`);
  };
}

// Wraps fetch so EVERY request it sends is signed, including the retry that
// @x402/fetch makes with the payment-signature header.
export function withSignature(
  signRequest: (url: URL, headers: Headers) => void,
  baseFetch: typeof fetch = fetch,
): typeof fetch {
  return async (input, init) => {
    const request = new Request(input, init);
    const headers = new Headers(request.headers);
    signRequest(new URL(request.url), headers);
    return baseFetch(new Request(request, { headers }));
  };
}
