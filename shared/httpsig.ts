// HTTP Message Signatures (RFC 9421), the small subset Web Bot Auth needs.
// Pure TypeScript with no Node or Workers APIs, so the agent (signer) and the
// paywall Worker (verifier) build the signature base with the SAME code.

export const LABEL = "sig1";

export interface SignatureParams {
  created: number; // Unix seconds
  expires: number; // Unix seconds
  keyid: string; // RFC 7638 JWK thumbprint of the agent's public key
  alg: "ed25519";
  nonce: string; // random, single use (replay protection)
  tag: "web-bot-auth";
}

// The value of Signature-Input (after "sig1=") and the last line of the
// signature base. Built ONCE and reused, so both copies are identical.
export function serializeSignatureParams(components: string[], p: SignatureParams): string {
  const list = `(${components.map((c) => `"${c}"`).join(" ")})`;
  return (
    `${list};created=${p.created};expires=${p.expires};keyid="${p.keyid}"` +
    `;alg="${p.alg}";nonce="${p.nonce}";tag="${p.tag}"`
  );
}

// The value of one covered component, read from the request.
export function componentValue(name: string, url: URL, headers: Headers): string {
  if (name === "@target-uri") return url.href;
  if (name === "@authority") return url.host.toLowerCase();
  if (name.startsWith("@")) throw new Error(`unsupported derived component: ${name}`);
  const value = headers.get(name); // Headers joins repeated fields with ", " (as RFC 9421 wants)
  if (value === null) throw new Error(`covered header is missing: ${name}`);
  return value.trim();
}

// RFC 9421 §2.5: one line per component, then @signature-params.
// Lines are joined with "\n", with no newline after the last one.
export function buildSignatureBase(
  components: string[],
  valueOf: (component: string) => string,
  signatureParams: string,
): string {
  const lines = components.map((c) => `"${c}": ${valueOf(c)}`);
  lines.push(`"@signature-params": ${signatureParams}`);
  return lines.join("\n");
}
