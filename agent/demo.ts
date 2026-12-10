// Demo of the guarantees: run with the paywall (8787) and directory (8788) up.
// npx tsx --env-file=.env agent/demo.ts
import { wrapFetchWithPayment } from "@x402/fetch";
import { x402Client } from "@x402/core/client";
import { ExactEvmScheme } from "@x402/evm/exact/client";
import { privateKeyToAccount } from "viem/accounts";
import { createRequestSigner, withSignature } from "./sign";

const { AGENT_PRIVATE_KEY, AGENT_JWK, API_URL, DIRECTORY_URL } = process.env;
if (!AGENT_PRIVATE_KEY || !AGENT_JWK || !API_URL || !DIRECTORY_URL) throw new Error("Missing variables in .env");

const signRequest = createRequestSigner(AGENT_JWK, DIRECTORY_URL);
const signedFetch = withSignature(signRequest);
const client = new x402Client();
client.register("eip155:*", new ExactEvmScheme(privateKeyToAccount(AGENT_PRIVATE_KEY as `0x${string}`)));

const show = async (title: string, res: Response) => {
  const body: any = await res.json();
  console.log(`\n▶ ${title}\n  ${res.status}  ${body.error ?? `replayed=${body.replayed}  tx=${body.transaction}`}`);
};

// 0. Unsigned request: rejected before any price is shown.
await show("Unsigned request", await fetch(API_URL));

// 1. Pay normally, but keep a copy of the payment header we sent.
let payment = "";
const keepPayment: typeof fetch = async (input, init) => {
  const req = new Request(input, init);
  payment = req.headers.get("payment-signature") ?? payment;
  return signedFetch(req);
};
await show("Signed agent pays", await wrapFetchWithPayment(keepPayment, client)(API_URL));

// 2. The response was "lost": retry with the SAME payment. Served again, no second charge.
await show("Retry with the same payment", await signedFetch(API_URL, { headers: { "payment-signature": payment } }));

// 3. An attacker replays a captured request byte for byte. Rejected (nonce already used).
const captured = new Headers({ "payment-signature": payment });
signRequest(new URL(API_URL), captured);
await fetch(API_URL, { headers: captured });
await show("Captured request replayed", await fetch(API_URL, { headers: captured }));
