import { wrapFetchWithPayment } from "@x402/fetch";
import { x402Client } from "@x402/core/client";
import { ExactEvmScheme } from "@x402/evm/exact/client";
import { privateKeyToAccount } from "viem/accounts";
import { createRequestSigner, withSignature } from "./sign";

const { AGENT_PRIVATE_KEY, AGENT_JWK, API_URL, DIRECTORY_URL } = process.env;
if (!AGENT_PRIVATE_KEY || !AGENT_JWK || !API_URL || !DIRECTORY_URL) throw new Error("Missing variables in .env");

// 1. Payment wallet (secp256k1): signs EIP-3009 authorizations, i.e. spends USDC.
const signer = privateKeyToAccount(AGENT_PRIVATE_KEY as `0x${string}`);
console.log(`Agent address: ${signer.address}`);

// 2. Identity key (Ed25519): signs every HTTP request (Web Bot Auth).
const signedFetch = withSignature(createRequestSigner(AGENT_JWK, DIRECTORY_URL));

// 3. First, a plain (signed) request, to see the 402 ourselves.
const first = await signedFetch(API_URL);
console.log(`\nPlain request → ${first.status}`);
console.log(JSON.stringify(await first.json(), null, 2));

// 4. An x402-aware fetch: on 402 it signs an EIP-3009 authorization and retries.
const client = new x402Client();
client.register("eip155:*", new ExactEvmScheme(signer));
const payingFetch = wrapFetchWithPayment(signedFetch, client);

const paid = await payingFetch(API_URL);
console.log(`\nPaid request → ${paid.status}`);
console.log(JSON.stringify(await paid.json(), null, 2));

// 5. The receipt: base64 JSON with the on-chain transaction hash.
const receipt = paid.headers.get("payment-response");
if (receipt) {
  const settle = JSON.parse(Buffer.from(receipt, "base64").toString());
  console.log(`\nSettled on-chain: https://sepolia.basescan.org/tx/${settle.transaction}`);
}
