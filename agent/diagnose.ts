// Isolates where a payment fails: our payment, the chain, or the facilitator.
// Needs the paywall (8787) and directory (8788) running, only to fetch the real terms.
//   npx tsx --env-file=.env agent/diagnose.ts                 (checks only, no money moves)
//   npx tsx --env-file=.env agent/diagnose.ts --settle        (also asks the facilitator to settle)
// Optional: FACILITATOR_URL=https://... to test another facilitator.
import { wrapFetchWithPayment } from "@x402/fetch";
import { x402Client } from "@x402/core/client";
import { ExactEvmScheme } from "@x402/evm/exact/client";
import { createPublicClient, http, parseAbi, formatUnits, type Hex } from "viem";
import { baseSepolia } from "viem/chains";
import { privateKeyToAccount } from "viem/accounts";
import { createRequestSigner, withSignature } from "./sign";

const { AGENT_PRIVATE_KEY, AGENT_JWK, API_URL, DIRECTORY_URL } = process.env;
const FACILITATOR_URL = process.env.FACILITATOR_URL ?? "https://x402.org/facilitator";
if (!AGENT_PRIVATE_KEY || !AGENT_JWK || !API_URL || !DIRECTORY_URL) throw new Error("Missing variables in .env");

const USDC_ABI = parseAbi([
  "function balanceOf(address) view returns (uint256)",
  "function authorizationState(address authorizer, bytes32 nonce) view returns (bool)",
  "function transferWithAuthorization(address from, address to, uint256 value, uint256 validAfter, uint256 validBefore, bytes32 nonce, bytes signature)",
]);

// 1. Produce a real signed payment for the paywall's terms, but DON'T send it to the paywall.
const signedFetch = withSignature(createRequestSigner(AGENT_JWK, DIRECTORY_URL));
const client = new x402Client();
client.register("eip155:*", new ExactEvmScheme(privateKeyToAccount(AGENT_PRIVATE_KEY as Hex)));
let header = "";
const capture: typeof fetch = async (input, init) => {
  const req = new Request(input, init);
  const h = req.headers.get("payment-signature");
  if (h) {
    header = h;
    return new Response("{}", { status: 200 }); // stop here: the paywall never sees the payment
  }
  return signedFetch(req); // first request: get the real 402 terms
};
await wrapFetchWithPayment(capture, client)(API_URL);
if (!header) throw new Error("No payment produced: is the paywall running and returning 402?");

const payload = JSON.parse(Buffer.from(header, "base64").toString());
const requirements = payload.accepted;
const auth = payload.payload.authorization;
const signature = payload.payload.signature as Hex;
const asset = requirements.asset as Hex;

console.log("Payment produced by the agent:");
console.log(`  from ${auth.from}\n  to   ${auth.to}\n  value ${auth.value} (${formatUnits(BigInt(auth.value), 6)} USDC)`);
console.log(`  valid ${new Date(Number(auth.validAfter) * 1000).toISOString()} → ${new Date(Number(auth.validBefore) * 1000).toISOString()}`);

// 2. Ask the chain directly (read-only, free).
const chain = createPublicClient({ chain: baseSepolia, transport: http() });
const balance = await chain.readContract({ address: asset, abi: USDC_ABI, functionName: "balanceOf", args: [auth.from] });
const nonceUsed = await chain.readContract({ address: asset, abi: USDC_ABI, functionName: "authorizationState", args: [auth.from, auth.nonce] });
console.log(`\nChain checks:`);
console.log(`  payer USDC balance: ${formatUnits(balance, 6)} ${balance >= BigInt(auth.value) ? "OK" : "TOO LOW"}`);
console.log(`  authorization nonce unused: ${!nonceUsed ? "OK" : "ALREADY USED"}`);

try {
  await chain.simulateContract({
    address: asset,
    abi: USDC_ABI,
    functionName: "transferWithAuthorization",
    args: [auth.from, auth.to, BigInt(auth.value), BigInt(auth.validAfter), BigInt(auth.validBefore), auth.nonce, signature],
    account: "0x000000000000000000000000000000000000dEaD", // anyone may submit it; that's the point of EIP-3009
  });
  console.log("  simulated transferWithAuthorization: OK (this payment WOULD settle on-chain)");
} catch (err: any) {
  console.log(`  simulated transferWithAuthorization: REVERTS → ${err.shortMessage ?? err.message}`);
}

// 3. Ask the facilitator directly, without our Worker in between.
const callFacilitator = async (path: "verify" | "settle") => {
  const res = await fetch(`${FACILITATOR_URL}/${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ x402Version: 2, paymentPayload: payload, paymentRequirements: requirements }),
  });
  return `${res.status} ${await res.text()}`;
};
console.log(`\nFacilitator (${FACILITATOR_URL}):`);
console.log(`  /verify → ${await callFacilitator("verify")}`);
if (process.argv.includes("--settle")) {
  console.log(`  /settle → ${await callFacilitator("settle")}`);
} else {
  console.log("  /settle → skipped (run with --settle to try a real 0.001 USDC settlement)");
}
