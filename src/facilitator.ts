import type { PaymentRequirements } from "./paywall";

export interface VerifyResponse {
  isValid: boolean;
  invalidReason?: string;
  payer?: string;
}

export interface SettleResponse {
  success: boolean;
  errorReason?: string;
  transaction: string; // tx hash on Base Sepolia
  network: string;
  payer?: string;
}

async function callFacilitator<T>(
  env: Env,
  path: "verify" | "settle",
  paymentPayload: unknown,
  paymentRequirements: PaymentRequirements,
): Promise<T> {
  const res = await fetch(`${env.FACILITATOR_URL}/${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ x402Version: 2, paymentPayload, paymentRequirements }),
  });
  if (!res.ok) {
    throw new Error(`facilitator /${path} returned ${res.status}: ${await res.text()}`);
  }
  return res.json<T>();
}

export const verifyPayment = (env: Env, payload: unknown, req: PaymentRequirements) =>
  callFacilitator<VerifyResponse>(env, "verify", payload, req);

export const settlePayment = (env: Env, payload: unknown, req: PaymentRequirements) =>
  callFacilitator<SettleResponse>(env, "settle", payload, req);
