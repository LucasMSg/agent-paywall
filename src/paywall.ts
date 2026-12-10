import { createHash } from "node:crypto";

export function buildPaymentRequired(env: Env, resourceUrl: string) {
  return {
    x402Version: 2,
    error: "PAYMENT-SIGNATURE header is required",
    resource: {
      url: resourceUrl,
      description: "Premium content for paying agents",
      mimeType: "application/json",
    },
    accepts: [
      {
        scheme: "exact",
        network: env.NETWORK,
        amount: env.PRICE_ATOMIC,
        asset: env.USDC_ADDRESS,
        payTo: env.PAY_TO,
        maxTimeoutSeconds: 60,
        extra: { name: "USDC", version: "2" },
      },
    ],
    extensions: {},
  };
}

export type PaymentRequirements = ReturnType<typeof buildPaymentRequired>["accepts"][number];

export function encodeHeader(obj: unknown): string {
  return btoa(JSON.stringify(obj));
}

export function decodeHeader<T = unknown>(value: string): T {
  return JSON.parse(atob(value)) as T;
}

export function matchesRequirements(accepted: any, offered: PaymentRequirements): boolean {
  if (!accepted) return false;
  const sameAddr = (a: unknown, b: string) => typeof a === "string" && a.toLowerCase() === b.toLowerCase();
  return (
    accepted.scheme === offered.scheme &&
    accepted.network === offered.network &&
    accepted.amount === offered.amount &&
    sameAddr(accepted.asset, offered.asset) &&
    sameAddr(accepted.payTo, offered.payTo)
  );
}

// The identity of a payment, used as the idempotency key.
// For EIP-3009 payments the chain itself guarantees (payer, nonce) is unique,
// so the key is derived from exactly that: the same authorization always maps
// to the same key, however the client encodes the header.
export function paymentKey(offered: PaymentRequirements, payload: any): string {
  const auth = payload?.payload?.authorization;
  const material =
    typeof auth?.from === "string" && typeof auth?.nonce === "string"
      ? [offered.network, offered.asset, auth.from, auth.nonce].join("|").toLowerCase()
      : JSON.stringify(payload?.payload ?? payload); // fallback for other payment schemes
  return createHash("sha256").update(material).digest("hex");
}

// The payer address the client claims in its authorization (checked again by the facilitator).
export function claimedPayer(payload: any): string | undefined {
  const from = payload?.payload?.authorization?.from;
  return typeof from === "string" ? from : undefined;
}
