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

  // x402 v2 sends the terms base64-encoded in the PAYMENT-REQUIRED header.
  export function encodeHeader(obj: unknown): string {
	return btoa(JSON.stringify(obj));
  }


export type PaymentRequirements = ReturnType<typeof buildPaymentRequired>["accepts"][number];

export function decodeHeader<T = unknown>(value: string): T {
  return JSON.parse(atob(value)) as T;
}

// The client echoes the terms it accepted. We never trust that echo:
// we check it matches what WE offered, field by field.
export function matchesRequirements(accepted: any, offered: PaymentRequirements): boolean {
  if (!accepted) return false;
  const sameAddr = (a: unknown, b: string) =>
    typeof a === "string" && a.toLowerCase() === b.toLowerCase();

  return (
    accepted.scheme === offered.scheme &&
    accepted.network === offered.network &&
    accepted.amount === offered.amount &&
    sameAddr(accepted.asset, offered.asset) &&
    sameAddr(accepted.payTo, offered.payTo)
  );
}

