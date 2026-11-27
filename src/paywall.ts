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
