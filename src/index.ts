import { DurableObject } from "cloudflare:workers";
import { Hono } from "hono";
import {
	buildPaymentRequired,
	encodeHeader,
	decodeHeader,
	matchesRequirements,
  } from "./paywall";
import { verifyPayment, settlePayment } from "./facilitator";
import { verifyBotAuth } from "./botauth";

/**
 * Welcome to Cloudflare Workers! This is your first Durable Objects application.
 *
 * - Run `npm run dev` in your terminal to start a development server
 * - Open a browser tab at http://localhost:8787/ to see your Durable Object in action
 * - Run `npm run deploy` to publish your application
 *
 * Bind resources to your worker in `wrangler.jsonc`. After adding bindings, a type definition for the
 * `Env` object can be regenerated with `npm run cf-typegen`.
 *
 * Learn more at https://developers.cloudflare.com/durable-objects
 */

/** A Durable Object's behavior is defined in an exported Javascript class */
export class MyDurableObject extends DurableObject<Env> {
	/**
	 * The constructor is invoked once upon creation of the Durable Object, i.e. the first call to
	 * 	`DurableObjectStub::get` for a given identifier (no-op constructors can be omitted)
	 *
	 * @param ctx - The interface for interacting with Durable Object state
	 * @param env - The interface to reference bindings declared in wrangler.jsonc
	 */
	constructor(ctx: DurableObjectState, env: Env) {
		super(ctx, env);
	}

	/**
	 * The Durable Object exposes an RPC method sayHello which will be invoked when a Durable
	 *  Object instance receives a request from a Worker via the same method invocation on the stub
	 *
	 * @param name - The name provided to a Durable Object instance from a Worker
	 * @returns The greeting to be sent back to the Worker
	 */
	async sayHello(name: string): Promise<string> {
		return `Hello, ${name}!`;
	}
}

const app = new Hono<{ Bindings: Env }>();

// A 402 that re-sends the terms, with a reason the agent can log.
function paymentRequired(terms: ReturnType<typeof buildPaymentRequired>, error?: string) {
	const body = error ? { ...terms, error } : terms;
	return new Response(JSON.stringify(body), {
	  status: 402,
	  headers: {
		"content-type": "application/json",
		"PAYMENT-REQUIRED": encodeHeader(body),
	  },
	});
  }

  app.get("/premium", async (c) => {
	// 0. Identity first: unknown agents don't even get the price.
	const agent = await verifyBotAuth(c.req.raw, c.env.TRUSTED_AGENT_DIRECTORIES);
	if (!agent.ok) return c.json({ error: agent.reason }, agent.status);

	const terms = buildPaymentRequired(c.env, c.req.url);
	const offered = terms.accepts[0];

	// 1. No payment yet: send the terms.
	const header = c.req.header("payment-signature");
	if (!header) return paymentRequired(terms);

	// 2. Decode the payment. Garbage input is a client error (400), not a 402.
	let payload: any;
	try {
	  payload = decodeHeader(header);
	} catch {
	  return c.json({ error: "malformed PAYMENT-SIGNATURE header" }, 400);
	}

	// 3. Never trust the client's copy of the terms.
	if (!matchesRequirements(payload?.accepted, offered)) {
	  return paymentRequired(terms, "payment does not match the offered terms");
	}

	try {
	  // 4. Verify: signature, balance and terms, checked off-chain.
	  const verified = await verifyPayment(c.env, payload, offered);
	  if (!verified.isValid) {
		return paymentRequired(terms, verified.invalidReason ?? "invalid payment");
	  }

	  // 5. Settle: the facilitator submits the transfer on-chain.
	  const settled = await settlePayment(c.env, payload, offered);
	  if (!settled.success) {
		return paymentRequired(terms, settled.errorReason ?? "settlement failed");
	  }

	  // 6. Paid: serve the content, plus a receipt in PAYMENT-RESPONSE.
	  return c.json(
		{
		  content: "This is the premium content. Thanks for paying!",
		  payer: settled.payer,
		  transaction: settled.transaction,
		},
		200,
		{ "PAYMENT-RESPONSE": encodeHeader(settled) },
	  );
	} catch (err) {
	  // Facilitator unreachable or broken: our problem, not the client's.
	  console.error(err);
	  return c.json({ error: "payment facilitator unavailable" }, 502);
	}
  });

export default app;
