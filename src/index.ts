import { Hono } from "hono";
import { timingSafeEqual } from "node:crypto";
import { verifyBotAuth } from "./botauth";
import {
  buildPaymentRequired,
  claimedPayer,
  decodeHeader,
  encodeHeader,
  matchesRequirements,
  paymentKey,
} from "./paywall";

export { Meter } from "./meter";

const app = new Hono<{ Bindings: Env }>();

// One Meter (Durable Object) per seller address.
const meterFor = (env: Env) => env.METER.get(env.METER.idFromName(env.PAY_TO));

// A 402 that re-sends the terms, with a reason the agent can log.
function paymentRequired(terms: ReturnType<typeof buildPaymentRequired>, error?: string) {
  const body = error ? { ...terms, error } : terms;
  return new Response(JSON.stringify(body), {
    status: 402,
    headers: { "content-type": "application/json", "PAYMENT-REQUIRED": encodeHeader(body) },
  });
}

app.get("/premium", async (c) => {
  // 0. Identity first: unknown agents don't even get the price.
  const agent = await verifyBotAuth(c.req.raw, c.env.TRUSTED_AGENT_DIRECTORIES);
  if (!agent.ok) return c.json({ error: agent.reason }, agent.status);

  // 1. Replay protection: a signed request is accepted once.
  const meter = meterFor(c.env);
  if (!(await meter.useNonce(agent.nonce, agent.expires))) {
    return c.json({ error: "replayed request (nonce already used)" }, 401);
  }

  const terms = buildPaymentRequired(c.env, c.req.url);
  const offered = terms.accepts[0];

  // 2. No payment yet: send the terms.
  const header = c.req.header("payment-signature");
  if (!header) return paymentRequired(terms);

  // 3. Decode the payment. Garbage input is a client error (400), not a 402.
  let payload: any;
  try {
    payload = decodeHeader(header);
  } catch {
    return c.json({ error: "malformed PAYMENT-SIGNATURE header" }, 400);
  }

  // 4. Never trust the client's copy of the terms, and refuse paying yourself.
  if (!matchesRequirements(payload?.accepted, offered)) {
    return paymentRequired(terms, "payment does not match the offered terms");
  }
  if (claimedPayer(payload)?.toLowerCase() === offered.payTo.toLowerCase()) {
    return paymentRequired(terms, "payer and payee are the same address");
  }

  // 5. Charge exactly once (the Meter verifies, settles and records).
  const result = await meter.pay(paymentKey(offered, payload), agent.keyid, payload, offered);
  if (!result.ok) {
    return result.status === 402
      ? paymentRequired(terms, result.reason)
      : c.json({ error: result.reason }, result.status);
  }

  // 6. Paid (now or before): serve the content, plus the receipt.
  return c.json(
    {
      content: "This is the premium content. Thanks for paying!",
      agent: agent.keyid,
      payer: result.receipt.payer,
      transaction: result.receipt.transaction,
      replayed: result.replayed, // true = already paid, served again without a new charge
    },
    200,
    { "PAYMENT-RESPONSE": encodeHeader(result.receipt) },
  );
});

// Seller-only views of the ledger (Authorization: Bearer <LEDGER_TOKEN>).
function isSeller(authorization: string | undefined, token: string): boolean {
  const given = new TextEncoder().encode(authorization ?? "");
  const expected = new TextEncoder().encode(`Bearer ${token}`);
  return given.length === expected.length && timingSafeEqual(given, expected);
}

app.get("/ledger", async (c) => {
  if (!isSeller(c.req.header("authorization"), c.env.LEDGER_TOKEN)) return c.json({ error: "unauthorized" }, 401);
  return c.json(await meterFor(c.env).listLedger());
});

app.get("/ledger/verify", async (c) => {
  if (!isSeller(c.req.header("authorization"), c.env.LEDGER_TOKEN)) return c.json({ error: "unauthorized" }, 401);
  return c.json(await meterFor(c.env).verifyLedger());
});

export default app;
