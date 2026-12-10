import { DurableObject } from "cloudflare:workers";
import { createHash } from "node:crypto";
import { settlePayment, verifyPayment, type SettleResponse } from "./facilitator";
import type { PaymentRequirements } from "./paywall";

const GENESIS_HASH = "0".repeat(64);

export type PayResult =
  | { ok: true; receipt: SettleResponse; replayed: boolean }
  | { ok: false; status: 402 | 409 | 502; reason: string };

export type LedgerEntry = {
  seq: number;
  ts: number;
  keyid: string;
  payer: string;
  amount: string;
  asset: string;
  network: string;
  tx: string;
  payment_key: string;
  prev_hash: string;
  hash: string;
};

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");

// The hash covers the previous hash and every field, in a fixed order.
function entryHash(prev: string, e: Omit<LedgerEntry, "seq" | "prev_hash" | "hash">): string {
  return sha256(JSON.stringify([prev, e.ts, e.keyid, e.payer, e.amount, e.asset, e.network, e.tx, e.payment_key]));
}

/**
 * One Meter per seller. A Durable Object runs as a single instance, so it is
 * the one place that can answer "have I seen this nonce / this payment before?"
 * for every copy of the Worker around the world.
 */
export class Meter extends DurableObject<Env> {
  // Payments currently being settled, so concurrent retries wait instead of settling twice.
  private inflight = new Map<string, Promise<PayResult>>();

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    const sql = ctx.storage.sql;
    sql.exec(`CREATE TABLE IF NOT EXISTS nonces (
      nonce TEXT PRIMARY KEY, expires INTEGER NOT NULL)`);
    sql.exec(`CREATE TABLE IF NOT EXISTS payments (
      key TEXT PRIMARY KEY, keyid TEXT NOT NULL, state TEXT NOT NULL,
      receipt TEXT, created_at INTEGER NOT NULL)`);
    sql.exec(`CREATE TABLE IF NOT EXISTS ledger (
      seq INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, keyid TEXT NOT NULL,
      payer TEXT NOT NULL, amount TEXT NOT NULL, asset TEXT NOT NULL, network TEXT NOT NULL,
      tx TEXT NOT NULL, payment_key TEXT NOT NULL UNIQUE, prev_hash TEXT NOT NULL, hash TEXT NOT NULL)`);
  }

  /** Replay protection: each Web Bot Auth nonce is accepted once, until its signature expires. */
  useNonce(nonce: string, expires: number): boolean {
    const sql = this.ctx.storage.sql;
    sql.exec("DELETE FROM nonces WHERE expires < ?", Math.floor(Date.now() / 1000));
    if (sql.exec("SELECT 1 FROM nonces WHERE nonce = ?", nonce).toArray().length > 0) return false;
    sql.exec("INSERT INTO nonces (nonce, expires) VALUES (?, ?)", nonce, expires);
    return true;
  }

  /**
   * Charge a payment exactly once.
   * - first time: verify + settle with the facilitator, then record it and append to the ledger
   * - same payment again (a retry after a lost response): return the stored receipt, no new charge
   * - same payment from a different agent: refuse (the payment is bound to the agent that used it first)
   */
  async pay(key: string, keyid: string, payload: unknown, offered: PaymentRequirements): Promise<PayResult> {
    const existing = this.ctx.storage.sql
      .exec<{ keyid: string; state: string; receipt: string | null }>(
        "SELECT keyid, state, receipt FROM payments WHERE key = ?",
        key,
      )
      .toArray()[0];

    if (existing && existing.keyid !== keyid) {
      return { ok: false, status: 409, reason: "payment already used by another agent" };
    }
    if (existing?.state === "served" && existing.receipt) {
      return { ok: true, receipt: JSON.parse(existing.receipt), replayed: true };
    }

    // Someone is settling this exact payment right now: wait for their result.
    const running = this.inflight.get(key);
    if (running) {
      const result = await running;
      return result.ok ? { ...result, replayed: true } : result;
    }

    const attempt = this.settleOnce(key, keyid, payload, offered, existing !== undefined);
    this.inflight.set(key, attempt);
    try {
      return await attempt;
    } finally {
      this.inflight.delete(key);
    }
  }

  private async settleOnce(
    key: string,
    keyid: string,
    payload: unknown,
    offered: PaymentRequirements,
    resumingCrashedAttempt: boolean,
  ): Promise<PayResult> {
    const sql = this.ctx.storage.sql;

    // Record the attempt BEFORE talking to the facilitator, so a crash leaves a trace.
    // (This runs synchronously, before the first await, so no other request can slip in.)
    sql.exec(
      "INSERT INTO payments (key, keyid, state, created_at) VALUES (?, ?, 'pending', ?) ON CONFLICT(key) DO NOTHING",
      key,
      keyid,
      Date.now(),
    );
    const forget = () => sql.exec("DELETE FROM payments WHERE key = ? AND state = 'pending'", key);

    // 1. Verify. Nothing has happened on-chain yet, so on failure we forget the attempt.
    let verified;
    try {
      verified = await verifyPayment(this.env, payload, offered);
    } catch (err) {
      forget();
      return { ok: false, status: 502, reason: "payment facilitator unavailable" };
    }
    if (!verified.isValid) {
      if (resumingCrashedAttempt) {
        // A previous attempt died mid-settlement; the chain may already have the transfer.
        return { ok: false, status: 409, reason: "payment may already be settled; needs reconciliation" };
      }
      forget();
      return { ok: false, status: 402, reason: verified.invalidReason ?? "invalid payment" };
    }

    // 2. Settle. If the call itself fails we DON'T know whether the transfer happened,
    //    so we keep the 'pending' row: a retry will try again and the chain's nonce
    //    check guarantees the money moves at most once.
    let settled: SettleResponse;
    try {
      settled = await settlePayment(this.env, payload, offered);
    } catch (err) {
      return { ok: false, status: 502, reason: "settlement outcome unknown; retry with the same payment" };
    }
    if (!settled.success) {
      forget();
      return { ok: false, status: 402, reason: settled.errorReason ?? "settlement failed" };
    }

    // 3. Paid. Store the receipt and append to the ledger in ONE transaction:
    //    either both happen or neither does.
    this.ctx.storage.transactionSync(() => {
      sql.exec("UPDATE payments SET state = 'served', receipt = ? WHERE key = ?", JSON.stringify(settled), key);
      this.appendToLedger({
        ts: Date.now(),
        keyid,
        payer: settled.payer ?? "",
        amount: offered.amount,
        asset: offered.asset,
        network: offered.network,
        tx: settled.transaction,
        payment_key: key,
      });
    });
    return { ok: true, receipt: settled, replayed: false };
  }

  private appendToLedger(e: Omit<LedgerEntry, "seq" | "prev_hash" | "hash">): void {
    const sql = this.ctx.storage.sql;
    const last = sql.exec<{ hash: string }>("SELECT hash FROM ledger ORDER BY seq DESC LIMIT 1").toArray()[0];
    const prev = last?.hash ?? GENESIS_HASH;
    sql.exec(
      `INSERT INTO ledger (ts, keyid, payer, amount, asset, network, tx, payment_key, prev_hash, hash)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      e.ts, e.keyid, e.payer, e.amount, e.asset, e.network, e.tx, e.payment_key, prev, entryHash(prev, e),
    );
  }

  listLedger(limit = 50): LedgerEntry[] {
    return this.ctx.storage.sql
      .exec<LedgerEntry>("SELECT * FROM ledger ORDER BY seq DESC LIMIT ?", limit)
      .toArray();
  }

  /** Recomputes every hash: any edited, deleted or reordered entry breaks the chain. */
  verifyLedger(): { ok: boolean; entries: number; brokenAt?: number } {
    let prev = GENESIS_HASH;
    let entries = 0;
    for (const e of this.ctx.storage.sql.exec<LedgerEntry>("SELECT * FROM ledger ORDER BY seq ASC")) {
      if (e.prev_hash !== prev || entryHash(prev, e) !== e.hash) return { ok: false, entries, brokenAt: e.seq };
      prev = e.hash;
      entries++;
    }
    return { ok: true, entries };
  }
}
