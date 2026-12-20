// Postgres store (works with Supabase, Neon, RDS...). Pass anything with
// query(text, params) => { rows, rowCount }, such as a `pg` Pool.
// Create the tables first with sql/postgres.sql from the repository.

const num = (v) => (v === null || v === undefined ? null : Number(v));

const credRow = (r) => r && {
  id: r.id, userId: r.user_id, publicKey: r.public_key, alg: Number(r.alg), signCount: num(r.sign_count),
  transports: (() => { try { return JSON.parse(r.transports || '[]'); } catch (_) { return []; } })(),
  createdAt: num(r.created_at),
};
const txRow = (r) => r && {
  id: r.id, userId: r.user_id, payee: r.payee, amount: num(r.amount), currency: r.currency.trim(), nonce: r.nonce,
  issuedAt: num(r.issued_at), expiresAt: num(r.expires_at), status: r.status, credentialId: r.credential_id,
  clientDataJSON: r.client_data_json, authenticatorData: r.authenticator_data, signature: r.signature,
  approvalHash: r.approval_hash, approvedAt: num(r.approved_at),
};
const blockRow = (r) => r && { index: num(r.idx), prevHash: r.prev_hash, approvalHash: r.approval_hash, txId: r.tx_id, createdAt: num(r.created_at), hash: r.hash };

export class PgStore {
  /** @param {{ query: (text: string, params?: any[]) => Promise<{ rows: any[], rowCount?: number|null }> }} db */
  constructor(db) {
    if (!db || typeof db.query !== 'function') throw new Error('PgStore needs a pg Pool or anything with query()');
    this.db = db;
  }
  async q(text, params) { return this.db.query(text, params); }

  async saveRegChallenge({ userId, challenge, expiresAt }) {
    await this.q(`insert into fourd_reg_challenges (user_id, challenge, expires_at) values ($1, $2, $3)
      on conflict (user_id) do update set challenge = excluded.challenge, expires_at = excluded.expires_at`, [userId, challenge, expiresAt]);
  }
  async takeRegChallenge(userId, challenge) {
    const { rows } = await this.q('delete from fourd_reg_challenges where user_id = $1 and challenge = $2 returning challenge, expires_at', [userId, challenge]);
    return rows[0] ? { challenge: rows[0].challenge, expiresAt: num(rows[0].expires_at) } : null;
  }
  async listCredentials(userId) {
    const { rows } = await this.q('select * from fourd_credentials where user_id = $1 order by created_at', [userId]);
    return rows.map(credRow);
  }
  async getCredential(id) {
    const { rows } = await this.q('select * from fourd_credentials where id = $1', [id]);
    return credRow(rows[0]) || null;
  }
  async saveCredential(c) {
    await this.q(`insert into fourd_credentials (id, user_id, public_key, alg, sign_count, transports, created_at)
      values ($1, $2, $3, $4, $5, $6, $7)`, [c.id, c.userId, c.publicKey, c.alg, c.signCount, JSON.stringify(c.transports || []), c.createdAt]);
  }
  async updateSignCount(id, n) { await this.q('update fourd_credentials set sign_count = $2 where id = $1', [id, n]); }
  async getSecret(userId) {
    const { rows } = await this.q('select hash, fails, locked_until from fourd_secrets where user_id = $1', [userId]);
    return rows[0] ? { userId, hash: rows[0].hash, fails: Number(rows[0].fails), lockedUntil: num(rows[0].locked_until) } : null;
  }
  async saveSecret({ userId, hash }) {
    await this.q(`insert into fourd_secrets (user_id, hash, fails, locked_until) values ($1, $2, 0, null)
      on conflict (user_id) do update set hash = excluded.hash, fails = 0, locked_until = null`, [userId, hash]);
  }
  async setSecretFails(userId, fails, lockedUntil) {
    await this.q('update fourd_secrets set fails = $2, locked_until = $3 where user_id = $1', [userId, fails, lockedUntil]);
  }
  async createTx(t) {
    await this.q(`insert into fourd_transactions (id, user_id, payee, amount, currency, nonce, issued_at, expires_at, status)
      values ($1, $2, $3, $4, $5, $6, $7, $8, 'pending')`, [t.id, t.userId, t.payee, t.amount, t.currency, t.nonce, t.issuedAt, t.expiresAt]);
  }
  async getTx(id) {
    const { rows } = await this.q('select * from fourd_transactions where id = $1', [id]);
    return txRow(rows[0]) || null;
  }
  async approveTx(id, d) {
    const r = await this.q(`update fourd_transactions set status = 'approved', approved_at = $2, credential_id = $3,
      client_data_json = $4, authenticator_data = $5, signature = $6, approval_hash = $7
      where id = $1 and status = 'pending'`, [id, d.approvedAt, d.credentialId, d.clientDataJSON, d.authenticatorData, d.signature, d.approvalHash]);
    return (r.rowCount ?? r.affectedRows ?? 0) === 1;
  }
  async lastBlock() {
    const { rows } = await this.q('select * from fourd_ledger order by idx desc limit 1');
    return blockRow(rows[0]) || null;
  }
  async insertBlock(b) {
    const r = await this.q(`insert into fourd_ledger (idx, prev_hash, approval_hash, tx_id, created_at, hash)
      values ($1, $2, $3, $4, $5, $6) on conflict do nothing`, [b.index, b.prevHash, b.approvalHash, b.txId, b.createdAt, b.hash]);
    return (r.rowCount ?? r.affectedRows ?? 0) === 1;
  }
  async listBlocks() {
    const { rows } = await this.q('select * from fourd_ledger order by idx');
    return rows.map(blockRow);
  }
}
