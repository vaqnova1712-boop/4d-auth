// In-memory store for development and tests. Data is lost on restart.
export class MemoryStore {
  constructor() {
    this.reg = new Map();
    this.creds = new Map();
    this.secrets = new Map();
    this.txs = new Map();
    this.blocks = [];
  }
  async saveRegChallenge(c) { this.reg.set(c.userId, { ...c }); }
  async takeRegChallenge(userId, challenge) {
    const c = this.reg.get(userId);
    if (!c || c.challenge !== challenge) return null;
    this.reg.delete(userId);
    return c;
  }
  async listCredentials(userId) { return [...this.creds.values()].filter((c) => c.userId === userId).map((c) => ({ ...c })); }
  async getCredential(id) { const c = this.creds.get(id); return c ? { ...c } : null; }
  async saveCredential(c) { this.creds.set(c.id, { ...c }); }
  async updateSignCount(id, n) { const c = this.creds.get(id); if (c) c.signCount = n; }
  async getSecret(userId) { const s = this.secrets.get(userId); return s ? { ...s } : null; }
  async saveSecret({ userId, hash }) { this.secrets.set(userId, { userId, hash, fails: 0, lockedUntil: null }); }
  async setSecretFails(userId, fails, lockedUntil) { const s = this.secrets.get(userId); if (s) Object.assign(s, { fails, lockedUntil }); }
  async createTx(tx) { this.txs.set(tx.id, { ...tx }); }
  async getTx(id) { const t = this.txs.get(id); return t ? { ...t } : null; }
  async approveTx(id, data) {
    const t = this.txs.get(id);
    if (!t || t.status !== 'pending') return false;
    Object.assign(t, data, { status: 'approved' });
    return true;
  }
  async lastBlock() { return this.blocks.length ? { ...this.blocks[this.blocks.length - 1] } : null; }
  async insertBlock(b) {
    if (b.index !== this.blocks.length + 1) return false;
    this.blocks.push({ ...b });
    return true;
  }
  async listBlocks() { return this.blocks.map((b) => ({ ...b })); }
}
