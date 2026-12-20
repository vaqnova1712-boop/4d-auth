// 4D Auth server core. Implements PROTOCOL.md on top of any store.
import { randomBytes, randomUUID } from 'node:crypto';
import { FourDError } from './errors.js';
import { ZERO_HASH, b64u, challengeFor, approvalHash, blockHash, validateGesture } from './protocol.js';
import { readClientData, checkClientData, parseAuthData, importKey, verifySignature, isB64u } from './webauthn.js';

let argonModule;
async function argon() {
  if (!argonModule) {
    try {
      argonModule = await import('@node-rs/argon2');
    } catch (_) {
      throw new Error('4D Auth needs @node-rs/argon2 (npm i @node-rs/argon2), or pass hashGesture and verifyGesture.');
    }
  }
  return argonModule;
}
const ARGON_OPTS = { memoryCost: 19456, timeCost: 2, parallelism: 1 };
const defaultHash = async (gesture) => (await argon()).hash(gesture, ARGON_OPTS);
const defaultVerify = async (hash, gesture) => {
  try { return await (await argon()).verify(hash, gesture); } catch (_) { return false; }
};

/**
 * @param {object} o
 * @param {string} o.rpId            your domain, e.g. "vaqnova.com"
 * @param {string} [o.rpName]        shown by the passkey prompt
 * @param {string[]} o.origins       allowed origins, e.g. ["https://vaqnova.com"]
 * @param {object} o.store           MemoryStore, PgStore or your own
 * @param {(request: Request, ctx?: any) => Promise<{id: string|number, name?: string, displayName?: string} | null>} o.getUser
 * @param {(tx: object) => Promise<void>|void} [o.onApproved]  move the money here
 */
export function createFourD(o) {
  if (!o || !o.rpId || !Array.isArray(o.origins) || !o.origins.length || !o.store || typeof o.getUser !== 'function') {
    throw new Error('createFourD needs rpId, origins, store and getUser');
  }
  const { rpId, origins, store, getUser, onApproved } = o;
  const rpName = o.rpName || rpId;
  const txTtl = o.txTtlMs ?? 60_000;
  const regTtl = 5 * 60_000;
  const maxFails = o.maxFails ?? 5;
  const lockMs = o.lockMs ?? 15 * 60_000;
  const now = o.now || (() => Date.now());
  const hashGesture = o.hashGesture || defaultHash;
  const verifyGesture = o.verifyGesture || defaultVerify;

  async function checkGesture(userId, secret, gesture) {
    if (secret.lockedUntil && secret.lockedUntil > now()) {
      throw new FourDError('locked', 'Too many wrong 4D keys. Try again later.', { lockedUntil: secret.lockedUntil });
    }
    const ok = typeof gesture === 'string' && gesture.length <= 200 && (await verifyGesture(secret.hash, gesture));
    if (!ok) {
      const fails = (secret.fails || 0) + 1;
      if (fails >= maxFails) {
        const lockedUntil = now() + lockMs;
        await store.setSecretFails(userId, 0, lockedUntil);
        throw new FourDError('locked', 'Too many wrong 4D keys. Try again later.', { lockedUntil });
      }
      await store.setSecretFails(userId, fails, null);
      throw new FourDError('wrong_gesture', 'Wrong 4D key.', { remaining: maxFails - fails });
    }
    if (secret.fails || secret.lockedUntil) await store.setSecretFails(userId, 0, null);
  }

  async function registerOptions(user) {
    const challenge = b64u(randomBytes(32));
    await store.saveRegChallenge({ userId: String(user.id), challenge, expiresAt: now() + regTtl });
    const creds = await store.listCredentials(String(user.id));
    const name = user.name || String(user.id);
    return {
      publicKey: {
        challenge,
        rp: { id: rpId, name: rpName },
        user: { id: b64u(Buffer.from(String(user.id), 'utf8')), name, displayName: user.displayName || name },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
        authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
        attestation: 'none',
        excludeCredentials: creds.map((c) => ({ type: 'public-key', id: c.id })),
        timeout: 60_000,
      },
    };
  }

  async function registerVerify(user, body) {
    const userId = String(user.id);
    const cred = body && body.credential;
    const r = cred && cred.response;
    if (!cred || !isB64u(cred.id, 512) || (cred.rawId && cred.rawId !== cred.id) || !r || typeof r.publicKeyAlgorithm !== 'number') {
      throw new FourDError('bad_request', 'credential is missing or malformed');
    }
    const cd = readClientData(r.clientDataJSON);
    const reg = typeof cd.challenge === 'string' ? await store.takeRegChallenge(userId, cd.challenge) : null;
    if (!reg || reg.expiresAt < now()) throw new FourDError('no_challenge', 'Registration challenge is missing or expired. Start again.');
    checkClientData(cd, { type: 'webauthn.create', challenge: reg.challenge, origins });
    parseAuthData(r.authenticatorData, rpId);
    importKey(r.publicKey, r.publicKeyAlgorithm);
    if (await store.getCredential(cred.id)) throw new FourDError('bad_request', 'This passkey is already registered');

    const secret = await store.getSecret(userId);
    if (!secret) {
      const v = validateGesture(body.gesture);
      if (!v.valid) throw new FourDError('weak_gesture', '4D key needs 6-12 steps, 2 point taps and a turn through W.', { problems: v.problems });
      await store.saveSecret({ userId, hash: await hashGesture(body.gesture) });
    } else {
      await checkGesture(userId, secret, body.gesture);
    }
    await store.saveCredential({
      id: cred.id,
      userId,
      publicKey: r.publicKey,
      alg: r.publicKeyAlgorithm,
      signCount: 0,
      transports: Array.isArray(r.transports) ? r.transports.slice(0, 8).map(String) : [],
      createdAt: now(),
    });
    return { credentialId: cred.id };
  }

  async function payChallenge(user, body) {
    const userId = String(user.id);
    const payee = body && typeof body.payee === 'string' ? body.payee.trim() : '';
    const amount = body && body.amount;
    const currency = (body && body.currency) || 'INR';
    if (!payee || payee.length > 120) throw new FourDError('bad_request', 'payee must be 1-120 characters');
    if (!Number.isSafeInteger(amount) || amount <= 0) throw new FourDError('bad_request', 'amount must be a positive whole number in minor units (paise, cents)');
    if (typeof currency !== 'string' || !/^[A-Z]{3}$/.test(currency)) throw new FourDError('bad_request', 'currency must be 3 capital letters');
    const creds = await store.listCredentials(userId);
    if (!creds.length) throw new FourDError('unknown_credential', 'Register a passkey and 4D key first');
    const issuedAt = now();
    const tx = { id: randomUUID(), userId, payee, amount, currency, nonce: randomBytes(16).toString('hex'), issuedAt, expiresAt: issuedAt + txTtl, status: 'pending' };
    await store.createTx(tx);
    const ch = challengeFor(tx);
    return {
      txId: tx.id,
      poseSeed: ch.toString('hex'),
      expiresAt: tx.expiresAt,
      publicKey: {
        challenge: b64u(ch),
        rpId,
        allowCredentials: creds.map((c) => (c.transports && c.transports.length ? { type: 'public-key', id: c.id, transports: c.transports } : { type: 'public-key', id: c.id })),
        userVerification: 'required',
        timeout: txTtl,
      },
    };
  }

  async function appendBlock(aHash, txId) {
    for (let attempt = 0; attempt < 8; attempt++) {
      const last = await store.lastBlock();
      const b = { index: last ? Number(last.index) + 1 : 1, prevHash: last ? last.hash : ZERO_HASH, approvalHash: aHash, txId, createdAt: now() };
      b.hash = blockHash(b);
      if (await store.insertBlock(b)) return b;
    }
    throw new Error('Could not append a ledger block after 8 tries');
  }

  async function payApprove(user, body) {
    const userId = String(user.id);
    const { txId, credential: cred, gesture } = body || {};
    const r = cred && cred.response;
    if (typeof txId !== 'string' || !cred || !isB64u(cred.id, 512) || !r) throw new FourDError('bad_request', 'txId and credential are required');

    const tx = await store.getTx(txId);
    if (!tx || tx.userId !== userId) throw new FourDError('unknown_tx', 'Payment request not found');
    if (tx.status !== 'pending') throw new FourDError('tx_used', 'This payment was already approved');
    if (now() > Number(tx.expiresAt)) throw new FourDError('tx_expired', 'This payment challenge expired. Start the payment again.');

    const secret = await store.getSecret(userId);
    if (!secret) throw new FourDError('unknown_credential', 'No 4D key registered');
    if (secret.lockedUntil && secret.lockedUntil > now()) throw new FourDError('locked', 'Too many wrong 4D keys. Try again later.', { lockedUntil: secret.lockedUntil });

    const stored = await store.getCredential(cred.id);
    if (!stored || stored.userId !== userId) throw new FourDError('unknown_credential', 'This passkey is not registered to you');

    const challengeB64 = b64u(challengeFor(tx));
    checkClientData(readClientData(r.clientDataJSON), { type: 'webauthn.get', challenge: challengeB64, origins });
    const { signCount } = parseAuthData(r.authenticatorData, rpId);
    verifySignature({ publicKey: stored.publicKey, alg: stored.alg, authenticatorData: r.authenticatorData, clientDataJSON: r.clientDataJSON, signature: r.signature });

    await checkGesture(userId, secret, gesture);

    const prevCount = Number(stored.signCount || 0);
    if ((signCount !== 0 || prevCount !== 0) && signCount <= prevCount) {
      throw new FourDError('cloned_authenticator', 'Passkey counter went backwards; it may be cloned');
    }
    if (signCount !== prevCount) await store.updateSignCount(stored.id, signCount);

    const aHash = approvalHash(tx.id, challengeB64, r.authenticatorData, r.clientDataJSON, r.signature);
    const won = await store.approveTx(tx.id, {
      approvedAt: now(),
      credentialId: stored.id,
      clientDataJSON: r.clientDataJSON,
      authenticatorData: r.authenticatorData,
      signature: r.signature,
      approvalHash: aHash,
    });
    if (!won) throw new FourDError('tx_used', 'This payment was already approved');

    const block = await appendBlock(aHash, tx.id);
    if (onApproved) await onApproved({ ...tx, status: 'approved', approvalHash: aHash, ledgerIndex: block.index });
    return { txId: tx.id, ledgerIndex: block.index, approvalHash: aHash };
  }

  async function verifyLedger() {
    const blocks = await store.listBlocks();
    const bad = [];
    let prev = ZERO_HASH;
    for (let k = 0; k < blocks.length; k++) {
      const b = blocks[k];
      let good = Number(b.index) === k + 1 && b.prevHash === prev && blockHash(b) === b.hash;
      const tx = await store.getTx(b.txId);
      if (!tx || tx.status !== 'approved') good = false;
      else if (approvalHash(tx.id, b64u(challengeFor(tx)), tx.authenticatorData, tx.clientDataJSON, tx.signature) !== b.approvalHash) good = false;
      if (!good) bad.push(Number(b.index));
      prev = b.hash;
    }
    return { ok: bad.length === 0, blocks: blocks.length, bad };
  }

  const ACTIONS = {
    'register-options': (user) => registerOptions(user),
    'register-verify': registerVerify,
    'pay-challenge': payChallenge,
    'pay-approve': payApprove,
  };

  const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } });

  /** Fetch-API handler: works in Next.js, Hono, Remix, Bun, Deno and Workers. */
  async function handle(request, action, ctx) {
    try {
      if (request.method !== 'POST') return json({ ok: false, error: 'bad_request', message: 'Use POST' }, 405);
      const fn = ACTIONS[action];
      if (!fn) return json({ ok: false, error: 'not_found', message: 'Unknown 4D Auth action' }, 404);
      const user = await getUser(request, ctx);
      if (!user || user.id === undefined || user.id === null) throw new FourDError('unauthenticated', 'Sign in first');
      const text = await request.text();
      if (text.length > 32_000) throw new FourDError('bad_request', 'Request too large');
      let body = {};
      if (text) {
        try { body = JSON.parse(text); } catch (_) { throw new FourDError('bad_request', 'Body must be JSON'); }
      }
      return json({ ok: true, ...(await fn(user, body)) });
    } catch (e) {
      if (e instanceof FourDError) return json({ ok: false, error: e.code, message: e.message, ...e.extra }, e.status);
      console.error('[4d-auth]', e);
      return json({ ok: false, error: 'internal', message: 'Internal error' }, 500);
    }
  }

  /** Next.js App Router: app/api/4d/[action]/route.js → export const POST = fourd.nextRoute */
  async function nextRoute(request, ctx) {
    const params = ctx && (await ctx.params);
    return handle(request, params && params.action, ctx);
  }

  /** Plain Node http or Express: fourd.node(req, res, action). getUser receives (request, { req }). */
  async function node(req, res, action) {
    let raw;
    if (req.body && typeof req.body === 'object' && !Buffer.isBuffer(req.body)) raw = JSON.stringify(req.body);
    else if (typeof req.body === 'string' || Buffer.isBuffer(req.body)) raw = req.body;
    else {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      raw = Buffer.concat(chunks);
    }
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) if (v !== undefined) headers.set(k, Array.isArray(v) ? v.join(', ') : String(v));
    const request = new Request(`http://${req.headers.host || 'localhost'}${req.url}`, { method: req.method, headers, body: req.method === 'GET' || req.method === 'HEAD' ? undefined : raw });
    const out = await handle(request, action, { req });
    res.statusCode = out.status;
    out.headers.forEach((v, k) => res.setHeader(k, v));
    res.end(await out.text());
  }

  return { registerOptions, registerVerify, payChallenge, payApprove, verifyLedger, handle, nextRoute, node };
}
