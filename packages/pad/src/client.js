// Browser client for the 4D Auth endpoints. No dependencies.

export const b64u = (buf) => {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};

export const fromB64u = (str) => {
  let s = String(str).replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
};

export class FourDError extends Error {
  constructor(code, message, data) {
    super(message || code);
    this.name = 'FourDError';
    this.code = code;
    this.data = data || {};
  }
}

const needWebAuthn = () => {
  if (typeof window === 'undefined' || !window.PublicKeyCredential || !navigator.credentials) {
    throw new FourDError('unsupported', 'This browser does not support passkeys.');
  }
};

/**
 * Create a client for your 4D Auth endpoints.
 * @param {{ baseUrl?: string, headers?: Record<string,string>, credentials?: RequestCredentials, fetch?: typeof fetch }} [opts]
 */
export function createFourDClient(opts = {}) {
  const baseUrl = (opts.baseUrl || '/api/4d').replace(/\/$/, '');
  const doFetch = opts.fetch || ((...a) => fetch(...a));

  async function call(action, body) {
    const res = await doFetch(`${baseUrl}/${action}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(opts.headers || {}) },
      credentials: opts.credentials || 'same-origin',
      body: JSON.stringify(body || {}),
    });
    let data = {};
    try { data = await res.json(); } catch (_) { /* empty body */ }
    if (!res.ok || data.ok === false) throw new FourDError(data.error || `http_${res.status}`, data.message, data);
    return data;
  }

  return {
    /**
     * Register this device's passkey and the user's 4D key.
     * If the user already has a 4D key, pass that key: it must match.
     */
    async register(gesture) {
      needWebAuthn();
      const { publicKey: pk } = await call('register-options', {});
      const cred = await navigator.credentials.create({
        publicKey: {
          ...pk,
          challenge: fromB64u(pk.challenge),
          user: { ...pk.user, id: fromB64u(pk.user.id) },
          excludeCredentials: (pk.excludeCredentials || []).map((c) => ({ ...c, id: fromB64u(c.id) })),
        },
      });
      if (!cred) throw new FourDError('cancelled', 'Passkey creation was cancelled.');
      const r = cred.response;
      const spki = typeof r.getPublicKey === 'function' ? r.getPublicKey() : null;
      if (!spki) throw new FourDError('unsupported', 'This browser cannot share the passkey public key. Please update it.');
      return call('register-verify', {
        gesture,
        credential: {
          id: cred.id,
          rawId: b64u(cred.rawId),
          type: cred.type,
          response: {
            clientDataJSON: b64u(r.clientDataJSON),
            authenticatorData: b64u(r.getAuthenticatorData()),
            publicKey: b64u(spki),
            publicKeyAlgorithm: r.getPublicKeyAlgorithm(),
            transports: typeof r.getTransports === 'function' ? r.getTransports() : [],
          },
        },
      });
    },

    /**
     * Ask the server for a one-time challenge for this exact payment.
     * Returns { txId, publicKey, poseSeed, expiresAt }. Set pad.poseSeed = result.poseSeed.
     */
    requestPayment({ payee, amount, currency }) {
      return call('pay-challenge', { payee, amount, currency });
    },

    /**
     * Sign the payment with the passkey and send it with the 4D key.
     * @param {{ txId: string, publicKey: any }} challenge result of requestPayment
     * @param {string} gesture the 4D key from <fourd-pad>.value
     */
    async approvePayment(challenge, gesture) {
      needWebAuthn();
      const pk = challenge.publicKey;
      const cred = await navigator.credentials.get({
        publicKey: {
          ...pk,
          challenge: fromB64u(pk.challenge),
          allowCredentials: (pk.allowCredentials || []).map((c) => ({ ...c, id: fromB64u(c.id) })),
        },
      });
      if (!cred) throw new FourDError('cancelled', 'Passkey approval was cancelled.');
      const r = cred.response;
      return call('pay-approve', {
        txId: challenge.txId,
        gesture,
        credential: {
          id: cred.id,
          rawId: b64u(cred.rawId),
          type: cred.type,
          response: {
            clientDataJSON: b64u(r.clientDataJSON),
            authenticatorData: b64u(r.authenticatorData),
            signature: b64u(r.signature),
            userHandle: r.userHandle ? b64u(r.userHandle) : null,
          },
        },
      });
    },
  };
}
