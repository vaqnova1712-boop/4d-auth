// Minimal WebAuthn checks for 4D Auth: ES256 and RS256 passkeys, attestation "none".
import { createPublicKey, verify as cryptoVerify, timingSafeEqual } from 'node:crypto';
import { FourDError } from './errors.js';
import { fromB64u, sha256 } from './protocol.js';

const B64U_RE = /^[A-Za-z0-9_-]+$/;

export function isB64u(s, max = 4096) {
  return typeof s === 'string' && s.length > 0 && s.length <= max && B64U_RE.test(s);
}

function sameString(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
}

export function readClientData(b64) {
  if (!isB64u(b64, 8192)) throw new FourDError('bad_client_data', 'clientDataJSON is missing or not base64url');
  try {
    const cd = JSON.parse(fromB64u(b64).toString('utf8'));
    if (!cd || typeof cd !== 'object') throw new Error('not an object');
    return cd;
  } catch (_) {
    throw new FourDError('bad_client_data', 'clientDataJSON is not valid JSON');
  }
}

export function checkClientData(cd, { type, challenge, origins }) {
  if (cd.type !== type) throw new FourDError('bad_client_data', `Expected a ${type} ceremony`);
  if (typeof cd.challenge !== 'string' || !sameString(cd.challenge, challenge)) throw new FourDError('bad_client_data', 'The signed challenge does not match this request');
  if (!origins.includes(cd.origin)) throw new FourDError('bad_client_data', 'Origin not allowed');
  if (cd.crossOrigin === true) throw new FourDError('bad_client_data', 'Cross-origin requests are not allowed');
}

export function parseAuthData(b64, rpId) {
  if (!isB64u(b64, 8192)) throw new FourDError('bad_authenticator_data', 'authenticatorData is missing');
  const ad = fromB64u(b64);
  if (ad.length < 37) throw new FourDError('bad_authenticator_data', 'authenticatorData is too short');
  if (!timingSafeEqual(ad.subarray(0, 32), sha256(Buffer.from(rpId, 'utf8')))) throw new FourDError('bad_authenticator_data', 'RP ID does not match');
  const flags = ad[32];
  if (!(flags & 0x01)) throw new FourDError('bad_authenticator_data', 'User presence is missing');
  if (!(flags & 0x04)) throw new FourDError('bad_authenticator_data', 'User verification is missing');
  return { flags, signCount: ad.readUInt32BE(33) };
}

export function importKey(spkiB64, alg) {
  if (!isB64u(spkiB64)) throw new FourDError('bad_key', 'Public key is missing');
  let key;
  try {
    key = createPublicKey({ key: fromB64u(spkiB64), format: 'der', type: 'spki' });
  } catch (_) {
    throw new FourDError('bad_key', 'Public key is not valid SPKI');
  }
  const d = key.asymmetricKeyDetails || {};
  if (alg === -7) {
    if (key.asymmetricKeyType !== 'ec' || d.namedCurve !== 'prime256v1') throw new FourDError('bad_key', 'ES256 needs a P-256 key');
  } else if (alg === -257) {
    if (key.asymmetricKeyType !== 'rsa' || (d.modulusLength || 0) < 2048) throw new FourDError('bad_key', 'RS256 needs an RSA key of 2048 bits or more');
  } else {
    throw new FourDError('bad_key', 'Only ES256 (-7) and RS256 (-257) passkeys are supported');
  }
  return key;
}

export function verifySignature({ publicKey, alg, authenticatorData, clientDataJSON, signature }) {
  const key = importKey(publicKey, alg);
  if (!isB64u(signature, 2048)) throw new FourDError('bad_signature', 'Signature is missing');
  const data = Buffer.concat([fromB64u(authenticatorData), sha256(fromB64u(clientDataJSON))]);
  let ok = false;
  try {
    ok = cryptoVerify('sha256', data, key, fromB64u(signature));
  } catch (_) {
    ok = false;
  }
  if (!ok) throw new FourDError('bad_signature', 'Passkey signature does not verify');
}
