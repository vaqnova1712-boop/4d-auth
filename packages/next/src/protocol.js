// Hashes and formats from PROTOCOL.md. Must stay byte-for-byte identical across languages.
import { createHash } from 'node:crypto';

export const ZERO_HASH = '0'.repeat(64);
export const b64u = (buf) => Buffer.from(buf).toString('base64url');
export const fromB64u = (s) => Buffer.from(String(s), 'base64url');
export const sha256 = (data) => createHash('sha256').update(data).digest();
export const sha256hex = (s) => createHash('sha256').update(s, 'utf8').digest('hex');

/** 32-byte challenge for a transaction. */
export function challengeFor(tx) {
  const input = [
    '4d-tx-v1',
    b64u(Buffer.from(String(tx.userId), 'utf8')),
    b64u(Buffer.from(String(tx.payee), 'utf8')),
    String(tx.amount),
    String(tx.currency),
    String(tx.issuedAt),
    String(tx.nonce),
  ].join('|');
  return sha256(Buffer.from(input, 'utf8'));
}

export function approvalHash(txId, challengeB64, authenticatorData, clientDataJSON, signature) {
  return sha256hex(`4d-approval-v1|${txId}|${challengeB64}|${authenticatorData}|${clientDataJSON}|${signature}`);
}

export function blockHash(b) {
  return sha256hex(`4d-block-v1|${b.index}|${b.prevHash}|${b.approvalHash}|${b.txId}|${b.createdAt}`);
}

// ---- 4D key format ----
export const GESTURE_PREFIX = '4dkey-v1|';
const STEP_RE = /^(R(XY|XZ|XW|YZ|YW|ZW)[+-]|P[0-7]\.[0-3])$/;

export function validateGesture(value) {
  const problems = [];
  if (typeof value !== 'string' || !value.startsWith(GESTURE_PREFIX) || value.length > 200) return { valid: false, problems: ['format'] };
  const parts = value.slice(GESTURE_PREFIX.length).split(',');
  if (parts.some((p) => !STEP_RE.test(p))) return { valid: false, problems: ['format'] };
  const taps = parts.filter((p) => p[0] === 'P').length;
  const wTurns = parts.filter((p) => p[0] === 'R' && p.includes('W')).length;
  if (parts.length < 6) problems.push('too_short');
  if (parts.length > 12) problems.push('too_long');
  if (taps < 2) problems.push('need_two_taps');
  if (wTurns < 1) problems.push('need_w_turn');
  return { valid: problems.length === 0, problems };
}
