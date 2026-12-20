export const STATUS = {
  unauthenticated: 401,
  bad_request: 400,
  no_challenge: 400,
  bad_client_data: 400,
  bad_authenticator_data: 400,
  bad_key: 400,
  weak_gesture: 400,
  unknown_tx: 404,
  tx_used: 409,
  tx_expired: 410,
  locked: 423,
  unknown_credential: 403,
  bad_signature: 401,
  wrong_gesture: 401,
  cloned_authenticator: 403,
};

export class FourDError extends Error {
  constructor(code, message, extra = {}) {
    super(message || code);
    this.name = 'FourDError';
    this.code = code;
    this.status = STATUS[code] || 400;
    this.extra = extra;
  }
}
