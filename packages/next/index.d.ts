export interface FourDUser { id: string | number; name?: string; displayName?: string }

export interface FourDTransaction {
  id: string; userId: string; payee: string; amount: number; currency: string; nonce: string;
  issuedAt: number; expiresAt: number; status: 'pending' | 'approved';
  approvalHash?: string; ledgerIndex?: number;
}

export interface FourDStore {
  saveRegChallenge(c: { userId: string; challenge: string; expiresAt: number }): Promise<void>;
  takeRegChallenge(userId: string, challenge: string): Promise<{ challenge: string; expiresAt: number } | null>;
  listCredentials(userId: string): Promise<any[]>;
  getCredential(id: string): Promise<any | null>;
  saveCredential(c: any): Promise<void>;
  updateSignCount(id: string, n: number): Promise<void>;
  getSecret(userId: string): Promise<{ hash: string; fails: number; lockedUntil: number | null } | null>;
  saveSecret(s: { userId: string; hash: string }): Promise<void>;
  setSecretFails(userId: string, fails: number, lockedUntil: number | null): Promise<void>;
  createTx(tx: FourDTransaction): Promise<void>;
  getTx(id: string): Promise<any | null>;
  approveTx(id: string, data: Record<string, unknown>): Promise<boolean>;
  lastBlock(): Promise<any | null>;
  insertBlock(b: any): Promise<boolean>;
  listBlocks(): Promise<any[]>;
}

export interface FourDOptions {
  rpId: string;
  rpName?: string;
  origins: string[];
  store: FourDStore;
  getUser: (request: Request, ctx?: any) => Promise<FourDUser | null> | FourDUser | null;
  onApproved?: (tx: FourDTransaction) => Promise<void> | void;
  txTtlMs?: number;
  maxFails?: number;
  lockMs?: number;
  now?: () => number;
  hashGesture?: (gesture: string) => Promise<string>;
  verifyGesture?: (hash: string, gesture: string) => Promise<boolean>;
}

export interface FourD {
  handle(request: Request, action: string, ctx?: any): Promise<Response>;
  nextRoute(request: Request, ctx: { params: Promise<{ action: string }> | { action: string } }): Promise<Response>;
  node(req: any, res: any, action: string): Promise<void>;
  verifyLedger(): Promise<{ ok: boolean; blocks: number; bad: number[] }>;
  registerOptions(user: FourDUser): Promise<any>;
  registerVerify(user: FourDUser, body: any): Promise<{ credentialId: string }>;
  payChallenge(user: FourDUser, body: { payee: string; amount: number; currency?: string }): Promise<{ txId: string; poseSeed: string; expiresAt: number; publicKey: any }>;
  payApprove(user: FourDUser, body: any): Promise<{ txId: string; ledgerIndex: number; approvalHash: string }>;
}

export declare function createFourD(options: FourDOptions): FourD;
export declare class MemoryStore implements FourDStore { [k: string]: any }
export declare class PgStore implements FourDStore {
  constructor(db: { query: (text: string, params?: any[]) => Promise<{ rows: any[]; rowCount?: number | null }> });
  [k: string]: any;
}
export declare class FourDError extends Error { code: string; status: number; extra: Record<string, unknown> }
export declare const GESTURE_PREFIX: '4dkey-v1|';
export declare function validateGesture(value: string): { valid: boolean; problems: string[] };
export declare function challengeFor(tx: { userId: string; payee: string; amount: number; currency: string; issuedAt: number; nonce: string }): Buffer;
export declare function approvalHash(txId: string, challengeB64: string, authenticatorData: string, clientDataJSON: string, signature: string): string;
export declare function blockHash(b: { index: number; prevHash: string; approvalHash: string; txId: string; createdAt: number }): string;
