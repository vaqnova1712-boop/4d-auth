export declare const GESTURE_PREFIX: '4dkey-v1|';
export declare const PLANES: readonly ['XY', 'XZ', 'XW', 'YZ', 'YW', 'ZW'];
export declare const COLORS: ReadonlyArray<[name: string, hex: string]>;
export declare const MARKERS: readonly ['circle', 'triangle', 'square', 'diamond'];
export declare const MIN_STEPS: 6;
export declare const MAX_STEPS: 12;

export type GestureStep = { t: 'r'; plane: number; dir: 1 | -1 } | { t: 'p'; color: number; marker: number };
export interface GestureCheck {
  valid: boolean; steps: number; taps: number; wTurns: number; bits: number;
  problems: Array<'format' | 'too_short' | 'too_long' | 'need_two_taps' | 'need_w_turn'>;
}
export declare function validateGesture(value: string): GestureCheck;
export declare function stepsToGesture(steps: GestureStep[]): string;
export declare function stepToString(step: GestureStep): string;

export declare class FourDPad extends HTMLElement {
  mode: 'create' | 'enter';
  disabled: boolean;
  readonly value: string;
  readonly length: number;
  readonly validation: GestureCheck;
  poseSeed: string;
  clear(): void;
  undo(): void;
  resetPose(): void;
}
export declare function defineFourDPad(tag?: string): void;
export declare function poseFromSeed(hex: string): number[];

export interface PaymentChallenge {
  txId: string;
  publicKey: Record<string, unknown>;
  poseSeed: string;
  expiresAt: number;
}
export interface ApprovalResult { ok: true; txId: string; ledgerIndex: number; approvalHash: string }
export declare class FourDError extends Error {
  code: string;
  data: Record<string, unknown>;
}
export declare function createFourDClient(opts?: {
  baseUrl?: string;
  headers?: Record<string, string>;
  credentials?: RequestCredentials;
  fetch?: typeof fetch;
}): {
  register(gesture: string): Promise<{ ok: true; credentialId: string }>;
  requestPayment(p: { payee: string; amount: number; currency?: string }): Promise<PaymentChallenge>;
  approvePayment(challenge: PaymentChallenge, gesture: string): Promise<ApprovalResult>;
};
export declare function b64u(buf: ArrayBuffer | Uint8Array): string;
export declare function fromB64u(s: string): Uint8Array;

declare global {
  interface HTMLElementTagNameMap { 'fourd-pad': FourDPad }
}
