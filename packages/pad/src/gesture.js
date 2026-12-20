// 4D key format shared by every 4D Auth implementation. See PROTOCOL.md.

export const GESTURE_PREFIX = '4dkey-v1|';
export const PLANES = ['XY', 'XZ', 'XW', 'YZ', 'YW', 'ZW'];
export const PLANE_AXES = [[0, 1], [0, 2], [0, 3], [1, 2], [1, 3], [2, 3]];
export const COLORS = [
  ['Red', '#ff5d5d'], ['Orange', '#ff9f43'], ['Yellow', '#ffd93d'], ['Green', '#4ade80'],
  ['Cyan', '#22d3ee'], ['Blue', '#60a5fa'], ['Violet', '#c084fc'], ['Pink', '#f472b6'],
];
export const MARKERS = ['circle', 'triangle', 'square', 'diamond'];
export const MARKER_GLYPHS = ['●', '▲', '■', '◆'];
export const MIN_STEPS = 6;
export const MAX_STEPS = 12;

const STEP_RE = /^(R(XY|XZ|XW|YZ|YW|ZW)[+-]|P[0-7]\.[0-3])$/;

/** Turn a step object into its protocol string. */
export function stepToString(step) {
  if (step.t === 'r') return `R${PLANES[step.plane]}${step.dir > 0 ? '+' : '-'}`;
  return `P${step.color}.${step.marker}`;
}

/** Build a 4D key string from step objects. */
export function stepsToGesture(steps) {
  return steps.length ? GESTURE_PREFIX + steps.map(stepToString).join(',') : '';
}

/**
 * Check a 4D key string against the rules for a new key.
 * Returns { valid, steps, taps, wTurns, bits, problems }.
 */
export function validateGesture(value) {
  const out = { valid: false, steps: 0, taps: 0, wTurns: 0, bits: 0, problems: [] };
  if (typeof value !== 'string' || !value.startsWith(GESTURE_PREFIX)) {
    out.problems.push('format');
    return out;
  }
  const parts = value.slice(GESTURE_PREFIX.length).split(',');
  if (parts.some((p) => !STEP_RE.test(p))) {
    out.problems.push('format');
    return out;
  }
  out.steps = parts.length;
  out.taps = parts.filter((p) => p[0] === 'P').length;
  out.wTurns = parts.filter((p) => p[0] === 'R' && p.includes('W')).length;
  out.bits = Math.round(out.steps * Math.log2(12 + 32));
  if (out.steps < MIN_STEPS) out.problems.push('too_short');
  if (out.steps > MAX_STEPS) out.problems.push('too_long');
  if (out.taps < 2) out.problems.push('need_two_taps');
  if (out.wTurns < 1) out.problems.push('need_w_turn');
  out.valid = out.problems.length === 0;
  return out;
}
