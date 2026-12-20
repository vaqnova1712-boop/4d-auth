// <fourd-pad>: a Klein bottle drawn from 4D that records a 4D key.
// Framework-free custom element. Works in Next.js, Laravel Blade, Django, plain HTML.

import { PLANES, PLANE_AXES, COLORS, MARKER_GLYPHS, MAX_STEPS, stepsToGesture, validateGesture } from './gesture.js';

const TAU = Math.PI * 2;
const R = 1.5, r = 0.65, NU = 48, NV = 24, STEP = Math.PI / 12, D4 = 6, D3 = 10;

// Klein bottle embedded in 4D without self-intersection.
const kb = (u, v) => [
  (R + r * Math.cos(v)) * Math.cos(u),
  (R + r * Math.cos(v)) * Math.sin(u),
  r * Math.sin(v) * Math.cos(u / 2),
  r * Math.sin(v) * Math.sin(u / 2),
];
const GRID = [];
for (let i = 0; i <= NU; i++) {
  GRID[i] = [];
  for (let j = 0; j <= NV; j++) GRID[i][j] = kb((i / NU) * TAU, (j / NV) * TAU);
}
// 32 tappable points: 8 colours around the bottle x 4 markers across it.
const NODES = [];
for (let i = 0; i < 8; i++) for (let j = 0; j < 4; j++) NODES.push({ i, j, p: kb((i / 8) * TAU + TAU / 16, ((j + 0.5) / 4) * TAU) });

const I4 = () => [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1];
const mul = (A, B) => {
  const C = new Array(16).fill(0);
  for (let i = 0; i < 4; i++) for (let j = 0; j < 4; j++) {
    let s = 0;
    for (let k = 0; k < 4; k++) s += A[i * 4 + k] * B[k * 4 + j];
    C[i * 4 + j] = s;
  }
  return C;
};
const rot = (a, b, t) => {
  const M = I4(), c = Math.cos(t), s = Math.sin(t);
  M[a * 4 + a] = c; M[a * 4 + b] = -s; M[b * 4 + a] = s; M[b * 4 + b] = c;
  return M;
};

/** Start pose for a payment: see PROTOCOL.md, "Start pose". */
export function poseFromSeed(hex) {
  let A = I4();
  if (!hex || !/^[0-9a-f]{12,}$/i.test(hex)) return A;
  for (let k = 0; k < 6; k++) {
    const byte = parseInt(hex.slice(k * 2, k * 2 + 2), 16);
    const [a, b] = PLANE_AXES[k];
    A = mul(rot(a, b, (byte % 24) * STEP), A);
  }
  return A;
}

const CSS = `
:host{display:block;--fourd-bg:#1a0f1f;--fourd-surface:#251530;--fourd-line:#3b2746;--fourd-ink:#fff;--fourd-muted:#8f7aa8;--fourd-accent:#ff8fa3;color:var(--fourd-ink);font:16px/1.5 Inter,system-ui,sans-serif}
*{box-sizing:border-box;min-width:0}
canvas{display:block;width:100%;aspect-ratio:1;border-radius:20px;background:radial-gradient(circle at 50% 45%,color-mix(in srgb,var(--fourd-surface) 70%,var(--fourd-accent) 6%),var(--fourd-bg) 72%);touch-action:pan-y;cursor:pointer}
canvas:focus-visible,button:focus-visible{outline:2px solid var(--fourd-accent);outline-offset:2px}
.hint{text-align:center;font-size:13px;opacity:.75;margin:8px 0 12px}
.pad{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:6px}
button{font:inherit;min-height:44px;border-radius:12px;border:1px solid var(--fourd-line);background:var(--fourd-surface);color:var(--fourd-ink);cursor:pointer;padding:0 14px}
.pad button{padding:0;font-size:14px;font-weight:600}
.pad button.w{border-color:var(--fourd-muted)}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:12px}
.tray{flex:1 1 160px;display:flex;flex-wrap:wrap;gap:6px;align-items:center;min-height:44px;padding:6px 10px;border:1px dashed var(--fourd-line);border-radius:12px;font-size:13px}
.chip{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:999px;background:var(--fourd-surface);border:1px solid var(--fourd-line)}
.dot{width:12px;height:12px;border-radius:50%;background:var(--fourd-accent)}
.muted{opacity:.7}
@media (prefers-reduced-motion:reduce){*{transition:none!important}}
`;

// Server-side rendering (Next.js) has no HTMLElement: export a harmless stand-in there.
const Base = typeof HTMLElement !== 'undefined' ? HTMLElement : class {};

export class FourDPad extends Base {
  static get observedAttributes() { return ['mode', 'pose-seed', 'disabled']; }

  constructor() {
    super();
    const root = this.attachShadow({ mode: 'open' });
    root.innerHTML = `<style>${CSS}</style>
<canvas part="canvas" tabindex="0" aria-label="Klein bottle drawn from four dimensions with 32 coloured points to tap"></canvas>
<div class="hint" part="hint">Drag sideways to look around · buttons turn it through 4D · tap the coloured points</div>
<div class="pad" part="pad"></div>
<div class="row"><div class="tray" part="tray" aria-live="polite"></div><button type="button" data-a="undo">Undo</button><button type="button" data-a="clear">Clear</button></div>`;
    this._cv = root.querySelector('canvas');
    this._ctx = this._cv.getContext('2d');
    this._tray = root.querySelector('.tray');
    this._steps = [];
    this._M = I4();
    this._anim = null;
    this._flash = null;
    this._yaw = 0.6;
    this._pitch = 0.45;
    this._need = true;
    this._proj = [];
    this._size = { W: 0, H: 0, S: 0, dpr: 1 };
    this._reduce = typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches;

    const pad = root.querySelector('.pad');
    pad.innerHTML = [1, -1].map((s) => PLANES.map((n, k) =>
      `<button type="button" data-k="${k}" data-s="${s}" class="${n.includes('W') ? 'w' : ''}" aria-label="Turn ${n} plane ${s > 0 ? 'forward' : 'back'}">${n} ${s > 0 ? '↻' : '↺'}</button>`).join('')).join('');
    pad.addEventListener('click', (e) => {
      const b = e.target.closest('button');
      if (b && !this.disabled) this._turn(+b.dataset.k, +b.dataset.s);
    });
    root.querySelector('[data-a=undo]').addEventListener('click', () => this.undo());
    root.querySelector('[data-a=clear]').addEventListener('click', () => this.clear());
    this._bindPointer();
  }

  connectedCallback() {
    this._ro = new ResizeObserver(() => this._resize());
    this._ro.observe(this._cv);
    const loop = () => { if (this._need) this._draw(); this._raf = requestAnimationFrame(loop); };
    this._raf = requestAnimationFrame(loop);
    this._renderTray();
  }

  disconnectedCallback() {
    cancelAnimationFrame(this._raf);
    if (this._ro) this._ro.disconnect();
  }

  attributeChangedCallback(name, _old, val) {
    if (name === 'pose-seed') this.poseSeed = val;
    else this._renderTray();
  }

  /** "create" shows each step; "enter" (default) shows only dots. */
  get mode() { return this.getAttribute('mode') === 'create' ? 'create' : 'enter'; }
  set mode(v) { this.setAttribute('mode', v); }
  get disabled() { return this.hasAttribute('disabled'); }
  set disabled(v) { this.toggleAttribute('disabled', !!v); }

  /** The 4D key string, e.g. "4dkey-v1|RXW+,P1.2,...". Empty string when nothing entered. */
  get value() { return stepsToGesture(this._steps); }
  get length() { return this._steps.length; }
  get validation() { return validateGesture(this.value); }

  /** Set the start pose from a payment's poseSeed (hex). Clears entered steps. */
  set poseSeed(hex) {
    this._M = poseFromSeed(hex);
    this._anim = null;
    this._steps = [];
    this._need = true;
    this._renderTray();
    this._emit();
  }

  clear() { this._steps = []; this._renderTray(); this._emit(); }
  undo() { this._steps.pop(); this._renderTray(); this._emit(); }
  /** Back to the identity pose, for creating or confirming a key. */
  resetPose() { this._M = I4(); this._anim = null; this._need = true; }

  _emit() {
    const v = validateGesture(this.value);
    this.dispatchEvent(new CustomEvent('change', { bubbles: true, composed: true, detail: { value: this.value, length: this._steps.length, ...v } }));
  }

  _add(step) {
    if (this.disabled || this._steps.length >= MAX_STEPS) return;
    this._steps.push(step);
    this._renderTray();
    this._emit();
  }

  _renderTray() {
    const t = this._tray;
    if (!t) return;
    if (!this._steps.length) {
      t.innerHTML = `<span class="muted">${this.mode === 'create' ? 'Your steps appear here' : 'Enter your 4D key'}</span>`;
    } else if (this.mode !== 'create') {
      t.innerHTML = this._steps.map(() => '<span class="dot"></span>').join('');
    } else {
      t.innerHTML = this._steps.map((s) => s.t === 'r'
        ? `<span class="chip">${PLANES[s.plane]} ${s.dir > 0 ? '↻' : '↺'}</span>`
        : `<span class="chip"><span style="color:${COLORS[s.color][1]}">${MARKER_GLYPHS[s.marker]}</span>${COLORS[s.color][0]}</span>`).join('');
    }
  }

  _turn(k, s) {
    if (this._anim) { this._M = this._anim.M1; this._anim = null; }
    const [a, b] = PLANE_AXES[k];
    this._anim = { a, b, s, M0: this._M, M1: mul(rot(a, b, s * STEP), this._M), t0: performance.now(), d: this._reduce ? 1 : 220 };
    this._need = true;
    this._add({ t: 'r', plane: k, dir: s });
  }

  _bindPointer() {
    const cv = this._cv;
    let down = null;
    cv.addEventListener('pointerdown', (e) => { down = { x: e.clientX, y: e.clientY, yaw: this._yaw, pitch: this._pitch, moved: false }; });
    cv.addEventListener('pointermove', (e) => {
      if (!down) return;
      const dx = e.clientX - down.x, dy = e.clientY - down.y;
      if (Math.hypot(dx, dy) > 8) down.moved = true;
      if (down.moved) {
        this._yaw = down.yaw + dx * 0.01;
        if (e.pointerType === 'mouse') this._pitch = Math.max(-1.4, Math.min(1.4, down.pitch + dy * 0.01));
        this._need = true;
      }
    });
    cv.addEventListener('pointerup', (e) => {
      if (!down) return;
      const d = down; down = null;
      if (d.moved || this.disabled) return;
      const b = cv.getBoundingClientRect(), x = e.clientX - b.left, y = e.clientY - b.top;
      let best = null, bs = Infinity;
      for (const q of this._proj) {
        const dist = Math.hypot(q.x - x, q.y - y);
        if (dist > 28) continue;
        const sc = dist - q.z * 3;
        if (sc < bs) { bs = sc; best = q; }
      }
      if (best) {
        this._flash = { k: best.k, t: performance.now() };
        this._need = true;
        const n = NODES[best.k];
        this._add({ t: 'p', color: n.i, marker: n.j });
      }
    });
    cv.addEventListener('pointercancel', () => { down = null; });
  }

  _resize() {
    const b = this._cv.getBoundingClientRect();
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    this._cv.width = Math.round(b.width * dpr);
    this._cv.height = Math.round(b.height * dpr);
    this._size = { W: b.width, H: b.height, S: (Math.min(b.width, b.height) / 2) * 0.92 / 2.4, dpr };
    const cs = getComputedStyle(this);
    this._colors = [cs.getPropertyValue('--fourd-muted').trim() || '#8f7aa8', cs.getPropertyValue('--fourd-accent').trim() || '#ff8fa3', cs.getPropertyValue('--fourd-bg').trim() || '#1a0f1f'];
    this._ramp = null;
    this._need = true;
  }

  _rampColors() {
    if (this._ramp) return this._ramp;
    const ctx = this._ctx;
    const parse = (c) => { ctx.fillStyle = '#000'; ctx.fillStyle = c; const h = ctx.fillStyle; return h[0] === '#' ? [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16)) : [200, 200, 200]; };
    const a = parse(this._colors[0]), b = parse(this._colors[1]);
    this._ramp = [0, 1, 2, 3, 4, 5].map((k) => `rgb(${a.map((v, i) => Math.round(v + (b[i] - v) * (k / 5))).join(',')})`);
    return this._ramp;
  }

  _draw() {
    const { W, H, S, dpr } = this._size;
    if (!W) return;
    const ctx = this._ctx, now = performance.now();
    if (this._anim && now - this._anim.t0 >= this._anim.d) { this._M = this._anim.M1; this._anim = null; }
    let A = this._M;
    if (this._anim) {
      const t = Math.min(1, (now - this._anim.t0) / this._anim.d), e = t < 0.5 ? 2 * t * t : 1 - ((-2 * t + 2) ** 2) / 2;
      A = mul(rot(this._anim.a, this._anim.b, this._anim.s * STEP * e), this._anim.M0);
    }
    const cyw = Math.cos(this._yaw), syw = Math.sin(this._yaw), cp = Math.cos(this._pitch), sp = Math.sin(this._pitch), cx = W / 2, cy = H / 2;
    const proj = (p) => {
      const x = A[0] * p[0] + A[1] * p[1] + A[2] * p[2] + A[3] * p[3], y = A[4] * p[0] + A[5] * p[1] + A[6] * p[2] + A[7] * p[3];
      const z = A[8] * p[0] + A[9] * p[1] + A[10] * p[2] + A[11] * p[3], w = A[12] * p[0] + A[13] * p[1] + A[14] * p[2] + A[15] * p[3];
      const f = D4 / (D4 - w), X = x * f, Y = y * f, Z = z * f;
      const X2 = X * cyw + Z * syw, Z1 = -X * syw + Z * cyw, Y2 = Y * cp - Z1 * sp, Z2 = Y * sp + Z1 * cp;
      const g = D3 / (D3 - Z2);
      return { x: cx + S * X2 * g, y: cy - S * Y2 * g, z: Z2, w, g };
    };
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, W, H);
    const P = GRID.map((row) => row.map(proj));
    const paths = Array.from({ length: 24 }, () => new Path2D());
    const seg = (a, b) => {
      const wb = Math.max(0, Math.min(5, Math.round((((a.w + b.w) / 2 + 2.2) / 4.4) * 5)));
      const db = Math.max(0, Math.min(3, Math.floor((((a.z + b.z) / 2 + 3) / 6) * 4)));
      const p = paths[wb * 4 + db]; p.moveTo(a.x, a.y); p.lineTo(b.x, b.y);
    };
    for (let j = 0; j <= NV; j += 2) for (let i = 0; i < NU; i++) seg(P[i][j], P[i + 1][j]);
    for (let i = 0; i <= NU; i += 2) for (let j = 0; j < NV; j++) seg(P[i][j], P[i][j + 1]);
    const ramp = this._rampColors();
    ctx.lineWidth = 1.1;
    for (let db = 0; db < 4; db++) for (let wb = 0; wb < 6; wb++) { ctx.strokeStyle = ramp[wb]; ctx.globalAlpha = 0.2 + db * 0.24; ctx.stroke(paths[wb * 4 + db]); }
    this._proj = NODES.map((n, k) => Object.assign({ k }, proj(n.p))).sort((a, b) => a.z - b.z);
    for (const q of this._proj) {
      const n = NODES[q.k], s = 5 + q.g * 3.2, x = q.x, y = q.y;
      ctx.globalAlpha = 0.45 + 0.55 * Math.max(0, Math.min(1, (q.z + 3) / 6));
      ctx.fillStyle = COLORS[n.i][1]; ctx.strokeStyle = this._colors ? this._colors[2] : '#1a0f1f'; ctx.lineWidth = 1.5; ctx.beginPath();
      if (n.j === 0) ctx.arc(x, y, s, 0, TAU);
      else if (n.j === 1) { ctx.moveTo(x, y - s * 1.25); ctx.lineTo(x + s * 1.15, y + s * 0.85); ctx.lineTo(x - s * 1.15, y + s * 0.85); ctx.closePath(); }
      else if (n.j === 2) ctx.rect(x - s * 0.9, y - s * 0.9, s * 1.8, s * 1.8);
      else { ctx.moveTo(x, y - s * 1.3); ctx.lineTo(x + s * 1.05, y); ctx.lineTo(x, y + s * 1.3); ctx.lineTo(x - s * 1.05, y); ctx.closePath(); }
      ctx.fill(); ctx.stroke();
    }
    ctx.globalAlpha = 1;
    if (this._flash) {
      const t = (now - this._flash.t) / 450;
      if (t >= 1) this._flash = null;
      else {
        const q = this._proj.find((o) => o.k === this._flash.k);
        if (q) { ctx.strokeStyle = '#fff'; ctx.globalAlpha = 1 - t; ctx.lineWidth = 2; ctx.beginPath(); ctx.arc(q.x, q.y, 10 + t * 18, 0, TAU); ctx.stroke(); ctx.globalAlpha = 1; }
      }
    }
    this._need = !!this._anim || !!this._flash;
  }
}

/** Register the element. Safe to call more than once. */
export function defineFourDPad(tag = 'fourd-pad') {
  if (typeof customElements !== 'undefined' && !customElements.get(tag)) customElements.define(tag, FourDPad);
}
