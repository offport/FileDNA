/* File DNA — hashes. Every function here is written for this page and tested against
   reference implementations (see tests/). Works in a browser and in Node.
   TLSH: the algorithm, its substitution table and its length table come from
   Trend Micro's TLSH (https://github.com/trendmicro/tlsh), Apache 2.0 or BSD licence. */
(function (root) {
"use strict";
const FD = root.FD || (root.FD = {});
const HEX = [];
for (let i = 0; i < 256; i++) HEX.push((i < 16 ? "0" : "") + i.toString(16));
function toHex(u8) { let s = ""; for (let i = 0; i < u8.length; i++) s += HEX[u8[i]]; return s; }

/* ---- shared block buffering for MD5 / SHA-1 / SHA-2 ---- */
class BlockHash {
  constructor(bs) { this.bs = bs; this.buf = new Uint8Array(bs); this.n = 0; this.len = 0; }
  update(d) {
    this.len += d.length;
    let i = 0;
    if (this.n) {
      const t = Math.min(this.bs - this.n, d.length);
      this.buf.set(d.subarray(0, t), this.n); this.n += t; i = t;
      if (this.n < this.bs) return this;
      this.block(this.buf, 0); this.n = 0;
    }
    for (; i + this.bs <= d.length; i += this.bs) this.block(d, i);
    if (i < d.length) { this.buf.set(d.subarray(i), 0); this.n = d.length - i; }
    return this;
  }
  /* pad with 0x80, zeros and the bit length (lenBytes wide) */
  pad(lenBytes, bigEndian) {
    const len = this.len, bs = this.bs;
    const padLen = ((this.n + 1 + lenBytes) <= bs ? bs : 2 * bs) - this.n;
    const p = new Uint8Array(padLen); p[0] = 0x80;
    const hi = Math.floor(len / 0x20000000) >>> 0, lo = ((len % 0x20000000) * 8) >>> 0;
    const dv = new DataView(p.buffer);
    if (bigEndian) { dv.setUint32(padLen - 8, hi); dv.setUint32(padLen - 4, lo); }
    else { dv.setUint32(padLen - 8, lo, true); dv.setUint32(padLen - 4, hi, true); }
    const keep = this.len; this.update(p); this.len = keep;
  }
}

/* ---- MD5 ---- */
const MD5K = new Int32Array(64), MD5S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
for (let i = 0; i < 64; i++) MD5K[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 4294967296) | 0;
class MD5 extends BlockHash {
  constructor() { super(64); this.h = new Int32Array([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]); this.w = new Int32Array(16); }
  block(d, o) {
    const w = this.w, h = this.h;
    for (let i = 0; i < 16; i++, o += 4) w[i] = d[o] | d[o + 1] << 8 | d[o + 2] << 16 | d[o + 3] << 24;
    let a = h[0], b = h[1], c = h[2], e = h[3];
    for (let i = 0; i < 64; i++) {
      let f, g;
      if (i < 16) { f = (b & c) | (~b & e); g = i; }
      else if (i < 32) { f = (e & b) | (~e & c); g = (5 * i + 1) & 15; }
      else if (i < 48) { f = b ^ c ^ e; g = (3 * i + 5) & 15; }
      else { f = c ^ (b | ~e); g = (7 * i) & 15; }
      const s = MD5S[(i >> 4) * 4 + (i & 3)];
      const t = (a + f + MD5K[i] + w[g]) | 0;
      a = e; e = c; c = b; b = (b + (t << s | t >>> (32 - s))) | 0;
    }
    h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + e) | 0;
  }
  digest() {
    this.pad(8, false);
    const out = new Uint8Array(16), dv = new DataView(out.buffer);
    for (let i = 0; i < 4; i++) dv.setInt32(i * 4, this.h[i], true);
    return toHex(out);
  }
}

/* ---- SHA-1 ---- */
class SHA1 extends BlockHash {
  constructor() { super(64); this.h = new Int32Array([0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]); this.w = new Int32Array(80); }
  block(d, o) {
    const w = this.w, h = this.h;
    for (let i = 0; i < 16; i++, o += 4) w[i] = d[o] << 24 | d[o + 1] << 16 | d[o + 2] << 8 | d[o + 3];
    for (let i = 16; i < 80; i++) { const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]; w[i] = x << 1 | x >>> 31; }
    let a = h[0], b = h[1], c = h[2], e = h[3], f = h[4];
    for (let i = 0; i < 80; i++) {
      let g, k;
      if (i < 20) { g = (b & c) | (~b & e); k = 0x5a827999; }
      else if (i < 40) { g = b ^ c ^ e; k = 0x6ed9eba1; }
      else if (i < 60) { g = (b & c) | (b & e) | (c & e); k = 0x8f1bbcdc; }
      else { g = b ^ c ^ e; k = 0xca62c1d6; }
      const t = ((a << 5 | a >>> 27) + g + f + k + w[i]) | 0;
      f = e; e = c; c = b << 30 | b >>> 2; b = a; a = t;
    }
    h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + e) | 0; h[4] = (h[4] + f) | 0;
  }
  digest() {
    this.pad(8, true);
    const out = new Uint8Array(20), dv = new DataView(out.buffer);
    for (let i = 0; i < 5; i++) dv.setInt32(i * 4, this.h[i]);
    return toHex(out);
  }
}

/* ---- SHA-256 ---- */
function primes(n) { const p = []; for (let c = 2; p.length < n; c++) { let ok = true; for (const q of p) { if (q * q > c) break; if (c % q === 0) { ok = false; break; } } if (ok) p.push(c); } return p; }
const PR = primes(80);
function iroot(n, k) { /* integer k-th root of a BigInt */
  if (n < 2n) return n;
  let x = 1n << BigInt(Math.ceil(n.toString(2).length / k) + 1);
  for (;;) { const y = ((BigInt(k) - 1n) * x + n / (x ** (BigInt(k) - 1n))) / BigInt(k); if (y >= x) return x; x = y; }
}
const M64 = (1n << 64n) - 1n;
const SQ64 = PR.slice(0, 8).map(p => iroot(BigInt(p) << 128n, 2) & M64);   /* fractional part of sqrt(p), 64 bits */
const CB64 = PR.map(p => iroot(BigInt(p) << 192n, 3) & M64);              /* fractional part of cbrt(p), 64 bits */
const K256 = new Int32Array(64); for (let i = 0; i < 64; i++) K256[i] = Number(CB64[i] >> 32n) | 0;
const IV256 = SQ64.map(v => Number(v >> 32n) | 0);
class SHA256 extends BlockHash {
  constructor() { super(64); this.h = new Int32Array(IV256); this.w = new Int32Array(64); }
  block(d, o) {
    const w = this.w, h = this.h;
    for (let i = 0; i < 16; i++, o += 4) w[i] = d[o] << 24 | d[o + 1] << 16 | d[o + 2] << 8 | d[o + 3];
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15], y = w[i - 2];
      w[i] = (w[i - 16] + ((x >>> 7 | x << 25) ^ (x >>> 18 | x << 14) ^ (x >>> 3)) + w[i - 7] + ((y >>> 17 | y << 15) ^ (y >>> 19 | y << 13) ^ (y >>> 10))) | 0;
    }
    let a = h[0], b = h[1], c = h[2], e = h[3], f = h[4], g = h[5], k = h[6], l = h[7];
    for (let i = 0; i < 64; i++) {
      const t1 = (l + ((f >>> 6 | f << 26) ^ (f >>> 11 | f << 21) ^ (f >>> 25 | f << 7)) + ((f & g) ^ (~f & k)) + K256[i] + w[i]) | 0;
      const t2 = (((a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      l = k; k = g; g = f; f = (e + t1) | 0; e = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    h[0] = (h[0] + a) | 0; h[1] = (h[1] + b) | 0; h[2] = (h[2] + c) | 0; h[3] = (h[3] + e) | 0;
    h[4] = (h[4] + f) | 0; h[5] = (h[5] + g) | 0; h[6] = (h[6] + k) | 0; h[7] = (h[7] + l) | 0;
  }
  digestBytes() {
    this.pad(8, true);
    const out = new Uint8Array(32), dv = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) dv.setInt32(i * 4, this.h[i]);
    return out;
  }
  digest() { return toHex(this.digestBytes()); }
}

/* ---- SHA-512 (64-bit words as high/low 32-bit halves) ---- */
const K512H = new Int32Array(80), K512L = new Int32Array(80);
for (let i = 0; i < 80; i++) { K512H[i] = Number(CB64[i] >> 32n) | 0; K512L[i] = Number(CB64[i] & 0xffffffffn) | 0; }
class SHA512 extends BlockHash {
  constructor() {
    super(128);
    this.hh = new Int32Array(8); this.hl = new Int32Array(8);
    for (let i = 0; i < 8; i++) { this.hh[i] = Number(SQ64[i] >> 32n) | 0; this.hl[i] = Number(SQ64[i] & 0xffffffffn) | 0; }
    this.wh = new Int32Array(80); this.wl = new Int32Array(80);
  }
  block(d, o) {
    const wh = this.wh, wl = this.wl, hh = this.hh, hl = this.hl;
    for (let i = 0; i < 16; i++, o += 8) {
      wh[i] = d[o] << 24 | d[o + 1] << 16 | d[o + 2] << 8 | d[o + 3];
      wl[i] = d[o + 4] << 24 | d[o + 5] << 16 | d[o + 6] << 8 | d[o + 7];
    }
    for (let i = 16; i < 80; i++) {
      const ah = wh[i - 15], al = wl[i - 15], bh = wh[i - 2], bl = wl[i - 2];
      /* s0 = rotr1 ^ rotr8 ^ shr7 ; s1 = rotr19 ^ rotr61 ^ shr6 */
      const s0h = (ah >>> 1 | al << 31) ^ (ah >>> 8 | al << 24) ^ (ah >>> 7);
      const s0l = (al >>> 1 | ah << 31) ^ (al >>> 8 | ah << 24) ^ (al >>> 7 | ah << 25);
      const s1h = (bh >>> 19 | bl << 13) ^ (bl >>> 29 | bh << 3) ^ (bh >>> 6);
      const s1l = (bl >>> 19 | bh << 13) ^ (bh >>> 29 | bl << 3) ^ (bl >>> 6 | bh << 26);
      const l = (wl[i - 16] >>> 0) + (s0l >>> 0) + (wl[i - 7] >>> 0) + (s1l >>> 0);
      wl[i] = l | 0;
      wh[i] = (wh[i - 16] + s0h + wh[i - 7] + s1h + Math.floor(l / 4294967296)) | 0;
    }
    let ah = hh[0], al = hl[0], bh = hh[1], bl = hl[1], ch = hh[2], cl = hl[2], dh = hh[3], dl = hl[3];
    let eh = hh[4], el = hl[4], fh = hh[5], fl = hl[5], gh = hh[6], gl = hl[6], kh = hh[7], kl = hl[7];
    for (let i = 0; i < 80; i++) {
      /* S1 = rotr14 ^ rotr18 ^ rotr41 ; S0 = rotr28 ^ rotr34 ^ rotr39 */
      const S1h = (eh >>> 14 | el << 18) ^ (eh >>> 18 | el << 14) ^ (el >>> 9 | eh << 23);
      const S1l = (el >>> 14 | eh << 18) ^ (el >>> 18 | eh << 14) ^ (eh >>> 9 | el << 23);
      const chh = (eh & fh) ^ (~eh & gh), chl = (el & fl) ^ (~el & gl);
      const t1l = (kl >>> 0) + (S1l >>> 0) + (chl >>> 0) + (K512L[i] >>> 0) + (wl[i] >>> 0);
      const t1h = (kh + S1h + chh + K512H[i] + wh[i] + Math.floor(t1l / 4294967296)) | 0;
      const S0h = (ah >>> 28 | al << 4) ^ (al >>> 2 | ah << 30) ^ (al >>> 7 | ah << 25);
      const S0l = (al >>> 28 | ah << 4) ^ (ah >>> 2 | al << 30) ^ (ah >>> 7 | al << 25);
      const mh = (ah & bh) ^ (ah & ch) ^ (bh & ch), ml = (al & bl) ^ (al & cl) ^ (bl & cl);
      const t2l = (S0l >>> 0) + (ml >>> 0);
      const t2h = (S0h + mh + Math.floor(t2l / 4294967296)) | 0;
      kh = gh; kl = gl; gh = fh; gl = fl; fh = eh; fl = el;
      const nl = (dl >>> 0) + ((t1l | 0) >>> 0);
      el = nl | 0; eh = (dh + t1h + Math.floor(nl / 4294967296)) | 0;
      dh = ch; dl = cl; ch = bh; cl = bl; bh = ah; bl = al;
      const xl = ((t1l | 0) >>> 0) + ((t2l | 0) >>> 0);
      al = xl | 0; ah = (t1h + t2h + Math.floor(xl / 4294967296)) | 0;
    }
    const add = (i, xh, xl) => { const l = (hl[i] >>> 0) + (xl >>> 0); hl[i] = l | 0; hh[i] = (hh[i] + xh + Math.floor(l / 4294967296)) | 0; };
    add(0, ah, al); add(1, bh, bl); add(2, ch, cl); add(3, dh, dl); add(4, eh, el); add(5, fh, fl); add(6, gh, gl); add(7, kh, kl);
  }
  digest() {
    this.pad(16, true);
    const out = new Uint8Array(64), dv = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) { dv.setInt32(i * 8, this.hh[i]); dv.setInt32(i * 8 + 4, this.hl[i]); }
    return toHex(out);
  }
}

/* ---- SHA3-256 (Keccak-f[1600], lanes as low/high 32-bit halves) ---- */
const KRC = new Uint32Array(48), KROT = new Uint8Array(25), KPI = new Uint8Array(25);
(function () {
  let r = 1;                                   /* round constants from the LFSR in the standard */
  for (let i = 0; i < 24; i++) {
    let lo = 0, hi = 0;
    for (let j = 0; j < 7; j++) {
      if (r & 1) { const bit = (1 << j) - 1; if (bit < 32) lo |= 1 << bit; else hi |= 1 << (bit - 32); }
      r = (r << 1) ^ ((r & 0x80) ? 0x171 : 0);
    }
    KRC[i * 2] = lo >>> 0; KRC[i * 2 + 1] = hi >>> 0;
  }
  let x = 1, y = 0;                            /* rotation offsets and the pi permutation */
  for (let t = 0; t < 24; t++) {
    KROT[x + 5 * y] = ((t + 1) * (t + 2) / 2) % 64;
    const nx = y, ny = (2 * x + 3 * y) % 5; x = nx; y = ny;
  }
  for (x = 0; x < 5; x++) for (y = 0; y < 5; y++) KPI[x + 5 * y] = y + 5 * ((2 * x + 3 * y) % 5);
})();
class SHA3_256 {
  constructor() { this.s = new Uint32Array(50); this.t = new Uint32Array(50); this.c = new Uint32Array(10); this.rate = 136; this.buf = new Uint8Array(136); this.n = 0; }
  absorb(d, o) {
    const s = this.s;
    for (let i = 0; i < 34; i++, o += 4) s[i] ^= d[o] | d[o + 1] << 8 | d[o + 2] << 16 | d[o + 3] << 24;
    this.f();
  }
  f() {
    const s = this.s, t = this.t, c = this.c;
    for (let rnd = 0; rnd < 24; rnd++) {
      for (let x = 0; x < 5; x++) {
        c[2 * x] = s[2 * x] ^ s[2 * x + 10] ^ s[2 * x + 20] ^ s[2 * x + 30] ^ s[2 * x + 40];
        c[2 * x + 1] = s[2 * x + 1] ^ s[2 * x + 11] ^ s[2 * x + 21] ^ s[2 * x + 31] ^ s[2 * x + 41];
      }
      for (let x = 0; x < 5; x++) {
        const p = 2 * ((x + 4) % 5), q = 2 * ((x + 1) % 5);
        const dl = c[p] ^ (c[q] << 1 | c[q + 1] >>> 31), dh = c[p + 1] ^ (c[q + 1] << 1 | c[q] >>> 31);
        for (let y = 0; y < 50; y += 10) { s[y + 2 * x] ^= dl; s[y + 2 * x + 1] ^= dh; }
      }
      for (let i = 0; i < 25; i++) {              /* rho and pi */
        const r = KROT[i], lo = s[2 * i], hi = s[2 * i + 1], j = 2 * KPI[i];
        if (r === 0) { t[j] = lo; t[j + 1] = hi; }
        else if (r < 32) { t[j] = lo << r | hi >>> (32 - r); t[j + 1] = hi << r | lo >>> (32 - r); }
        else if (r === 32) { t[j] = hi; t[j + 1] = lo; }
        else { const q = r - 32; t[j] = hi << q | lo >>> (32 - q); t[j + 1] = lo << q | hi >>> (32 - q); }
      }
      for (let y = 0; y < 50; y += 10) for (let x = 0; x < 10; x += 2) {   /* chi */
        const a = (x + 2) % 10, b = (x + 4) % 10;
        s[y + x] = t[y + x] ^ (~t[y + a] & t[y + b]);
        s[y + x + 1] = t[y + x + 1] ^ (~t[y + a + 1] & t[y + b + 1]);
      }
      s[0] ^= KRC[2 * rnd]; s[1] ^= KRC[2 * rnd + 1];
    }
  }
  update(d) {
    let i = 0; const r = this.rate;
    if (this.n) {
      const k = Math.min(r - this.n, d.length);
      this.buf.set(d.subarray(0, k), this.n); this.n += k; i = k;
      if (this.n < r) return this;
      this.absorb(this.buf, 0); this.n = 0;
    }
    for (; i + r <= d.length; i += r) this.absorb(d, i);
    if (i < d.length) { this.buf.set(d.subarray(i), 0); this.n = d.length - i; }
    return this;
  }
  digest() {
    this.buf.fill(0, this.n); this.buf[this.n] ^= 0x06; this.buf[this.rate - 1] ^= 0x80;
    this.absorb(this.buf, 0);
    const out = new Uint8Array(32), dv = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) dv.setUint32(i * 4, this.s[i], true);
    return toHex(out);
  }
}

/* ---- BLAKE3 (default 32-byte output, no key) ---- */
const B3PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const B3_START = 1, B3_END = 2, B3_PARENT = 4, B3_ROOT = 8;
const b3v = new Int32Array(16), b3m = new Int32Array(16), b3t = new Int32Array(16);
function b3compress(cv, m, cLo, cHi, blen, flags, out) {
  const v = b3v;
  for (let i = 0; i < 8; i++) v[i] = cv[i];
  v[8] = IV256[0]; v[9] = IV256[1]; v[10] = IV256[2]; v[11] = IV256[3];
  v[12] = cLo; v[13] = cHi; v[14] = blen; v[15] = flags;
  const w = b3m; for (let i = 0; i < 16; i++) w[i] = m[i];
  for (let r = 0; r < 7; r++) {
    for (let k = 0; k < 8; k++) {
      let a, b, c, d;
      if (k < 4) { a = k; b = 4 + k; c = 8 + k; d = 12 + k; }
      else { a = k - 4; b = 4 + ((k - 3) & 3); c = 8 + ((k - 2) & 3); d = 12 + ((k - 1) & 3); }
      let x;
      v[a] = (v[a] + v[b] + w[2 * k]) | 0; x = v[d] ^ v[a]; v[d] = x >>> 16 | x << 16;
      v[c] = (v[c] + v[d]) | 0; x = v[b] ^ v[c]; v[b] = x >>> 12 | x << 20;
      v[a] = (v[a] + v[b] + w[2 * k + 1]) | 0; x = v[d] ^ v[a]; v[d] = x >>> 8 | x << 24;
      v[c] = (v[c] + v[d]) | 0; x = v[b] ^ v[c]; v[b] = x >>> 7 | x << 25;
    }
    if (r < 6) { for (let i = 0; i < 16; i++) b3t[i] = w[B3PERM[i]]; for (let i = 0; i < 16; i++) w[i] = b3t[i]; }
  }
  for (let i = 0; i < 8; i++) out[i] = v[i] ^ v[i + 8];
}
class BLAKE3 {
  constructor() {
    this.cv = new Int32Array(IV256);       /* chaining value of the chunk in progress */
    this.buf = new Uint8Array(64); this.n = 0;   /* block in progress */
    this.blocks = 0;                        /* blocks already compressed in this chunk */
    this.chunk = 0;                         /* chunk counter */
    this.stack = []; this.m = new Int32Array(16);
  }
  words(d, o) { const m = this.m; for (let i = 0; i < 16; i++, o += 4) m[i] = d[o] | d[o + 1] << 8 | d[o + 2] << 16 | d[o + 3] << 24; return m; }
  counterHi() { return Math.floor(this.chunk / 4294967296) | 0; }
  update(d) {
    let i = 0;
    while (i < d.length) {
      if (this.n === 64) {                  /* a full block is waiting and more data arrived: it is not the last one */
        if (this.blocks === 15) {           /* it closes a chunk */
          const out = new Int32Array(8);
          b3compress(this.cv, this.words(this.buf, 0), this.chunk | 0, this.counterHi(), 64, B3_END, out);
          this.pushChunk(out);
          this.cv = new Int32Array(IV256); this.blocks = 0; this.chunk++;
        } else {
          b3compress(this.cv, this.words(this.buf, 0), this.chunk | 0, this.counterHi(), 64, this.blocks === 0 ? B3_START : 0, this.cv);
          this.blocks++;
        }
        this.n = 0;
      }
      const k = Math.min(64 - this.n, d.length - i);
      this.buf.set(d.subarray(i, i + k), this.n); this.n += k; i += k;
    }
    return this;
  }
  pushChunk(cv) {
    let total = this.chunk + 1;             /* chunks finished so far, including this one */
    while (total % 2 === 0) { cv = this.parent(this.stack.pop(), cv, 0); total /= 2; }
    this.stack.push(cv);
  }
  parent(left, right, extra) {
    const m = this.m; for (let i = 0; i < 8; i++) { m[i] = left[i]; m[8 + i] = right[i]; }
    const out = new Int32Array(8);
    b3compress(IV256, m, 0, 0, 64, B3_PARENT | extra, out);
    return out;
  }
  digest() {
    this.buf.fill(0, this.n);
    const flags = (this.blocks === 0 ? B3_START : 0) | B3_END;
    let out = new Int32Array(8);
    if (!this.stack.length) b3compress(this.cv, this.words(this.buf, 0), this.chunk | 0, this.counterHi(), this.n, flags | B3_ROOT, out);
    else {
      b3compress(this.cv, this.words(this.buf, 0), this.chunk | 0, this.counterHi(), this.n, flags, out);
      while (this.stack.length) out = this.parent(this.stack.pop(), out, this.stack.length ? 0 : B3_ROOT);
    }
    const bytes = new Uint8Array(32), dv = new DataView(bytes.buffer);
    for (let i = 0; i < 8; i++) dv.setInt32(i * 4, out[i], true);
    return toHex(bytes);
  }
}

/* ---- CRC-32 (the one used by ZIP and PNG) ---- */
const CRCT = new Int32Array(256);
for (let i = 0; i < 256; i++) { let c = i; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; CRCT[i] = c; }
class CRC32 {
  constructor() { this.c = -1; }
  update(d) { let c = this.c; for (let i = 0; i < d.length; i++) c = CRCT[(c ^ d[i]) & 255] ^ (c >>> 8); this.c = c; return this; }
  digest() { return ((this.c ^ -1) >>> 0).toString(16).padStart(8, "0"); }
}

/* ---- ssdeep (context-triggered piecewise hash, the "spamsum" algorithm) ---- */
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const SS_INIT = 0x28021967, SS_LEN = 64, SS_MIN = 3, SS_WIN = 7;
function ssdeepOnce(d, bs) {
  const win = new Uint8Array(SS_WIN);
  let r1 = 0, r2 = 0, r3 = 0, n = 0, h = 0, h1 = SS_INIT, h2 = SS_INIT;
  const a = new Array(SS_LEN).fill(""), b = new Array(SS_LEN / 2).fill("");
  let j = 0, k = 0;
  const bs2 = bs * 2;
  for (let i = 0; i < d.length; i++) {
    const c = d[i];
    r2 = (r2 - r1 + SS_WIN * c) | 0; r1 = (r1 + c - win[n]) | 0; win[n] = c; n = n === SS_WIN - 1 ? 0 : n + 1;
    r3 = ((r3 << 5) ^ c) | 0;
    h = (r1 + r2 + r3) >>> 0;
    h1 = Math.imul(h1, 0x01000193) ^ c; h2 = Math.imul(h2, 0x01000193) ^ c;
    if (h % bs === bs - 1) {
      a[j] = B64[(h1 >>> 0) % 64];
      if (j < SS_LEN - 1) { h1 = SS_INIT; j++; }
    }
    if (h % bs2 === bs2 - 1) {
      b[k] = B64[(h2 >>> 0) % 64];
      if (k < SS_LEN / 2 - 1) { h2 = SS_INIT; k++; }
    }
  }
  if (h !== 0) { a[j] = B64[(h1 >>> 0) % 64]; b[k] = B64[(h2 >>> 0) % 64]; }
  return { s1: a.join(""), s2: b.join(""), j };
}
function ssdeep(d) {
  let bs = SS_MIN;
  while (bs * SS_LEN < d.length) bs *= 2;
  for (;;) {
    const r = ssdeepOnce(d, bs);
    if (bs > SS_MIN && r.s1.length < SS_LEN / 2) { bs = bs / 2; continue; }
    return bs + ":" + r.s1 + ":" + r.s2;
  }
}
function ssElim(s) { let o = ""; for (let i = 0; i < s.length; i++) if (i < 3 || s[i] !== s[i - 1] || s[i] !== s[i - 2] || s[i] !== s[i - 3]) o += s[i]; return o; }
function ssCommon(a, b) { for (let i = 0; i + SS_WIN <= a.length; i++) if (b.includes(a.substr(i, SS_WIN))) return true; return false; }
function ssEdit(a, b, sub) {  /* insert 1, delete 1, change 2 (as ssdeep counts it) */
  let prev = new Array(b.length + 1), cur = new Array(b.length + 1);
  for (let j = 0; j <= b.length; j++) prev[j] = j;
  for (let i = 1; i <= a.length; i++) {
    cur[0] = i;
    for (let j = 1; j <= b.length; j++) cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : sub));
    const t = prev; prev = cur; cur = t;
  }
  return prev[b.length];
}
function ssScore(a, b, bs, sub) {
  if (!a.length || !b.length || !ssCommon(a, b)) return 0;
  let s = ssEdit(a, b, sub);
  s = Math.floor(s * SS_LEN / (a.length + b.length));
  s = 100 - Math.floor(100 * s / SS_LEN);
  if (bs >= Math.floor((99 + SS_WIN) / SS_WIN) * SS_MIN) return s;
  return Math.min(s, Math.floor(bs / SS_MIN) * Math.min(a.length, b.length));
}
/* 0 = nothing in common, 100 = identical or nearly so; null when a hash is missing */
function ssdeepCompare(x, y, sub) {
  if (!x || !y) return null;
  sub = sub || 2;
  const p = x.split(":"), q = y.split(":");
  if (p.length < 3 || q.length < 3) return null;
  const b1 = +p[0], b2 = +q[0];
  if (b1 !== b2 && b1 !== b2 * 2 && b2 !== b1 * 2) return 0;
  const a1 = ssElim(p[1]), a2 = ssElim(p[2]), c1 = ssElim(q[1]), c2 = ssElim(q[2]);
  if (b1 === b2 && a1 === c1 && a2 === c2 && a1.length) return 100;
  if (b1 === b2) return Math.max(ssScore(a1, c1, b1, sub), ssScore(a2, c2, b1 * 2, sub));
  if (b1 === b2 * 2) return ssScore(a1, c2, b1, sub);
  return ssScore(a2, c1, b2, sub);
}

/* ---- TLSH (128 buckets, 1-byte checksum, "T1" form) ---- */
const TV = new Uint8Array([1,87,49,12,176,178,102,166,121,193,6,84,249,230,44,163,14,197,213,181,161,85,218,80,64,239,24,226,236,142,38,200,110,177,104,103,141,253,255,50,77,101,81,18,45,96,31,222,25,107,190,70,86,237,240,34,72,242,20,214,244,227,149,235,97,234,57,22,60,250,82,175,208,5,127,199,111,62,135,248,174,169,211,58,66,154,106,195,245,171,17,187,182,179,0,243,132,56,148,75,128,133,158,100,130,126,91,13,153,246,216,219,119,68,223,78,83,88,201,99,122,11,92,32,136,114,52,10,138,30,48,183,156,35,61,26,143,74,251,94,129,162,63,152,170,7,115,167,241,206,3,150,55,59,151,220,90,53,23,131,125,173,15,238,79,95,89,16,105,137,225,224,217,160,37,123,118,73,2,157,46,116,9,145,134,228,207,212,202,215,69,229,27,188,67,124,168,252,42,4,29,108,21,247,19,205,39,203,233,40,186,147,198,192,155,33,164,191,98,204,165,180,117,76,140,36,210,172,41,54,159,8,185,232,113,196,231,47,146,120,51,65,28,144,254,221,93,189,194,139,112,43,71,109,184,209]);
const TOPVAL = [1,2,3,5,7,11,17,25,38,57,86,129,194,291,437,656,854,1110,1443,1876,2439,3171,3475,3823,4205,4626,5088,5597,6157,6772,7450,8195,9014,9916,10907,11998,13198,14518,15970,17567,19323,21256,23382,25720,28292,31121,34233,37656,41422,45564,50121,55133,60646,66711,73382,80721,88793,97672,107439,118183,130002,143002,157302,173032,190335,209369,230306,253337,278670,306538,337191,370911,408002,448802,493682,543050,597356,657091,722800,795081,874589,962048,1058252,1164078,1280486,1408534,1549388,1704327,1874759,2062236,2268459,2495305,2744836,3019320,3321252,3653374,4018711,4420582,4862641,5348905,5883796,6472176,7119394,7831333,8614467,9475909,10423501,11465851,12612437,13873681,15261050,16787154,18465870,20312458,22343706,24578077,27035886,29739474,32713425,35984770,39583245,43541573,47895730,52685306,57953837,63749221,70124148,77136564,84850228,93335252,102668779,112935659,124229227,136652151,150317384,165349128,181884040,200072456,220079703,242087671,266296456,292926096,322218735,354440623,389884688,428873168,471760495,518936559,570830240,627913311,690704607,759775136,835752671,919327967,1011260767,1112386880,1223623232,1345985727,1480584256,1628642751,1791507135,1970657856,2167723648,2384496256,2622945920,2885240448,3173764736,3491141248,3840255616,4224281216];
function tlshMap(salt, i, j, k) { return TV[TV[TV[TV[salt] ^ i] ^ j] ^ k]; }
class TLSH {
  constructor() { this.b = new Uint32Array(256); this.w = new Uint8Array(5); this.len = 0; this.ck = 0; }
  update(d) {
    const b = this.b; let ck = this.ck, len = this.len;
    let w1 = this.w[0], w2 = this.w[1], w3 = this.w[2], w4 = this.w[3];   /* the four bytes before the current one, newest first */
    const s2 = TV[2], s3 = TV[3], s5 = TV[5], s7 = TV[7], s11 = TV[11], s13 = TV[13];
    for (let i = 0; i < d.length; i++, len++) {
      const c = d[i];
      if (len >= 4) {
        ck = TV[TV[TV[1 ^ c] ^ w1] ^ ck];
        b[TV[TV[TV[s2 ^ c] ^ w1] ^ w2]]++;
        b[TV[TV[TV[s3 ^ c] ^ w1] ^ w3]]++;
        b[TV[TV[TV[s5 ^ c] ^ w2] ^ w3]]++;
        b[TV[TV[TV[s7 ^ c] ^ w2] ^ w4]]++;
        b[TV[TV[TV[s11 ^ c] ^ w1] ^ w4]]++;
        b[TV[TV[TV[s13 ^ c] ^ w3] ^ w4]]++;
      }
      w4 = w3; w3 = w2; w2 = w1; w1 = c;
    }
    this.w[0] = w1; this.w[1] = w2; this.w[2] = w3; this.w[3] = w4; this.ck = ck; this.len = len;
    return this;
  }
  /* returns the hash, or null when the data is too short or too uniform for TLSH */
  digest() {
    if (this.len < 50) return null;
    const first = Array.from(this.b.subarray(0, 128)).sort((x, y) => x - y);
    const q1 = first[31], q2 = first[63], q3 = first[95];
    if (q3 === 0) return null;
    let nonzero = 0; for (let i = 0; i < 128; i++) if (this.b[i] > 0) nonzero++;
    if (nonzero <= 64) return null;
    const code = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      let h = 0;
      for (let j = 0; j < 4; j++) { const k = this.b[4 * i + j]; if (q3 < k) h += 3 << (j * 2); else if (q2 < k) h += 2 << (j * 2); else if (q1 < k) h += 1 << (j * 2); }
      code[i] = h;
    }
    let l = TOPVAL.length - 1; for (let i = 0; i < TOPVAL.length; i++) if (this.len <= TOPVAL[i]) { l = i; break; }
    const q1r = Math.floor(q1 * 100 / q3) % 16, q2r = Math.floor(q2 * 100 / q3) % 16;
    const sw = x => ((x & 0xf0) >> 4) | ((x & 0x0f) << 4);
    const out = new Uint8Array(35);
    out[0] = sw(this.ck); out[1] = sw(l); out[2] = sw(q1r | q2r << 4);
    for (let i = 0; i < 32; i++) out[3 + i] = code[31 - i];
    return "T1" + toHex(out).toUpperCase();
  }
}
function tlshParse(s) {
  if (!s) return null;
  if (s.startsWith("T1")) s = s.slice(2);
  if (!/^[0-9A-Fa-f]{70}$/.test(s)) return null;
  const v = []; for (let i = 0; i < 70; i += 2) v.push(parseInt(s.substr(i, 2), 16));
  const sw = x => ((x & 0xf0) >> 4) | ((x & 0x0f) << 4);
  const q = sw(v[2]);
  return { ck: sw(v[0]), l: sw(v[1]), q1: q & 15, q2: q >> 4, code: v.slice(3) };
}
function modDiff(x, y, r) { const d = Math.abs(x - y); return Math.min(d, r - d); }
/* distance: 0 = same, under about 50 = very similar, over about 150 = unrelated; null when a hash is missing */
function tlshDiff(x, y) {
  const a = tlshParse(x), b = tlshParse(y);
  if (!a || !b) return null;
  let diff = 0;
  const ld = modDiff(a.l, b.l, 256); diff += ld <= 1 ? ld : ld * 12;
  const q1 = modDiff(a.q1, b.q1, 16); diff += q1 <= 1 ? q1 : (q1 - 1) * 12;
  const q2 = modDiff(a.q2, b.q2, 16); diff += q2 <= 1 ? q2 : (q2 - 1) * 12;
  if (a.ck !== b.ck) diff++;
  for (let i = 0; i < 32; i++) for (let s = 0; s < 8; s += 2) { const d = Math.abs(((a.code[i] >> s) & 3) - ((b.code[i] >> s) & 3)); diff += d === 3 ? 6 : d; }
  return diff;
}

const one = (H, d) => new H().update(d).digest();
FD.hash = {
  MD5, SHA1, SHA256, SHA512, SHA3_256, BLAKE3, CRC32, TLSH, toHex,
  md5: d => one(MD5, d), sha1: d => one(SHA1, d), sha256: d => one(SHA256, d), sha512: d => one(SHA512, d),
  sha3: d => one(SHA3_256, d), blake3: d => one(BLAKE3, d), crc32: d => one(CRC32, d), tlsh: d => one(TLSH, d),
  ssdeep, ssdeepCompare, tlshDiff,
  /* the streaming set used for a whole file, in display order */
  LIST: [["md5", "MD5", MD5], ["sha1", "SHA-1", SHA1], ["sha256", "SHA-256", SHA256], ["sha512", "SHA-512", SHA512],
         ["sha3", "SHA3-256", SHA3_256], ["blake3", "BLAKE3", BLAKE3], ["crc32", "CRC32", CRC32]],
};
if (typeof module !== "undefined" && module.exports) module.exports = FD;
})(typeof globalThis !== "undefined" ? globalThis : this);
