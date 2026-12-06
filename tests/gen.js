/* Deterministic test data, the same generators as tests/make_vectors.py */
const WORDS = "the quick brown fox jumps over a lazy dog while seven wizards quietly judge both pack and my box with five dozen liquor jugs".split(" ");
const step = x => Number((BigInt(x) * 1103515245n + 12345n) & 0x7fffffffn);
function rnd(n, seed) { let x = seed; const o = new Uint8Array(n); for (let i = 0; i < n; i++) { x = step(x); o[i] = (x >> 16) & 255; } return o; }
function text(n, seed) {
  let x = seed, size = 0; const parts = [];
  while (size < n) { x = step(x); const w = WORDS[(x >> 16) % WORDS.length]; parts.push(w); size += w.length + 1; }
  return new Uint8Array(Buffer.from(parts.join(" ").slice(0, n), "latin1"));
}
function change(d, seed, every) { const b = d.slice(); let x = seed; for (let i = 0; i < b.length; i += every) { x = step(x); b[i] = (x >> 16) & 255; } return b; }
const make = c => c.kind === "rnd" ? rnd(c.n, c.seed) : text(c.n, c.seed);
module.exports = { rnd, text, change, make };
