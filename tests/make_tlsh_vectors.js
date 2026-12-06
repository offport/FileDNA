/* Adds TLSH expectations to tests/vectors.json from an independent implementation:
   the npm package "tlsh" (idealista/tlsh-js, Apache 2.0).  Usage: node make_tlsh_vectors.js <path to node_modules> */
const fs = require("fs"), path = require("path");
const ref = require(path.join(process.argv[2], "tlsh"));
const { make, change } = require("./gen.js");
const file = path.join(__dirname, "vectors.json"), v = JSON.parse(fs.readFileSync(file, "utf8"));
const h = d => { try { return ref(Buffer.from(d).toString("latin1")); } catch (e) { return null; } };
for (const c of v.cases) c.tlsh = h(make(c));
for (const p of v.pairs) if (p.kind) { p.ta = h(make(p)); p.tb = h(change(make(p), p.seed + 1, p.every)); }
fs.writeFileSync(file, JSON.stringify(v, null, 1) + "\n");
console.log(v.cases.map(c => c.n + ":" + (c.tlsh ? c.tlsh.slice(0, 8) : "-")).join(" "));
