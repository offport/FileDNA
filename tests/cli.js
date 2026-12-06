/* Developer tool: run the analysis on a file from the command line.
   node tests/cli.js <file> [--json|--md]   (default: a short summary) */
const fs = require("fs"), path = require("path");
require("../src/hashes.js"); require("../src/ordinals.js"); require("../src/places.js"); require("../src/formats.js"); require("../src/formats2.js");
const FD = require("../src/core.js");
async function analyzeFile(file, name) {
  const fd = fs.openSync(file, "r"), st = fs.fstatSync(fd);
  const src = { name: name || path.basename(file), size: st.size, mime: "", modified: st.mtimeMs,
    read: async (o, n) => { const b = Buffer.alloc(n); fs.readSync(fd, b, 0, n, o); return new Uint8Array(b.buffer, b.byteOffset, n); } };
  try { return await FD.analyze(src); } finally { fs.closeSync(fd); }
}
module.exports = { FD, analyzeFile };
if (require.main === module) (async () => {
  const a = await analyzeFile(process.argv[2]);
  if (process.argv.includes("--json")) return console.log(FD.report.json(a));
  if (process.argv.includes("--md")) return console.log(FD.report.markdown(a));
  console.log(a.type.id, "|", a.type.label, "| entropy", a.entropy.total, "| strings", a.strings.ascii, a.strings.wide);
  console.log(a.summary.headline, "-", a.summary.text);
  for (const f of a.flags) console.log("  [" + f.sev + "] " + f.id + ": " + f.title);
  for (const n of a.notes) console.log("  note:", n);
  for (const s of a.sections) { console.log("==", s.title); (s.rows || []).forEach(r => console.log("   ", r[0] + ":", String(r[1]).slice(0, 160))); if (s.table) { console.log("    [" + s.cols.join(" | ") + "]", s.table.length, "rows"); s.table.slice(0, 6).forEach(r => console.log("     ", r.map(x => String(x).slice(0, 70)).join(" | "))); } }
  if (a.extra) console.log("extra:", JSON.stringify(a.extra));
  console.log("hashes:", a.hashList.filter(h => /imphash|ssdeep|tlsh|md5/.test(h[0])).map(h => h[0] + "=" + h[2]).join("  "));
  const I = a.indicators; console.log("indicators:", Object.keys(I).map(k => k + ":" + I[k].length).join(" "));
})().catch(e => { console.error(e); process.exit(1); });
