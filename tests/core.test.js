/* Hashes against reference values (tests/vectors.json), and the analysis of every sample file.
   Run: node --test tests/ */
const test = require("node:test"), assert = require("node:assert"), path = require("path"), fs = require("fs"), os = require("os");
const { FD, analyzeFile } = require("./cli.js");
const { make, change } = require("./gen.js"), V = require("./vectors.json");
const S = f => path.join(__dirname, "samples", f);
const ids = a => a.flags.map(f => f.id), sev = (a, id) => (a.flags.find(f => f.id === id) || {}).sev;
const row = (a, title, key) => { const s = a.sections.find(x => x.title === title && x.rows); const r = s && s.rows.find(x => x[0] === key); return r ? r[1] : undefined; };

test("hashes match the reference implementations", () => {
  for (const c of V.cases) {
    const d = make(c);
    for (const [id, , H] of FD.hash.LIST) {
      assert.strictEqual(FD.hash[id](d), c[id], id + " " + c.kind + " " + c.n);
      const h = new H(); let i = 0, s = 1;                       /* fed in uneven pieces */
      while (i < d.length) { h.update(d.subarray(i, i + s)); i += s; s = (s * 7 + 3) % 1500 + 1; }
      assert.strictEqual(h.digest(), c[id], id + " in pieces " + c.n);
    }
    assert.strictEqual(FD.hash.ssdeep(d), c.ssdeep, "ssdeep " + c.kind + " " + c.n);
    const t = FD.hash.tlsh(d);
    if (c.tlsh) assert.strictEqual(t, "T1" + c.tlsh, "tlsh " + c.kind + " " + c.n);
    if (c.n < 50) assert.strictEqual(t, null);
  }
});
test("known answers", () => {
  const e = new Uint8Array(0), abc = new TextEncoder().encode("abc");
  assert.strictEqual(FD.hash.md5(e), "d41d8cd98f00b204e9800998ecf8427e");
  assert.strictEqual(FD.hash.sha256(abc), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.strictEqual(FD.hash.sha3(e), "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
  assert.strictEqual(FD.hash.blake3(e), "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262");
  assert.strictEqual(FD.hash.crc32(new TextEncoder().encode("123456789")), "cbf43926");
  assert.strictEqual(FD.hash.ssdeep(e), "3::");
});
test("fuzzy comparison", () => {
  /* the reference (ppdeep) counts a changed character as 1; ssdeep itself, and this page, count it as 2 */
  for (const p of V.pairs) assert.strictEqual(FD.hash.ssdeepCompare(p.a, p.b, 1), p.score, p.a);
  const d = make({ kind: "text", n: 70000, seed: 12 }), e = change(d, 13, 5000), o = make({ kind: "text", n: 70000, seed: 99 }), r = make({ kind: "rnd", n: 70000, seed: 5 });
  const h = x => FD.hash.ssdeep(x), t = x => FD.hash.tlsh(x);
  assert.strictEqual(FD.hash.ssdeepCompare(h(d), h(d)), 100);
  assert.ok(FD.hash.ssdeepCompare(h(d), h(e)) >= 60);
  assert.strictEqual(FD.hash.ssdeepCompare(h(d), h(r)), 0);
  assert.strictEqual(FD.hash.tlshDiff(t(d), t(d)), 0);
  assert.ok(FD.hash.tlshDiff(t(d), t(e)) < 30);
  assert.ok(FD.hash.tlshDiff(t(d), t(r)) > 150);
  assert.strictEqual(FD.hash.tlshDiff(t(d), null), null);
});

const EXPECT = [
  ["notes.txt", "text", [], ["ext-mismatch", "entropy"]],
  ["scan.pdf", "text", ["ext-mismatch"]],
  ["backup.jpg", "data", ["ext-mismatch", "entropy"]],
  ["photo-clean.jpg", "jpeg", [], ["gps", "extra-data", "ext-mismatch"]],
  ["photo-gps.jpg", "jpeg", ["gps", "exif-serial"], ["extra-data"]],
  ["photo-with-zip.jpg", "jpeg", ["extra-data"]],
  ["photo-place.jpg", "jpeg", ["place-text"], ["gps", "extra-data"]],
  ["drawing.png", "png", [], ["extra-data"]],
  ["drawing-extra.png", "png", ["extra-data"]],
  ["report.pdf", "pdf", [], ["pdf-js", "pdf-js-auto", "extra-data"]],
  ["invoice-js.pdf", "pdf", ["pdf-js-auto", "pdf-embedded"]],
  ["hidden-js.pdf", "pdf", ["pdf-js-auto", "pdf-launch", "pdf-obfuscated"]],
  ["report-extra.pdf", "pdf", ["extra-data"]],
  ["offer.docx", "docx", [], ["macros", "remote-template"]],
  ["offer-macro.docm", "docx", ["macros"]],
  ["offer-template.docx", "docx", ["remote-template"]],
  ["old-macro.doc", "doc", ["macros"]],
  ["letter.rtf", "rtf", ["rtf-object"]],
  ["plain.zip", "zip", [], ["archive-runs", "path-escape", "archive-password"]],
  ["mixed.zip", "zip", ["path-escape", "archive-double-ext", "archive-runs"]],
  ["locked.zip", "zip", ["archive-password", "archive-runs"]],
  ["plain.7z", "7z", [], ["archive-password"]],
  ["locked-names.7z", "7z", ["archive-password"]],
  ["files.tar", "tar", ["archive-runs"]],
  ["notes.txt.gz", "gzip", []],
  ["hello.exe", "pe", ["runs-code"], ["ext-mismatch", "name-double", "pe-packed", "extra-data"]],
  ["hello-with-payload.exe", "pe", ["extra-data"]],
  ["holiday-photo.jpg.exe", "pe", ["name-double"]],
  ["picture.jpg", "pe", ["ext-mismatch"]],
  ["tool.elf", "elf", ["runs-code"]],
  ["tool.macho", "macho", ["runs-code"], ["ext-mismatch"]],
  ["Invoice 2026.pdf.lnk", "lnk", ["lnk-interpreter", "lnk-remote", "lnk-long", "lnk-ps", "lnk-min", "lnk-icon", "name-double"]],
  ["demo-cert.pem", "pem", ["cert-expired", "cert-self"]],
  ["demo-cert.der", "der", ["cert-expired", "cert-self"]],
  ["update.ps1", "text", ["script-patterns", "runs-code"]],
  ["login.html", "html", ["html-phish"]],
  ["badge.svg", "svg", ["svg-script"]],
  ["message.eml", "eml", ["eml-replyto"]],
];
for (const [file, type, must, mustNot] of EXPECT) test("sample " + file, async t => {
  if (!fs.existsSync(S(file))) return t.skip("sample not generated on this machine");
  const a = await analyzeFile(S(file));
  assert.strictEqual(a.type.id, type);
  for (const id of must) assert.ok(ids(a).includes(id), "expected flag " + id + ", got " + ids(a).join(","));
  for (const id of mustNot || []) assert.ok(!ids(a).includes(id), "unexpected flag " + id);
  assert.ok(!ids(a).includes("malformed"), "reader failed: " + a.notes.join(" | "));
  assert.strictEqual(a.hashes.sha256, require("crypto").createHash("sha256").update(fs.readFileSync(S(file))).digest("hex"));
  JSON.parse(FD.report.json(a)); assert.ok(FD.report.markdown(a).includes("## Hashes"));
});

test("details read from the samples", async t => {
  let a = await analyzeFile(S("photo-gps.jpg"));
  assert.strictEqual(row(a, "Hidden details in the picture (EXIF)", "Camera model"), "DC-100");
  assert.strictEqual(row(a, "Hidden details in the picture (EXIF)", "GPS position"), "48.858200, 2.294500");
  assert.ok(a.sections.find(s => s.thumb), "thumbnail found");
  assert.match(row(a, "Hidden details in the picture (EXIF)", "Nearest city (approximate)"), /^Paris, France \(its centre is about \d km away\)$/);
  assert.match(a.flags.find(f => f.id === "gps").title, /near Paris, France$/);
  for (const [la, lo, city, country] of [[35.6586, 139.7454, /^Tokyo$/, "Japan"], [40.7484, -73.9857, /^New York City$/, "United States"], [46.2, 6.1, /^Gen/, "Switzerland"], [47.56, 7.59, /^Basel$/, "Switzerland"], [40.7357, -74.1724, /^Newark$/, "United States"], [-33.8568, 151.2153, /Sydney/, "Australia"], [51.5007, -0.1246, /^London$/, "United Kingdom"], [-22.9519, -43.2105, /Rio de Janeiro/, "Brazil"], [30.0444, 31.2357, /Cairo/, "Egypt"], [-17.5, 179.9, /./, "Fiji"]]) {
    const p = FD.nearestCity(la, lo); assert.match(p.city, city, p.city); assert.strictEqual(p.country, country); assert.ok(p.km < (country === "Fiji" ? 200 : 12), p.city + " " + p.km);
  }
  assert.ok(FD.nearestCity(-48.87, -123.39).km > 2000);          /* the middle of the South Pacific */
  let pl = await analyzeFile(S("photo-place.jpg"));
  assert.strictEqual(row(pl, "Picture", "Place written in the file"), "Lyon, Auvergne-Rhone-Alpes, France"); assert.strictEqual(row(pl, "Picture", "Photographer written in the file"), "Jane Example");
  assert.strictEqual(sev(a, "gps"), "med");
  a = await analyzeFile(S("photo-with-zip.jpg")); assert.strictEqual(sev(a, "extra-data"), "high"); assert.strictEqual(a.extra.looksLike, "ZIP archive");
  a = await analyzeFile(S("report.pdf"));
  assert.strictEqual(row(a, "Document", "Author"), "Jane Example"); assert.strictEqual(row(a, "Document", "Created"), "2026-01-15 10:30:00 UTC+01:00"); assert.strictEqual(row(a, "Document", "Pages"), "1");
  a = await analyzeFile(S("offer.docx"));
  assert.strictEqual(row(a, "Document details", "Author"), "Jane Example"); assert.strictEqual(row(a, "Document details", "Last saved by"), "John Sample"); assert.strictEqual(row(a, "Document details", "Company"), "Example Ltd");
  assert.ok(a.indicators.urls.includes("https://www.example.org/offer"));
  a = await analyzeFile(S("offer-macro.docm")); assert.strictEqual(sev(a, "macros"), "med");
  a = await analyzeFile(S("offer-macro.docm"), "offer.docx"); assert.strictEqual(sev(a, "macros"), "high");
  a = await analyzeFile(S("old-macro.doc"));
  assert.strictEqual(row(a, "Document details", "Author"), "Jane Example"); assert.strictEqual(row(a, "Document details", "Last saved by"), "John Sample"); assert.strictEqual(row(a, "Document details", "Created"), "2026-01-10 00:00:00 UTC");
  a = await analyzeFile(S("mixed.zip")); assert.strictEqual(row(a, "Archive", "Files inside"), "5"); assert.strictEqual(row(a, "Archive", "Archive comment"), "demo archive");
  a = await analyzeFile(S("Invoice 2026.pdf.lnk"));
  assert.strictEqual(row(a, "Shortcut", "Opens"), "C:\\FileDNA-demo-no-such-folder\\powershell.exe"); assert.strictEqual(row(a, "Shortcut", "Made on the computer named"), "desktop-demo"); assert.strictEqual(row(a, "Shortcut", "Network card of that computer"), "02:00:5e:10:00:01");
  a = await analyzeFile(S("demo-cert.pem"));
  assert.match(row(a, "Certificate", "Issued to"), /CN=demo\.example\.org/); assert.strictEqual(row(a, "Certificate", "Key"), "RSA 2048 bits"); assert.strictEqual(row(a, "Certificate", "Other names"), "demo.example.org, www.example.org"); assert.strictEqual(row(a, "Certificate", "Serial number"), "1234567890abcdef");
  const der = fs.readFileSync(S("demo-cert.der")); assert.strictEqual(row(a, "Certificate", "SHA-256 fingerprint"), require("crypto").createHash("sha256").update(der).digest("hex"));
  a = await analyzeFile(S("message.eml")); assert.strictEqual(row(a, "Email headers", "From"), "Support Team <support@example.org>"); assert.strictEqual(row(a, "Email headers", "Subject"), "Your account \u2713");
  a = await analyzeFile(S("tool.elf")); assert.strictEqual(row(a, "Program header", "Program loader"), "/lib64/ld-linux-x86-64.so.2");
  a = await analyzeFile(S("tool.macho")); assert.strictEqual(row(a, "Program header", "Libraries it needs"), "/usr/lib/libSystem.B.dylib"); assert.strictEqual(row(a, "Program header", "UUID"), "000102030405060708090A0B0C0D0E0F");
  if (fs.existsSync(S("hello.exe"))) {
    a = await analyzeFile(S("hello.exe"));
    assert.strictEqual(row(a, "Version information", "CompanyName"), "Example Ltd"); assert.strictEqual(row(a, "Version information", "FileVersion"), "1.2.3.4"); assert.strictEqual(row(a, "Program header", ".NET program"), "yes");
    assert.strictEqual(a.hashes.imphash, "f34d5f2d4577ed6d9ceec516c1f5a744");   /* the import hash of every plain .NET program */
    assert.ok(a.indicators.urls.includes("http://198.51.100.7/update.bin")); assert.ok(a.indicators.ips.includes("198.51.100.7")); assert.ok(a.indicators.emails.includes("admin@example.org"));
    assert.ok(a.indicators.paths.some(p => p.startsWith("C:\\Users\\demo")), a.indicators.paths.join()); assert.ok(a.indicators.registry.some(p => p.startsWith("HKEY_CURRENT_USER\\Software\\Demo")));
  }
});
test("a private key is flagged, and a cut-off file does not break the page", async () => {
  const pem = "-----BEGIN PRIVATE KEY-----\nTUlJQ2RnSUJBREFOQmdrcWhraUc5dzBCQVFFRkFBU0NBbUF3Z2dKY0FnRUFBb0dCQUxkZW1v\n-----END PRIVATE KEY-----\n";
  const u = new TextEncoder().encode(pem), src = b => ({ name: "server.key", size: b.length, read: async (o, n) => b.subarray(o, o + n) });
  let a = await FD.analyze(src(u)); assert.strictEqual(a.flags[0].id, "private-key"); assert.strictEqual(a.flags[0].sev, "high");
  for (const f of ["hello.exe", "offer.docx", "old-macro.doc", "photo-gps.jpg", "Invoice 2026.pdf.lnk", "tool.elf", "tool.macho", "report.pdf", "mixed.zip", "demo-cert.der", "files.tar"]) {
    if (!fs.existsSync(S(f))) continue;
    const b = new Uint8Array(fs.readFileSync(S(f)));
    for (const cut of [8, 40, 100, Math.floor(b.length / 3), Math.floor(b.length / 2), b.length - 7]) { a = await FD.analyze({ name: f, size: cut, read: async (o, n) => b.subarray(o, o + n) }); assert.ok(a.type && a.hashes.sha256, f + " cut at " + cut); }
    const junk = b.slice(); for (let i = 16; i < junk.length; i += 13) junk[i] = 255 - junk[i];
    a = await FD.analyze({ name: f, size: junk.length, read: async (o, n) => junk.subarray(o, o + n) }); assert.ok(a.summary.headline);
  }
});
test("two files side by side", async () => {
  const a = await analyzeFile(S("photo-clean.jpg")), b = await analyzeFile(S("photo-with-zip.jpg")), c = await analyzeFile(S("photo-clean.jpg"));
  assert.strictEqual(FD.compare(a, c).identical, true);
  const r = FD.compare(a, b); assert.strictEqual(r.identical, false); assert.strictEqual(r.bytes.differing, 0); assert.strictEqual(r.bytes.sizeDiff, b.file.size - a.file.size); assert.ok(r.ssdeep >= 70 || r.tlsh <= 30, r.ssdeep + " " + r.tlsh);
  assert.ok(r.rows.find(x => x.label === "SHA-256" && !x.same)); assert.ok(r.rows.find(x => x.label === "Real type" && x.same));
});

test("HEIC picture: camera details and place are read from the Exif item", async () => {
  const jpg = fs.readFileSync(S("photo-gps.jpg")), at = jpg.indexOf(Buffer.from("Exif\0\0")), tiff = jpg.subarray(at + 6, at + 4 + jpg.readUInt16BE(at - 2) - 2);
  const box = (t, ...parts) => { const b = Buffer.concat(parts); const h = Buffer.alloc(8); h.writeUInt32BE(b.length + 8, 0); h.write(t, 4, "latin1"); return Buffer.concat([h, b]); };
  const u16 = n => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; }, u32 = n => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
  const ftyp = box("ftyp", Buffer.from("heic\0\0\0\0mif1heic"));
  const infe = box("infe", Buffer.from([2, 0, 0, 0]), u16(7), u16(0), Buffer.from("Exif\0"));
  const ispe = box("iprp", box("ipco", box("ispe", u32(0), u32(4032), u32(3024))));
  const item = Buffer.concat([u32(6), Buffer.from("Exif\0\0"), tiff]);
  const meta = off => box("meta", u32(0), box("iinf", u32(0), u16(1), infe), ispe, box("iloc", Buffer.from([0, 0, 0, 0, 0x44, 0x00]), u16(1), u16(7), u16(0), u16(1), u32(off), u32(item.length)));
  const off = ftyp.length + meta(0).length + 8, file = Buffer.concat([ftyp, meta(off), box("mdat", item)]);
  const tmp = path.join(os.tmpdir(), "fdna-test.heic"); fs.writeFileSync(tmp, file);
  try {
    const a = await analyzeFile(tmp);
    assert.strictEqual(a.type.label, "HEIC image, 4032 x 3024");
    assert.match(row(a, "Hidden details in the picture (EXIF)", "Nearest city (approximate)"), /^Paris, France/);
    assert.ok(a.flags.some(f => f.id === "gps"));
    const b = await analyzeFile(S("photo-clean.jpg"));
    assert.ok(!b.flags.some(f => f.id === "gps")); assert.strictEqual(row(b, "Picture", "Camera details and place"), "none stored in this file");
  } finally { fs.unlinkSync(tmp); }
});

/* ---------- crafted input ---------- */
const analyzeBytes = async (name, data) => {
  const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "fd-")), name);
  fs.writeFileSync(f, data);
  try { return await analyzeFile(f); } finally { fs.rmSync(path.dirname(f), { recursive: true, force: true }); }
};
const zipOf = entries => {            /* stored entries only, enough for these tests */
  const local = [], central = []; let at = 0;
  for (const [name, body] of entries) {
    const n = Buffer.from(name), b = Buffer.from(body);
    const l = Buffer.alloc(30); l.writeUInt32LE(0x04034b50, 0); l.writeUInt32LE(b.length, 18); l.writeUInt32LE(b.length, 22); l.writeUInt16LE(n.length, 26);
    const c = Buffer.alloc(46); c.writeUInt32LE(0x02014b50, 0); c.writeUInt32LE(b.length, 20); c.writeUInt32LE(b.length, 24); c.writeUInt16LE(n.length, 28); c.writeUInt32LE(at, 42);
    local.push(l, n, b); central.push(c, n); at += 30 + n.length + b.length;
  }
  const cd = Buffer.concat(central), e = Buffer.alloc(22);
  e.writeUInt32LE(0x06054b50, 0); e.writeUInt16LE(entries.length, 8); e.writeUInt16LE(entries.length, 10); e.writeUInt32LE(cd.length, 12); e.writeUInt32LE(at, 16);
  return Buffer.concat([...local, cd, e]);
};
const quick = async (label, fn) => { const t0 = Date.now(), r = await fn(); assert.ok(Date.now() - t0 < 5000, label + " took " + (Date.now() - t0) + " ms"); return r; };
const hexName = s => "/" + [...s].map(ch => "#" + ch.charCodeAt(0).toString(16).padStart(2, "0")).join("");

test("fully disguised PDF names are still seen", async () => {
  const a = await analyzeBytes("x.pdf", "%PDF-1.7\n1 0 obj<<" + hexName("OpenAction") + " 2 0 R " + hexName("JavaScript") + " 3 0 R>>endobj\n%%EOF\n");
  assert.ok(ids(a).includes("pdf-js-auto"), ids(a).join());
});
const docx = extra => zipOf([["[Content_Types].xml", "<Types/>"], ["word/document.xml", "<w/>"], ...extra]);
test("a remote template written with single quotes is found", async () => {
  const a = await analyzeBytes("x.docx", docx([["word/_rels/settings.xml.rels", "<Relationships><Relationship Id='r1' Type='http://x/attachedTemplate' Target='https://t.example.invalid/a.dotm' TargetMode='External'/></Relationships>"]]));
  assert.ok(ids(a).includes("remote-template"), ids(a).join());
});
test("text from a file cannot become markup in the Markdown report", async () => {
  const a = await analyzeBytes("![n](https:x).docx", docx([["docProps/core.xml", "<c><dc:creator>![t](https://t.example.invalid/p.png) &lt;img src=x&gt;</dc:creator></c>"], ["word/embeddings/![e](y).bin", "x"]]));
  const md = FD.report.markdown(a).replace(/```[\s\S]*?```/g, "").replace(/`[^`\n]*`/g, "");
  assert.ok(!/(?<!\\)!\[/.test(md.replace(/!\\\[/g, "")) && !md.includes("<img"), md);
});
test("crafted files do not stall the reader", async () => {
  await quick("repeated tags", () => analyzeBytes("x.docx", docx([["docProps/core.xml", "<dc:creator>".repeat(200000)]])));
  await quick("space-filled names", () => analyzeBytes("x.zip", zipOf([1, 2, 3, 4, 5].map(i => [i + "a" + " ".repeat(65000) + "b", "x"]))));
  await quick("curl", () => analyzeBytes("x.sh", "#!/bin/sh\n" + "curl ".repeat(200000)));
  await quick("xmpmeta", () => analyzeBytes("x.pdf", "%PDF-1.7\n" + "<x:xmpmeta".repeat(100000)));
  await quick("PEM", () => analyzeBytes("x.pem", "-----BEGIN CERTIFICATE-----\n".repeat(30000)));
  await quick("forms", () => analyzeBytes("x.html", "<!DOCTYPE html>" + "<form ".repeat(100000) + "<meta ".repeat(100000)));
});
test("a compound file with a looping allocation table is cut short", async () => {
  const b = Buffer.alloc(2048);
  Buffer.from("d0cf11e0a1b11ae1", "hex").copy(b);
  b.writeUInt16LE(0x3e, 0x18); b.writeUInt16LE(3, 0x1a); b.writeUInt16LE(0xfffe, 0x1c); b.writeUInt16LE(9, 0x1e); b.writeUInt16LE(6, 0x20);
  b.writeUInt32LE(1, 0x2c); b.writeUInt32LE(1, 0x30); b.writeUInt32LE(4096, 0x38); b.writeUInt32LE(2, 0x3c); b.writeUInt32LE(0xffffff, 0x40); b.writeUInt32LE(0xfffffffe, 0x44);
  b.fill(0xff, 0x4c, 0x200); b.writeUInt32LE(0, 0x4c);
  for (const [i, v] of [[0, 0xfffffffd], [1, 0xfffffffe], [2, 2]]) b.writeUInt32LE(v, 512 + i * 4);
  const dir = 1024; b.write("R\0", dir, "latin1"); b.writeUInt16LE(4, dir + 0x40); b[dir + 0x42] = 5; b.writeUInt32LE(0xffffffff, dir + 0x44); b.writeUInt32LE(0xffffffff, dir + 0x48); b.writeUInt32LE(1, dir + 0x4c);
  const e = dir + 128; b.write("\x05\0S\0", e, "latin1"); b.writeUInt16LE(6, e + 0x40); b[e + 0x42] = 2; b.writeUInt32LE(0xffffffff, e + 0x44); b.writeUInt32LE(0xffffffff, e + 0x48); b.writeUInt32LE(0xffffffff, e + 0x4c); b.writeUInt32LE(64, e + 0x78);
  await quick("mini FAT loop", () => analyzeBytes("x.doc", b));
});
test("names that display backwards are neutralised in the comparison", async () => {
  const a = await analyzeBytes("a\u202egpj.txt", "one"), b = await analyzeBytes("b.txt", "two");
  assert.ok(!FD.compare(a, b).rows.some(r => (r.a + r.b).includes("\u202e")));
});
test("an import table shared by many libraries stays bounded", async () => {
  const b = Buffer.from(fs.readFileSync(S("hello.exe")));
  const pe = b.readUInt32LE(0x3c), opt = pe + 24, plus = b.readUInt16LE(opt) === 0x20b, secAt = opt + b.readUInt16LE(pe + 20);
  /* append room to the last section: 999 descriptors that all point at one 5,000-entry table */
  const n = b.readUInt16LE(pe + 6), last = secAt + (n - 1) * 40, vaddr = b.readUInt32LE(last + 12), raw = b.readUInt32LE(last + 20);
  const rva = vaddr + (b.length - raw), desc = 1000 * 20, table = 5001 * (plus ? 8 : 4), extra = Buffer.alloc(desc + table + 32);
  for (let i = 0; i < 999; i++) { extra.writeUInt32LE(rva + desc, i * 20); extra.writeUInt32LE(rva + desc + table, i * 20 + 12); extra.writeUInt32LE(rva + desc, i * 20 + 16); }
  for (let k = 0; k < 5000; k++) { const o = desc + k * (plus ? 8 : 4); extra.writeUInt32LE(plus ? 1 : 0x80000001, o); if (plus) extra.writeUInt32LE(0x80000000, o + 4); }
  extra.write("k.dll\0", desc + table);
  const out = Buffer.concat([b, extra]), size = out.length - raw;
  out.writeUInt32LE(size, last + 8); out.writeUInt32LE(size, last + 16);
  out.writeUInt32LE(rva, opt + (plus ? 112 : 96) + 8);
  const a = await quick("imports", () => analyzeBytes("x.exe", out));
  const t = a.sections.find(s => /^Imports: /.test(s.title));
  assert.ok(t && Number(/, (\d+) functions/.exec(t.title)[1]) === 20000, t && t.title);
});
