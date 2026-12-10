/* File DNA — the analysis itself: one pass over the file for hashes, entropy and strings,
   then the format reader, then the flags. Works in a browser and in Node. Reads only. */
(function (root) {
"use strict";
const FD = root.FD;
const { Rd, latin1, clean, hexBytes, fmtSize, fmtDate, entropy, find, A } = FD.util;
const num = n => n.toLocaleString("en-US");

FD.VERSION = "0.1.0";
FD.FULL_LIMIT = 256 * 1048576;        /* up to this size the whole file is held in memory and every check runs */
const CHUNK = 4 * 1048576, STR_MIN = 6, STR_CAP = 60000, STR_CHARS = 6 * 1048576, STR_EXTRA = 20000;
const tick = () => new Promise(r => setTimeout(r, 0));

/* ---------- strings ---------- */
class Strings {
  constructor() { this.list = []; this.ascii = 0; this.wide = 0; this.chars = 0; this.extra = 0; this.carry = null; this.carryOff = 0; this.carryLen = 0; this.run = []; this.runOff = 0; this.pend = -1; this.capped = false; }
  emit(s, len, off, kind) {
    if (len < STR_MIN) return;
    if (kind === "a") this.ascii++; else this.wide++;
    if (this.list.length < STR_CAP && this.chars < STR_CHARS) { this.list.push({ o: off, s, k: kind, n: len }); this.chars += s.length; }
    else { this.capped = true; if (this.extra < STR_EXTRA && /:\/\/|\\\\|@|HKEY|HKLM|HKCU|[A-Za-z]:\\/.test(s)) { this.extra++; this.list.push({ o: off, s, k: kind, n: len }); } }
  }
  feed(d, base) {
    const n = d.length;
    let start = this.carry !== null ? 0 : -1, run = this.run, pend = this.pend;
    for (let i = 0; i < n; i++) {
      const c = d[i], pr = (c >= 32 && c < 127) || c === 9;
      if (pr) { if (start < 0) start = i; }
      else if (start >= 0) {
        const len = i - start + (this.carry !== null ? this.carryLen : 0);
        if (len >= STR_MIN) { const part = latin1(d.subarray(start, Math.min(i, start + 2000))); this.emit(this.carry !== null ? (this.carry + part).slice(0, 2000) : part, len, this.carry !== null ? this.carryOff : base + start, "a"); }
        start = -1; this.carry = null; this.carryLen = 0;
      }
      /* 16-bit text: a printable byte followed by a zero byte, repeated */
      if (pend >= 0) {
        if (c === 0) { if (!run.length) this.runOff = base + i - 1; if (run.length < 2000) run.push(pend); else this.runLong = (this.runLong || 2000) + 1; pend = -1; continue; }
        pend = -1;
        if (run.length) { if (run.length >= STR_MIN) this.emit(String.fromCharCode.apply(null, run), this.runLong || run.length, this.runOff, "u"); run.length = 0; this.runLong = 0; }
      }
      if (pr) pend = c;
      else if (run.length) { if (run.length >= STR_MIN) this.emit(String.fromCharCode.apply(null, run), this.runLong || run.length, this.runOff, "u"); run.length = 0; this.runLong = 0; }
    }
    if (start >= 0) {
      const part = latin1(d.subarray(start, Math.min(n, start + 2000)));
      if (this.carry === null) { this.carry = part; this.carryOff = base + start; this.carryLen = n - start; }
      else { if (this.carry.length < 2000) this.carry = (this.carry + part).slice(0, 2000); this.carryLen += n - start; }
    }
    this.pend = pend;
  }
  end() {
    if (this.carry !== null) this.emit(this.carry, this.carryLen, this.carryOff, "a");
    if (this.run.length >= STR_MIN) this.emit(String.fromCharCode.apply(null, this.run), this.runLong || this.run.length, this.runOff, "u");
    this.carry = null; this.run = [];
    this.list.sort((a, b) => a.o - b.o);
  }
}

/* ---------- addresses and names inside the strings ---------- */
const TLD = "com|net|org|info|biz|ru|cn|de|uk|fr|jp|br|nl|es|au|ca|eu|xyz|online|site|club|shop|app|dev|tv|cc|su|tk|ml|ga|cf|gq|pw|onion|gov|edu|mil|kr|tr|ir|ua|ch|se|fi|cz|ro|hu|gr|pt|il|sg|hk|tw|vn|mx|ar|za|link|live|icu|vip|click|bid|loan|stream|cloud|tech|store|space|website|fun|pro|mobi|asia|io|co|us|ai|gg|ly|pl|in|it|at|be|no|dk|ie|nz|id|th|my|ph|cl|pe|ng|ke|eg|sa|ae|top|work|buzz|rest|cyou|monster|quest|sbs|cfd|lol|zip|mov";
const RE = {
  url: /\b(?:https?|ftp|hxxps?|wss?|file|ldaps?|smb|tcp|udp):\/\/[^\s"'<>\\^`{|}\u0000-\u001f\u007f]{3,}/gi,
  ip: /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.]|\.\d)/g,
  email: /\b[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b/g,
  domain: new RegExp("(?<![A-Za-z0-9._@%/\\\\-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:" + TLD + ")(?![A-Za-z0-9_-]|\\.[A-Za-z0-9])", "gi"),
  winpath: /(?:\b[A-Za-z]:\\|\\\\[A-Za-z0-9._$-]+\\|%[A-Za-z_()0-9]+%\\)(?:[^\\/:*?"<>|\r\n\u0000-\u001f]{1,200}\\)*[^\\/:*?"<>|\r\n\u0000-\u001f]{0,200}/g,
  nixpath: /(?<![A-Za-z0-9_.:/-])\/(?:usr|etc|bin|sbin|tmp|var|home|opt|dev|proc|root|lib|lib64|mnt|sys|Library|Users|Applications|System|private|Volumes)\/[A-Za-z0-9._+@~/-]{2,200}/g,
  reg: /\b(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HKLM|HKCU|HKCR|HKU)\\[^\r\n"'<>|*?]{3,200}|\b(?:SOFTWARE|SYSTEM)\\(?:Microsoft|CurrentControlSet|Classes|Policies|Wow6432Node|WOW6432Node)\\[^\r\n"'<>|*?]{3,200}/gi,
};
const DOMAIN_STOP = /^(system\.io|system\.net|system\.xml\.[a-z.]*|[a-z0-9]\.[a-z]{2,3}|this\.[a-z]+|self\.[a-z]+|window\.[a-z]+|document\.[a-z]+|e\.g\.[a-z]*|www\.w3\.org)$/i;
function indicators(list, extraLinks) {
  const sets = { urls: new Map(), ips: new Map(), domains: new Map(), emails: new Map(), paths: new Map(), registry: new Map() }, CAP = 3000;
  const add = (k, v) => { const m = sets[k]; if (m.has(v)) m.set(v, m.get(v) + 1); else if (m.size < CAP) m.set(v, 1); };
  for (const it of list) {
    const s = it.s; let m;
    if (s.length > 4 && (s.includes("://"))) { RE.url.lastIndex = 0; while ((m = RE.url.exec(s))) { let u = m[0].replace(/[.,;:!?)\]}'"]+$/, ""); if (u.length > 8) add("urls", u.slice(0, 500)); } }
    if (/\d\.\d/.test(s)) { RE.ip.lastIndex = 0; while ((m = RE.ip.exec(s))) { const p = m[0].split(".").map(Number); if (p[0] === 0 || p[0] >= 240 || (p[2] === 0 && p[3] === 0) || (p[0] < 20 && p[1] < 20 && p[2] < 100 && !/https?:|:\d{2,5}\b/.test(s) && !(p[0] === 10)) || /version|ver\b|v\d/i.test(s.slice(Math.max(0, m.index - 24), m.index))) continue; add("ips", m[0]); } }
    if (s.includes("@")) { RE.email.lastIndex = 0; while ((m = RE.email.exec(s))) if (!/\.(png|jpe?g|gif|svg|webp|css|js)$/i.test(m[0]) && !/@\d+x\./.test(m[0])) add("emails", m[0].toLowerCase()); }
    if (s.includes(".")) { RE.domain.lastIndex = 0; while ((m = RE.domain.exec(s))) { const d = m[0].toLowerCase(); if (d.length >= 5 && !DOMAIN_STOP.test(d) && /[a-z]/.test(d.split(".")[d.split(".").length - 2] || "")) add("domains", d); } }
    if (s.includes("\\")) { RE.winpath.lastIndex = 0; while ((m = RE.winpath.exec(s))) { const p = m[0].replace(/[\s.,;)]+$/, ""); if (p.length > 5) add("paths", p.slice(0, 400)); } RE.reg.lastIndex = 0; while ((m = RE.reg.exec(s))) add("registry", m[0].replace(/[\s.,;)]+$/, "").slice(0, 400)); }
    if (s.includes("/")) { RE.nixpath.lastIndex = 0; while ((m = RE.nixpath.exec(s))) add("paths", m[0]); }
  }
  (extraLinks || []).forEach(u => add("urls", u.slice(0, 500)));
  for (const u of sets.urls.keys()) { const h = /^[a-z]+:\/\/(?:[^@/]*@)?(\[[0-9a-f:]+\]|[^/:?#]+)/i.exec(u); if (h && /[a-z]/i.test(h[1]) && h[1].includes(".") && !h[1].startsWith("[")) add("domains", h[1].toLowerCase()); else if (h && /^\d+\.\d+\.\d+\.\d+$/.test(h[1])) add("ips", h[1]); }
  for (const e of sets.emails.keys()) add("domains", e.split("@")[1]);
  const out = {}; for (const k of Object.keys(sets)) out[k] = [...sets[k].keys()];
  return out;
}

/* ---------- the analysis ---------- */
const DOCLIKE = /^(pdf|docx?|xlsx?|pptx?|rtf|txt|csv|jpe?g|png|gif|bmp|mp[34]|avi|mov|zip|html?|odt|ods)$/i;
const PROGEXT = /^(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|wsh|hta|lnk|ps1|msi|jar|cpl|dll|url|iso|img|vhd|reg|chm|appx|msix)$/i;
/* endings that promise a particular binary format: text or unknown data under one of these names is a mismatch */
const KNOWN_EXT = new Set("exe dll sys scr cpl ocx msi pdf png jpg jpeg gif bmp tif tiff webp heic avif ico psd zip rar 7z gz bz2 xz tar cab iso doc docx docm xls xlsx xlsm ppt pptx pptm rtf lnk mp3 mp4 mov avi mkv wav flac ogg jar apk class sqlite db pfx p12 der wasm ttf otf woff woff2 epub odt ods odp".split(" "));
function splitName(name) {
  const base = String(name || "").split(/[\\/]/).pop();
  const m = /\.([^.\s]{1,16})\s*$/.exec(base);
  return { base, ext: m ? m[1].toLowerCase() : "" };
}

/* src: { name, size, mime, modified (ms), read(offset, length) -> Promise<Uint8Array> }  */
FD.analyze = async function (src, opts) {
  opts = opts || {};
  const now = opts.now || Date.now(), prog = opts.onProgress || (() => {}), size = src.size;
  const nm = splitName(src.name);
  const a = { tool: "File DNA " + FD.VERSION, analysed: fmtDate(now), file: { name: src.name || "", size, mime: src.mime || "", modified: src.modified ? fmtDate(src.modified) : "", ext: nm.ext },
    type: null, hashes: {}, hashList: [], entropy: { total: 0, blocks: [], blockSize: 0 }, strings: { ascii: 0, wide: 0, list: [], capped: false, min: STR_MIN }, indicators: {}, sections: [], flags: [], notes: [], extra: null, hex: { head: "", tail: "", tailAt: 0 }, limited: false, kv: {} };
  const full = size <= FD.FULL_LIMIT;
  let u8 = null;
  if (full) { prog(0, "Reading the file"); u8 = await src.read(0, size); }
  const head = u8 || await src.read(0, Math.min(size, 1048576));
  a.limited = !full;

  /* one pass: hashes, entropy, strings */
  const hs = FD.hash.LIST.map(([id, label, H]) => ({ id, label, h: new H() })), tl = new FD.hash.TLSH(), st = new Strings();
  const bsize = Math.max(256, Math.ceil(size / 256)), hist = new Float64Array(256), bh = new Uint32Array(256); let inB = 0;
  const flush = () => { let h = 0; for (let i = 0; i < 256; i++) if (bh[i]) { const p = bh[i] / inB; h -= p * Math.log2(p); hist[i] += bh[i]; } a.entropy.blocks.push(Math.round(h * 1000) / 1000); bh.fill(0); inB = 0; };
  for (let o = 0; o < size; o += CHUNK) {
    const d = u8 ? u8.subarray(o, Math.min(size, o + CHUNK)) : await src.read(o, Math.min(CHUNK, size - o));
    for (const x of hs) x.h.update(d);
    tl.update(d);
    for (let p = 0; p < d.length;) { const take = Math.min(d.length - p, bsize - inB); for (let i = p, e = p + take; i < e; i++) bh[d[i]]++; inB += take; p += take; if (inB === bsize) flush(); }
    st.feed(d, o);
    prog(Math.min(0.95, (o + d.length) / size * 0.95), "Hashing and scanning");
    await tick();
    if (opts.cancelled && opts.cancelled()) throw new Error("cancelled");
  }
  if (inB) flush();
  st.end();
  let tot = 0; for (let i = 0; i < 256; i++) if (hist[i]) { const p = hist[i] / size; tot -= p * Math.log2(p); }
  a.entropy.total = Math.round(tot * 1000) / 1000; a.entropy.blockSize = bsize;
  for (const x of hs) { const v = x.h.digest(); a.hashes[x.id] = v; a.hashList.push([x.id, x.label, v]); }
  const tv = tl.digest(); a.hashes.tlsh = tv; a.hashList.push(["tlsh", "TLSH (fuzzy)", tv || (size < 50 ? "not available: the file is shorter than 50 bytes" : "not available: the content is too uniform")]);
  if (u8) { prog(0.96, "Fuzzy hash"); await tick(); a.hashes.ssdeep = FD.hash.ssdeep(u8); a.hashList.push(["ssdeep", "ssdeep (fuzzy)", a.hashes.ssdeep]); }
  else { a.hashes.ssdeep = null; a.hashList.push(["ssdeep", "ssdeep (fuzzy)", "not calculated for files over " + fmtSize(FD.FULL_LIMIT).split(" (")[0]]); }
  a.strings = { ascii: st.ascii, wide: st.wide, list: st.list, capped: st.capped, min: STR_MIN };

  /* real type, then the reader for it */
  const type = Object.assign({}, FD.detect(head, src.name));
  a.type = type;
  let end = null, endWhere = "", sig = null, links = [];
  const c = { u8: u8 || head, now, name: nm.base, ext: nm.ext, type, kv: a.kv, linkList: null,
    section: (title, rows, note, extra) => { rows = (rows || []).filter(r => r && r[1] !== "" && r[1] !== undefined && r[1] !== null); if (rows.length || extra) a.sections.push(Object.assign({ title, rows, note: note || "" }, extra || {})); },
    table: (title, cols, rows, note) => { if (rows.length) a.sections.push({ title, cols, table: rows, note: note || "" }); },
    flag: (sev, id, title, why) => { if (!a.flags.some(f => f.id === id)) a.flags.push({ sev, id, title: clean(title), why }); },
    note: t => a.notes.push(t), info: t => a.notes.push(t),
    setLabel: l => { type.label = l; },
    setType: (id, label, exts, group) => { type.id = id; type.label = label; type.exts = exts; type.group = group; },
    setEnd: (e, where, s) => { end = e; endWhere = where; sig = s || null; },
    hashExtra: (id, label, v) => { a.hashes[id] = v; a.hashList.push([id, label, v]); } };
  prog(0.97, "Reading the format");
  const parser = full ? FD.parsers[type.id] : null;
  if (parser) {
    try { await parser(c); }
    catch (e) { a.notes.push("The file is damaged or deliberately malformed: its " + type.label.split(/[,(]/)[0].trim() + " structure " + (e instanceof RangeError ? e.message : "could not be read (" + e.message + ")") + ". The details below may be incomplete."); c.flag("info", "malformed", "The file's structure is damaged", "A reader hit a value that points nowhere. Files are damaged by broken downloads, and are also made that way on purpose to confuse scanners."); }
    links = c.linkList || [];
  } else if (!full) a.notes.push("This file is larger than " + fmtSize(FD.FULL_LIMIT).split(" (")[0] + ". Its hashes, entropy, strings and real type are shown; the format-specific details, the ssdeep hash and the check for extra data at the end are skipped.");
  await tick();

  a.indicators = indicators(a.strings.list, links);

  /* ---- flags that apply to every file ---- */
  const F = c.flag, ext = nm.ext, base = nm.base;
  if (/[‪-‮⁦-⁩]/.test(base)) F("high", "name-rlo", "The file name contains hidden direction-changing characters", "These make part of the name display backwards, so 'gpj.exe' can appear as 'exe.jpg'. There is no honest reason to put them in a file name.");
  const dbl = /\.([A-Za-z0-9]{2,5})\s*\.([A-Za-z0-9]{2,5})\s*$/.exec(base);
  if (dbl && DOCLIKE.test(dbl[1]) && PROGEXT.test(dbl[2])) F("high", "name-double", "Two endings: ." + dbl[1] + " then ." + dbl[2], "Windows hides the last ending by default, so the file shows as a ." + dbl[1].toLowerCase() + " while it is really a ." + dbl[2].toLowerCase() + ".");
  if (/\s{6,}\.[A-Za-z0-9]{2,5}\s*$/.test(base)) F("high", "name-spaces", "A long run of spaces before the ending", "The spaces push the real ending out of view in file lists.");
  /* extension against real type */
  const isRun = type.group === "exe";
  if (type.id === "empty") { /* nothing to compare */ }
  else if (type.exts && type.exts.length && !type.exts.includes(ext)) {
    const want = type.exts.filter(Boolean).slice(0, 4).map(x => "." + x).join(", ");
    if (isRun && KNOWN_EXT.has(ext) && !FD.RUNS.includes(ext) && !FD.EXE_EXT.includes(ext)) F("high", "ext-mismatch", "Named " + (ext ? "." + ext : "without an ending") + " but the content is: " + type.label.split(/[,(]/)[0].trim(), "The name suggests a harmless file while the content is something that runs. Expected ending: " + want + ".");
    else if (KNOWN_EXT.has(ext)) F("med", "ext-mismatch", "Named ." + ext + " but the content is: " + type.label.split(/[,(]/)[0].trim(), "The ending and the real format disagree. Expected ending: " + want + ". Sometimes an honest mistake, sometimes a disguise.");
    else if (ext) a.notes.push("The ending ." + ext + " is not the usual one for this format (" + want + ").");
  } else if ((type.id === "data" || type.group === "text") && type.id !== "eml" && KNOWN_EXT.has(ext) && !(type.exts || []).includes(ext)) F("med", "ext-mismatch", "Named ." + ext + " but the content is " + (type.id === "data" ? "not in that format" : "plain text"), type.id === "data" ? "The file does not start the way a ." + ext + " file must. It may be damaged, encrypted, or something else under that name." : "A real ." + ext + " file is not text. This is something else under that name.");
  if (isRun || FD.RUNS.includes(ext)) F("info", "runs-code", type.id === "lnk" ? "A shortcut: opening it starts something else" : "This kind of file runs when opened", "Programs, installers, scripts and shortcuts do things on the computer as soon as they are opened. Only open them when you trust where they came from.");
  /* entropy */
  if (size >= 4096 && a.entropy.total >= 7.9 && !type.packed && type.id !== "pdf") {
    if (type.id === "data") F("med", "entropy", "Looks encrypted or compressed, with no recognisable format (entropy " + a.entropy.total.toFixed(2) + " of 8)", "The content is statistically random from start to finish. That is what encrypted data, or a compressed file without its header, looks like.");
    else if (type.group === "text") F("med", "entropy", "Text with the randomness of encrypted data (entropy " + a.entropy.total.toFixed(2) + " of 8)", "Ordinary text is far more regular than this.");
    else if (!a.flags.some(f => /^pe-pack|elf-upx/.test(f.id)) && type.group !== "media" && type.group !== "image" && type.group !== "archive") F("info", "entropy", "Very high entropy overall (" + a.entropy.total.toFixed(2) + " of 8)", "Most of the file is compressed or encrypted content.");
  }
  /* extra data after the real end of the file */
  if (u8 && end !== null && end < size) {
    let s = end, e = size;
    if (sig && sig[0] >= end) { if (sig[0] === end) s = sig[1]; else if (sig[1] >= size) e = sig[0]; }
    s = Math.min(s, size);
    const over = u8.subarray(s, e); let blank = true; for (let i = 0; i < over.length && i < 1048576; i++) if (over[i] !== 0 && over[i] !== 32 && over[i] !== 10 && over[i] !== 13 && over[i] !== 0xff && over[i] !== 9) { blank = false; break; }
    if (over.length) {
      const ot = FD.detect(over, ""), oEnt = entropy(over, 0, Math.min(over.length, 4194304));
      a.extra = { offset: s, size: over.length, looksLike: blank ? "padding (empty bytes)" : ot.label, entropy: Math.round(oEnt * 100) / 100, where: endWhere };
      const what = num(over.length) + " bytes of extra data " + endWhere + " (at offset " + s + ")";
      if (blank) a.notes.push(what + ": only padding.");
      else if (type.id === "pe") F("info", "extra-data", what + (ot.id !== "data" ? ": looks like " + ot.label.toLowerCase() : ""), "Installers and self-extracting archives keep their payload here, which is normal. Malware also hides its payload this way. Entropy of the extra data: " + oEnt.toFixed(2) + ".");
      else if (type.id === "jpeg" && ot.id === "jpeg") a.notes.push(what + ": a second JPEG picture. Some cameras and phones store an extra picture or a depth map this way.");
      else if (ot.group === "exe" || (ot.group === "archive" && type.group !== "archive")) F("high", "extra-data", what + ": " + ot.label, "A second file is glued to the end. The first one opens normally, so nothing looks wrong, while the hidden part can be unpacked or run by another program.");
      else if (over.length < 64) F("info", "extra-data", what, "A few stray bytes. Usually left by the program that wrote the file.");
      else F("med", "extra-data", what + (ot.id !== "data" && ot.id !== "text" ? ": looks like " + ot.label.toLowerCase() : ""), "Programs that open this format ignore whatever follows its end, so data can be carried there unseen. Entropy of the extra data: " + oEnt.toFixed(2) + ".");
    }
  }
  /* Windows programs hidden inside other files */
  if (u8 && type.group !== "archive" && !type.packed && !/^(apk|jar|ipa|appx|vsix|msi|iso|vhd)$/.test(type.id)) {
    const pat = A("This program cannot be run in DOS mode"); let n = 0, firstAt = -1;
    for (let p = find(u8, pat, 0); p >= 0 && n < 50; p = find(u8, pat, p + 1)) { let mz = -1; for (let q = p - 2; q >= Math.max(0, p - 256); q--) if (u8[q] === 0x4d && u8[q + 1] === 0x5a) { mz = q; break; } if (mz > 0 || (mz === 0 && type.id !== "pe" && type.id !== "mz")) { n++; if (firstAt < 0) firstAt = mz; } }
    if (n && (type.id === "pe" || type.id === "mz")) a.notes.push("Contains " + n + " more Windows program" + (n === 1 ? "" : "s") + " inside (first at offset " + firstAt + "). Installers and droppers both do this.");
    else if (n) F("high", "embedded-exe", "A Windows program is stored inside this file (at offset " + firstAt + ")", "The content of a program was found in a file that is not one. Something can extract and run it.");
  }
  const rawIp = (a.indicators.urls || []).filter(u => /^[a-z]+:\/\/\d+\.\d+\.\d+\.\d+/i.test(u));
  if (rawIp.length) F("info", "url-ip", "Contains a web address that uses a bare number instead of a name: " + rawIp[0].slice(0, 80), "Real services use names. Addresses written as numbers are typical of throw-away servers.");

  const order = { high: 0, med: 1, info: 2 };
  a.flags.sort((x, y) => order[x.sev] - order[y.sev]);
  a.summary = summary(a);
  /* first and last bytes */
  const hd = (u8 || head).subarray(0, Math.min(size, 256)); a.hex.head = hexBytes(hd);
  const tailAt = Math.max(hd.length, size - 128); if (tailAt < size) { const t = u8 ? u8.subarray(tailAt) : await src.read(tailAt, size - tailAt); a.hex.tail = hexBytes(t); a.hex.tailAt = tailAt; }
  Object.defineProperty(a, "bytes", { value: u8, enumerable: false });
  prog(1, "Done");
  return a;
};
function summary(a) {
  const hi = a.flags.filter(f => f.sev === "high").length, med = a.flags.filter(f => f.sev === "med").length, info = a.flags.filter(f => f.sev === "info").length;
  const n = hi + med;
  return { high: hi, med, info,
    level: hi ? "high" : med ? "med" : "none",
    headline: n ? n + " flag" + (n === 1 ? "" : "s") + " found" : "No flags found",
    text: n ? [hi ? hi + " serious" : "", med ? med + " to look at" : ""].filter(Boolean).join(", ") + (info ? ", plus " + info + " worth knowing" : "") + ". Flags describe what is in the file. They are not a verdict that it is harmful."
            : "No flags found, which is not proof the file is safe." + (info ? " " + info + " thing" + (info === 1 ? "" : "s") + " worth knowing " + (info === 1 ? "is" : "are") + " listed below." : "") };
}

/* ---------- reports ---------- */
FD.report = {
  json(a) {
    const o = JSON.parse(JSON.stringify(a, (k, v) => v instanceof Uint8Array ? undefined : v));
    o.sections.forEach(s => { delete s.thumb; });
    o.strings.list = o.strings.list.map(x => ({ offset: x.o, kind: x.k === "a" ? "ascii" : "utf16", length: x.n, text: x.s }));
    delete o.kv; delete o.hashList;
    return JSON.stringify(o, null, 2);
  },
  markdown(a) {
    const esc = s => String(s).replace(/[\\`*\[\]|]/g, "\\$&").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/\r\n|\r|\n/g, "<br>"), L = [];
    L.push("# File DNA report: " + esc(clean(a.file.name)), "", "Made with " + a.tool + " on " + a.analysed + ". The file was read on this computer and was not uploaded anywhere.", "");
    L.push("## Summary", "", "**" + a.summary.headline + ".** " + a.summary.text, "");
    for (const f of a.flags) L.push("- **" + { high: "Serious", med: "Look at", info: "Worth knowing" }[f.sev] + ":** " + esc(f.title) + ". " + esc(f.why));
    if (a.flags.length) L.push("");
    L.push("## Identity", "", "| | |", "|---|---|", "| Name | " + esc(clean(a.file.name)) + " |", "| Size | " + fmtSize(a.file.size) + " |", "| Real type | " + esc(a.type.label) + " |", "| Type reported by the browser | " + esc(a.file.mime || "none") + " |", "| Last changed | " + (a.file.modified || "unknown") + " |", "| Entropy | " + a.entropy.total.toFixed(3) + " of 8 |", "");
    L.push("## Hashes", "", "| | |", "|---|---|"); for (const h of a.hashList) L.push("| " + h[1] + " | `" + h[2] + "` |"); L.push("");
    if (a.extra) L.push("## Extra data after the end", "", num(a.extra.size) + " bytes at offset " + a.extra.offset + " (" + esc(a.extra.where) + "). Looks like: " + esc(a.extra.looksLike) + ". Entropy " + a.extra.entropy + ".", "");
    for (const s of a.sections) {
      L.push("## " + esc(s.title), "");
      if (s.rows && s.rows.length) { L.push("| | |", "|---|---|"); for (const r of s.rows) L.push("| " + esc(r[0]) + " | " + esc(r[1]) + " |"); L.push(""); }
      if (s.table) { L.push("| " + s.cols.map(esc).join(" | ") + " |", "|" + s.cols.map(() => "---").join("|") + "|"); for (const r of s.table.slice(0, 500)) L.push("| " + r.map(esc).join(" | ") + " |"); if (s.table.length > 500) L.push("", "(" + (s.table.length - 500) + " more rows are in the JSON report)"); L.push(""); }
      if (s.note) L.push(esc(s.note), "");
    }
    if (a.notes.length) { L.push("## Notes", ""); a.notes.forEach(n => L.push("- " + esc(n))); L.push(""); }
    const I = a.indicators, names = { urls: "Web addresses", ips: "Possible IP addresses", domains: "Possible domain names", emails: "Email addresses", paths: "File paths", registry: "Registry keys" };
    if (Object.keys(names).some(k => I[k] && I[k].length)) { L.push("## Found in the strings", ""); for (const k of Object.keys(names)) if (I[k] && I[k].length) { L.push("**" + names[k] + " (" + I[k].length + ")**", "", "```"); I[k].slice(0, 300).forEach(v => L.push(String(v).replace(/[\r\n]+/g, " ").replace(/```/g, "'''"))); L.push("```", ""); } }
    L.push("## Strings", "", num(a.strings.ascii) + " plain and " + num(a.strings.wide) + " 16-bit strings of " + a.strings.min + " or more characters. The full list is in the JSON report.", "");
    L.push("## First bytes", "", "```", hexDump(a.hex.head, 0), "```", "");
    L.push("---", "", "File DNA reports what a file says about itself. That can be forged, and this is not a malware verdict.");
    return L.join("\n");
  },
};
function hexDump(hex, at) {
  const out = [];
  for (let i = 0; i < hex.length; i += 32) {
    const row = hex.slice(i, i + 32); let h = "", t = "";
    for (let j = 0; j < row.length; j += 2) { const b = parseInt(row.substr(j, 2), 16); h += row.substr(j, 2) + (j === 14 ? "  " : " "); t += b >= 32 && b < 127 ? String.fromCharCode(b) : "."; }
    out.push((at + i / 2).toString(16).padStart(8, "0") + "  " + h.padEnd(50) + t);
  }
  return out.join("\n");
}
FD.hexDump = hexDump;

/* ---------- two files side by side ---------- */
FD.compare = function (a, b) {
  const rows = [], add = (label, x, y, kind) => rows.push({ label, a: x === undefined || x === null ? "" : String(x), b: y === undefined || y === null ? "" : String(y), same: String(x) === String(y), kind: kind || "" });
  add("Name", clean(a.file.name), clean(b.file.name)); add("Size", fmtSize(a.file.size), fmtSize(b.file.size)); add("Real type", a.type.label, b.type.label);
  add("Last changed", a.file.modified, b.file.modified); add("Entropy", a.entropy.total.toFixed(3), b.entropy.total.toFixed(3));
  const ids = new Set([...a.hashList, ...b.hashList].map(h => h[0]));
  for (const id of ids) { const x = a.hashList.find(h => h[0] === id), y = b.hashList.find(h => h[0] === id); add((x || y)[1], x ? x[2] : "", y ? y[2] : "", "hash"); }
  add("Flags", a.flags.filter(f => f.sev !== "info").map(f => f.title).join("\n") || "none", b.flags.filter(f => f.sev !== "info").map(f => f.title).join("\n") || "none");
  const titles = []; a.sections.concat(b.sections).forEach(s => { if (s.rows && s.rows.length && !titles.includes(s.title)) titles.push(s.title); });
  for (const t of titles) {
    const sa = a.sections.find(s => s.title === t && s.rows), sb = b.sections.find(s => s.title === t && s.rows), keys = [];
    (sa ? sa.rows : []).concat(sb ? sb.rows : []).forEach(r => { if (!keys.includes(r[0])) keys.push(r[0]); });
    for (const k of keys) { const x = sa && sa.rows.find(r => r[0] === k), y = sb && sb.rows.find(r => r[0] === k); add(t + ": " + k, x ? x[1] : "", y ? y[1] : ""); }
  }
  const identical = a.hashes.sha256 === b.hashes.sha256;
  const res = { rows, identical, ssdeep: FD.hash.ssdeepCompare(a.hashes.ssdeep, b.hashes.ssdeep), tlsh: FD.hash.tlshDiff(a.hashes.tlsh, b.hashes.tlsh), bytes: null };
  const x = a.bytes, y = b.bytes;
  if (x && y && !identical) {
    const n = Math.min(x.length, y.length); let first = -1, diff = 0;
    for (let i = 0; i < n; i++) if (x[i] !== y[i]) { diff++; if (first < 0) first = i; }
    res.bytes = { compared: n, differing: diff, first: first < 0 && x.length !== y.length ? n : first, sizeDiff: Math.abs(x.length - y.length) };
  }
  const sa = new Set(a.strings.list.map(s => s.s)), sb = new Set(b.strings.list.map(s => s.s)); let shared = 0; for (const s of sa) if (sb.has(s)) shared++;
  res.strings = { a: sa.size, b: sb.size, shared, onlyA: [...sa].filter(s => !sb.has(s)).slice(0, 200), onlyB: [...sb].filter(s => !sa.has(s)).slice(0, 200) };
  res.verdict = identical ? "The two files are identical, byte for byte." :
    res.tlsh !== null && res.tlsh <= 30 || res.ssdeep !== null && res.ssdeep >= 70 ? "The files differ but are very similar: probably two versions of the same file." :
    res.tlsh !== null && res.tlsh <= 100 || res.ssdeep !== null && res.ssdeep >= 30 ? "The files differ and share a good part of their content." :
    res.tlsh === null && res.ssdeep === null ? "The files differ. A fuzzy hash is missing for at least one, so similarity could not be measured." : "The files differ and look unrelated.";
  return res;
};
if (typeof module !== "undefined" && module.exports) module.exports = FD;
})(typeof globalThis !== "undefined" ? globalThis : this);
