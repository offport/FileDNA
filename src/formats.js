/* File DNA — reading file formats, part 1: helpers, real-type detection, executables, certificates.
   Everything is read only. A parser never trusts a length or an offset from the file:
   every read is bounds-checked and a bad value ends that parser with a note, not the page. */
(function (root) {
"use strict";
const FD = root.FD || (root.FD = {});

/* ---------- helpers ---------- */
class Rd {
  constructor(u8, le) { this.b = u8; this.dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength); this.le = le !== false; this.size = u8.length; }
  chk(o, n) { if (!(o >= 0) || o + n > this.b.length) throw new RangeError("points past the end of the file"); }
  u8(o) { this.chk(o, 1); return this.b[o]; }
  u16(o, le) { this.chk(o, 2); return this.dv.getUint16(o, le === undefined ? this.le : le); }
  u32(o, le) { this.chk(o, 4); return this.dv.getUint32(o, le === undefined ? this.le : le); }
  i32(o, le) { this.chk(o, 4); return this.dv.getInt32(o, le === undefined ? this.le : le); }
  u64(o, le) { const l = le === undefined ? this.le : le; const a = this.u32(o, l), b = this.u32(o + 4, l); return l ? b * 4294967296 + a : a * 4294967296 + b; }
  bytes(o, n) { this.chk(o, n); return this.b.subarray(o, o + n); }
  str(o, n) { return latin1(this.bytes(o, n)); }
  /* zero-ended text, at most max bytes */
  cstr(o, max) { this.chk(o, 0); const end = Math.min(this.b.length, o + (max || 512)); let e = o; while (e < end && this.b[e]) e++; return latin1(this.b.subarray(o, e)); }
  utf16(o, chars) { this.chk(o, chars * 2); let s = ""; for (let i = 0; i < chars; i++) s += String.fromCharCode(this.dv.getUint16(o + i * 2, true)); return s; }
  wstr(o, max) { let s = ""; for (let i = 0; i < (max || 520) && o + 1 < this.b.length; i++, o += 2) { const c = this.dv.getUint16(o, true); if (!c) break; s += String.fromCharCode(c); } return s; }
}
function latin1(u8) { let s = ""; for (let i = 0; i < u8.length; i += 8192) s += String.fromCharCode.apply(null, u8.subarray(i, i + 8192)); return s; }
function utf8(u8) { try { return new TextDecoder("utf-8", { fatal: true }).decode(u8); } catch (e) { return latin1(u8); } }
function clean(s) { return String(s).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f‪-‮⁦-⁩]/g, "�"); }
function hex(n, w) { return "0x" + n.toString(16).toUpperCase().padStart(w || 0, "0"); }
function hexBytes(u8, sep) { return Array.from(u8, b => b.toString(16).padStart(2, "0")).join(sep || ""); }
function fmtSize(n) {
  if (n < 1024) return n + " bytes";
  const u = ["KB", "MB", "GB", "TB"]; let v = n, i = -1;
  do { v /= 1024; i++; } while (v >= 1024 && i < u.length - 1);
  return (v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)) + " " + u[i] + " (" + n.toLocaleString("en-US") + " bytes)";
}
function fmtDate(ms) {
  if (ms === null || ms === undefined || !isFinite(ms)) return "";
  const d = new Date(ms); if (isNaN(d)) return "";
  return d.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
}
function filetime(lo, hi) { if (!lo && !hi) return null; return (hi * 4294967296 + lo) / 10000 - 11644473600000; }
function entropy(u8, s, e) {
  s = s || 0; e = e === undefined ? u8.length : Math.min(e, u8.length);
  if (e <= s) return 0;
  const c = new Uint32Array(256); for (let i = s; i < e; i++) c[u8[i]]++;
  let h = 0; const n = e - s;
  for (let i = 0; i < 256; i++) if (c[i]) { const p = c[i] / n; h -= p * Math.log2(p); }
  return h;
}
function find(u8, pat, from, to) {      /* first position of a byte pattern (array of numbers) */
  const end = Math.min(to === undefined ? u8.length : to, u8.length) - pat.length;
  outer: for (let i = from || 0; i <= end; i++) { for (let j = 0; j < pat.length; j++) if (u8[i + j] !== pat[j]) continue outer; return i; }
  return -1;
}
function findLast(u8, pat, from) {
  outer: for (let i = Math.min(from === undefined ? u8.length : from, u8.length) - pat.length; i >= 0; i--) { for (let j = 0; j < pat.length; j++) if (u8[i + j] !== pat[j]) continue outer; return i; }
  return -1;
}
const A = s => Array.from(s, c => c.charCodeAt(0));
function starts(u8, pat, o) { o = o || 0; if (o + pat.length > u8.length) return false; for (let i = 0; i < pat.length; i++) if (u8[o + i] !== pat[i]) return false; return true; }
async function inflate(u8, raw, limit) {  /* returns null when the data cannot be unpacked or is larger than limit */
  if (typeof DecompressionStream === "undefined") return null;
  try {
    const ds = new DecompressionStream(raw ? "deflate-raw" : "deflate");
    const w = ds.writable.getWriter();
    w.write(u8).catch(() => {}); w.close().catch(() => {});
    const r = ds.readable.getReader(), parts = []; let n = 0;
    for (;;) {
      const { done, value } = await r.read();
      if (done) break;
      n += value.length; if (n > (limit || 16777216)) { r.cancel().catch(() => {}); return null; }
      parts.push(value);
    }
    const out = new Uint8Array(n); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  } catch (e) { return null; }
}
/* zlib data with stray bytes after it (common inside PDFs): find the longest prefix that unpacks */
async function inflateLoose(u8, limit) {
  for (let cut = 0; cut <= 3 && cut < u8.length; cut++) { const r = await inflate(cut ? u8.subarray(0, u8.length - cut) : u8, false, limit); if (r) return r; }
  return null;
}
FD.util = { Rd, latin1, utf8, clean, hex, hexBytes, fmtSize, fmtDate, filetime, entropy, find, findLast, A, starts, inflate, inflateLoose };

/* ---------- real type from the first bytes ---------- */
const T = (id, label, exts, group, extra) => Object.assign({ id, label, exts, group }, extra || {});
const EXE_EXT = ["exe", "dll", "sys", "scr", "cpl", "ocx", "com", "pif", "drv", "efi", "mui", "ax", "node", "pyd", "tsp", "acm", "ime", "xll", "wll"];
/* file name endings that Windows or a mail program will run or open as a program */
const RUNS = ["exe", "scr", "com", "pif", "cpl", "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk", "msi", "msp", "jar", "reg", "url", "scf", "chm", "iso", "img", "vhd", "vhdx", "appx", "msix", "application", "gadget", "inf", "sct", "xll", "wll", "docm", "xlsm", "pptm", "dotm", "xlam", "ppam", "one", "library-ms", "search-ms", "settingcontent-ms", "appinstaller", "desktop", "sh", "command", "app", "dmg", "pkg", "apk", "elf"];
function detect(u8, name) {
  const b = u8, n = b.length, rd = new Rd(b);
  const S = (s, o) => starts(b, A(s), o || 0);
  if (n === 0) return T("empty", "Empty file", [], "data");
  if (b[0] === 0x4d && b[1] === 0x5a) {
    if (n >= 0x40) { const p = rd.u32(0x3c); if (p + 4 <= n && S("PE\0\0", p)) return T("pe", "Windows program (PE)", EXE_EXT, "exe"); }
    return T("mz", "DOS program (MZ)", ["exe", "com"], "exe");
  }
  if (S("\x7fELF")) return T("elf", "Linux / Unix program (ELF)", ["", "so", "elf", "o", "ko", "bin", "out", "axf"], "exe");
  if (n >= 8) {
    const m = rd.u32(0, false);
    if (m === 0xfeedface || m === 0xfeedfacf || m === 0xcefaedfe || m === 0xcffaedfe) return T("macho", "macOS program (Mach-O)", ["", "dylib", "so", "o", "bundle", "kext"], "exe");
    if (m === 0xcafebabe) {
      const v = rd.u32(4, false);
      return v < 40 ? T("macho", "macOS program (Mach-O, several processor types)", ["", "dylib", "so", "bundle"], "exe") : T("class", "Java class file", ["class"], "exe");
    }
  }
  const pdf = find(b, A("%PDF-"), 0, 1024);
  if (pdf === 0) return T("pdf", "PDF document", ["pdf", "ai"], "doc");
  if (S("\x89PNG\r\n\x1a\n")) return T("png", "PNG image", ["png", "apng"], "image", { packed: true });
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return T("jpeg", "JPEG image", ["jpg", "jpeg", "jpe", "jfif", "mpo"], "image", { packed: true });
  if (S("GIF87a") || S("GIF89a")) return T("gif", "GIF image", ["gif"], "image", { packed: true });
  if (S("II*\0") || S("MM\0*")) return T("tiff", "TIFF image", ["tif", "tiff", "dng", "nef", "cr2", "arw"], "image");
  if (S("RIFF") && n >= 12) {
    if (S("WEBP", 8)) return T("webp", "WebP image", ["webp"], "image", { packed: true });
    if (S("WAVE", 8)) return T("wav", "WAV sound", ["wav"], "media");
    if (S("AVI ", 8)) return T("avi", "AVI video", ["avi"], "media", { packed: true });
    return T("riff", "RIFF container", [], "media");
  }
  if (S("BM") && n >= 26 && rd.u32(6) === 0 && [12, 40, 52, 56, 108, 124].includes(rd.u32(14))) return T("bmp", "BMP image", ["bmp", "dib"], "image");
  if (S("8BPS")) return T("psd", "Photoshop image", ["psd", "psb"], "image");
  if (n >= 12 && S("ftyp", 4)) {
    const br = rd.str(8, 4);
    if (/^(heic|heix|hevc|mif1|msf1|heim|heis)$/.test(br)) return T("heic", "HEIC image", ["heic", "heif"], "image", { packed: true });
    if (/^avi[fs]$/.test(br)) return T("avif", "AVIF image", ["avif"], "image", { packed: true });
    if (/^qt  $/.test(br)) return T("mov", "QuickTime video", ["mov", "qt"], "media", { packed: true });
    if (/^M4A |^M4B /.test(br)) return T("m4a", "MPEG-4 sound", ["m4a", "m4b"], "media", { packed: true });
    return T("mp4", "MPEG-4 video (" + clean(br).trim() + ")", ["mp4", "m4v", "m4a", "mov", "3gp", "f4v"], "media", { packed: true });
  }
  if (S("PK\x03\x04") || S("PK\x05\x06") || S("PK\x07\x08")) return T("zip", "ZIP archive", ["zip"], "archive", { packed: true });
  if (S("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")) return T("ole", "Microsoft compound file (older Office, MSI)", ["doc", "xls", "ppt", "msi", "msg", "dot", "xlt", "pps", "msp", "mst", "vsd", "pub", "db", "wps", "hwp", "one", "suo", "xla", "pot"], "doc");
  if (S("Rar!\x1a\x07\x01\x00")) return T("rar5", "RAR archive (version 5)", ["rar"], "archive", { packed: true });
  if (S("Rar!\x1a\x07\x00")) return T("rar4", "RAR archive (version 4)", ["rar"], "archive", { packed: true });
  if (S("7z\xbc\xaf\x27\x1c")) return T("7z", "7-Zip archive", ["7z"], "archive", { packed: true });
  if (b[0] === 0x1f && b[1] === 0x8b) return T("gzip", "GZIP compressed file", ["gz", "tgz", "svgz", "emz", "gzip"], "archive", { packed: true });
  if (S("BZh") && b[3] >= 0x31 && b[3] <= 0x39) return T("bzip2", "BZIP2 compressed file", ["bz2", "tbz2", "tbz"], "archive", { packed: true });
  if (S("\xfd7zXZ\0")) return T("xz", "XZ compressed file", ["xz", "txz"], "archive", { packed: true });
  if (S("\x28\xb5\x2f\xfd")) return T("zstd", "Zstandard compressed file", ["zst", "tzst"], "archive", { packed: true });
  if (S("MSCF")) return T("cab", "Windows cabinet archive", ["cab", "msu"], "archive", { packed: true });
  if (n > 262 && S("ustar", 257)) return T("tar", "TAR archive", ["tar"], "archive");
  if (n > 0x8006 && S("CD001", 0x8001)) return T("iso", "Disc image (ISO 9660)", ["iso", "img"], "archive");
  if (S("conectix") || S("vhdxfile")) return T("vhd", "Virtual hard disk", ["vhd", "vhdx"], "archive");
  if (n >= 20 && rd.u32(0) === 0x4c && rd.u32(4) === 0x00021401) return T("lnk", "Windows shortcut", ["lnk"], "exe");
  if (S("{\\rt")) return T("rtf", "Rich Text document", ["rtf", "doc"], "doc");
  if (S("SQLite format 3\0")) return T("sqlite", "SQLite database", ["db", "sqlite", "sqlite3", "db3"], "data");
  if (S("dex\n")) return T("dex", "Android program code (DEX)", ["dex"], "exe");
  if (S("\0asm")) return T("wasm", "WebAssembly program", ["wasm"], "exe");
  if (S("ID3") || (b[0] === 0xff && (b[1] & 0xe6) === 0xe2 && n > 3 && (b[2] & 0xf0) !== 0xf0)) return T("mp3", "MP3 sound", ["mp3"], "media", { packed: true });
  if (S("OggS")) return T("ogg", "Ogg sound or video", ["ogg", "oga", "ogv", "opus"], "media", { packed: true });
  if (S("fLaC")) return T("flac", "FLAC sound", ["flac"], "media", { packed: true });
  if (S("\x1a\x45\xdf\xa3")) return T("mkv", "Matroska / WebM video", ["mkv", "webm", "mka"], "media", { packed: true });
  if (S("regf")) return T("regf", "Windows registry hive", ["dat", "hiv", ""], "data");
  if (S("ElfFile\0")) return T("evtx", "Windows event log", ["evtx"], "data");
  if (S("\xd4\xc3\xb2\xa1") || S("\xa1\xb2\xc3\xd4") || S("\x0a\x0d\x0d\x0a")) return T("pcap", "Network capture", ["pcap", "pcapng", "cap"], "data");
  if (S("wOFF") || S("wOF2") || S("\0\x01\0\0\0") || S("OTTO")) return T("font", "Font", ["woff", "woff2", "ttf", "otf"], "data");
  if (S("\0\0\x01\0") && n > 6 && rd.u16(4) > 0 && rd.u16(4) < 256) return T("ico", "Windows icon", ["ico"], "image");
  if (S("ITSF")) return T("chm", "Compiled HTML help", ["chm"], "exe");
  if (S("MSWIM\0")) return T("wim", "Windows image", ["wim", "esd"], "archive", { packed: true });
  if (S("!<arch>\n")) return T("ar", "Unix archive (ar, deb, static library)", ["a", "deb", "lib", "ar"], "archive");
  if (S("\xed\xab\xee\xdb")) return T("rpm", "RPM package", ["rpm"], "archive", { packed: true });
  if (S("-----BEGIN ")) {
    const l = latin1(b.subarray(0, 80));
    if (/BEGIN (X509 |TRUSTED )?CERTIFICATE-----/.test(l)) return T("pem", "Certificate (PEM text)", ["pem", "crt", "cer", "ca-bundle", "cert"], "cert");
    if (/PRIVATE KEY/.test(l)) return T("pem", "Private key (PEM text)", ["pem", "key", "ppk", ""], "cert");
    if (/BEGIN PGP/.test(l)) return T("pgp", "PGP block (text)", ["asc", "pgp", "gpg", "sig", "key"], "cert");
    return T("pem", "PEM text block", ["pem", "csr", "crl", "pub", "key", "crt", "cer", "p7b"], "cert");
  }
  if (b[0] === 0x30 && n > 40) {     /* DER: an X.509 certificate or a PKCS#12 bundle */
    try {
      const top = der(b, 0, n);
      if (top.e === n || n - top.e < 8) {
        const k = kids(b, top);
        if (k.length === 3 && k[0].tag === 0x30 && k[1].tag === 0x30 && k[2].tag === 0x03) return T("der", "Certificate (DER)", ["der", "cer", "crt"], "cert");
        if (k.length >= 2 && k[0].tag === 0x02 && b[k[0].v] === 3 && k[1].tag === 0x30) return T("p12", "PKCS#12 bundle (certificate with private key)", ["p12", "pfx"], "cert");
        if (k.length === 2 && k[0].tag === 0x06 && oid(b, k[0]) === "1.2.840.113549.1.7.2") return T("p7", "PKCS#7 signature or certificate bundle (DER)", ["p7b", "p7s", "p7c", "cat", "rsa", "spc"], "cert");
      }
    } catch (e) { /* not DER */ }
  }
  return detectText(b, pdf);
}
function detectText(b, pdf) {
  const n = b.length, head = b.subarray(0, Math.min(n, 65536));
  let enc = null, body = null;
  if (starts(b, [0xef, 0xbb, 0xbf])) { enc = "UTF-8 with a byte-order mark"; }
  else if (starts(b, [0xff, 0xfe]) && !(b[2] === 0 && b[3] === 0)) { enc = "UTF-16 (little-endian)"; }
  else if (starts(b, [0xfe, 0xff])) { enc = "UTF-16 (big-endian)"; }
  if (enc && enc.startsWith("UTF-16")) {
    try { body = new TextDecoder(enc.includes("little") ? "utf-16le" : "utf-16be").decode(head); } catch (e) { body = ""; }
  } else {
    let bad = 0, hi = 0;
    for (let i = 0; i < head.length; i++) { const c = head[i]; if (c === 0 || (c < 32 && c !== 9 && c !== 10 && c !== 13 && c !== 12 && c !== 27)) bad++; else if (c >= 128) hi++; }
    if (bad > head.length * 0.01) {
      /* text stored as UTF-16 without a mark: every second byte is zero */
      let z = 0; for (let i = 1; i < head.length; i += 2) if (head[i] === 0 && head[i - 1] >= 9 && head[i - 1] < 127) z++;
      if (head.length >= 16 && z > head.length * 0.45) { enc = "UTF-16 (little-endian, no mark)"; body = new TextDecoder("utf-16le").decode(head); }
      else {
        if (pdf > 0) return T("pdf", "PDF document (with data before its header)", ["pdf"], "doc", { pdfAt: pdf });
        return T("data", "Unknown binary data", [], "data");
      }
    } else {
      if (!enc) {
        if (!hi) enc = "plain ASCII";
        else { try { new TextDecoder("utf-8", { fatal: true }).decode(head.length === n ? head : head.subarray(0, head.length - 4)); enc = "UTF-8"; } catch (e) { enc = "8-bit text (not UTF-8)"; } }
      }
      body = latin1(head);
    }
  }
  const x = { enc };
  const t = body.replace(/^﻿|^ï»¿/, "").replace(/^\s+/, "");
  if (pdf > 0) return T("pdf", "PDF document (with data before its header)", ["pdf"], "doc", { pdfAt: pdf });
  if (/^#!/.test(t)) return T("script", "Script (" + clean(t.slice(2, 60).split(/\r?\n/)[0].trim()) + ")", ["sh", "py", "pl", "rb", "bash", "zsh", "command", "js", "php", ""], "text", x);
  if (/^<\?xml/i.test(t) || /^<svg[\s>]/i.test(t)) {
    if (/<svg[\s>]/i.test(t)) return T("svg", "SVG image (text)", ["svg"], "text", x);
    if (/<html[\s>]/i.test(t)) return T("html", "HTML page", ["html", "htm", "xhtml", "xht"], "text", x);
    return T("xml", "XML text", ["xml", "xsl", "xsd", "plist", "rss", "atom", "config", "manifest", "xaml", "csproj", "vcxproj", "kml", "gpx", "wsf", "sct", "library-ms", "settingcontent-ms", "appinstaller", "svg", "rdp"], "text", x);
  }
  if (/^<!doctype html/i.test(t) || /^<html[\s>]/i.test(t) || /^<head[\s>]|^<body[\s>]|^<script[\s>]/i.test(t)) return T("html", "HTML page", ["html", "htm", "hta", "xhtml", "mht", "shtml"], "text", x);
  if (/^<hta:application|<hta:application/i.test(t.slice(0, 4000))) return T("html", "HTML application (HTA)", ["hta"], "text", x);
  if (/^(Received|Return-Path|Delivered-To|From|MIME-Version|Message-ID|X-[A-Za-z-]+|DKIM-Signature|ARC-[A-Za-z-]+|Date|Subject|To): /i.test(t) && /^(From|Received|Subject|Message-ID): /im.test(t) && (t.match(/^[A-Za-z][A-Za-z0-9-]*: /gm) || []).length >= 4) return T("eml", "Saved email (EML)", ["eml", "msg", "mht", "mhtml", "txt", "emlx"], "text", x);
  if (/^\[InternetShortcut\]/i.test(t)) return T("url", "Internet shortcut", ["url", "website"], "text", x);
  if (/^Windows Registry Editor|^REGEDIT4/.test(t)) return T("reg", "Registry script", ["reg"], "text", x);
  if (/^[\[{]/.test(t) && /[\]}]\s*$/.test(body.slice(-200)) && /"\s*:/.test(t.slice(0, 2000))) return T("json", "JSON text", ["json", "map", "ipynb", "har", "webmanifest", "geojson", "txt"], "text", x);
  return T("text", "Text" + (enc ? " (" + enc + ")" : ""), null, "text", x);
}
FD.detect = detect; FD.RUNS = RUNS; FD.EXE_EXT = EXE_EXT;

/* ---------- ASN.1 (DER) and X.509 certificates ---------- */
function der(u8, o, end) {
  if (o + 2 > end) throw new RangeError("cut off");
  const tag = u8[o]; let p = o + 1, len = u8[p++];
  if ((tag & 0x1f) === 0x1f) throw new RangeError("long tag");
  if (len & 0x80) {
    const n = len & 0x7f; if (n === 0 || n > 4 || p + n > end) throw new RangeError("bad length");
    len = 0; for (let i = 0; i < n; i++) len = len * 256 + u8[p++];
  }
  if (p + len > end) throw new RangeError("cut off");
  return { tag, s: o, v: p, e: p + len };
}
function kids(u8, node, max) { const out = []; let o = node.v; while (o < node.e && out.length < (max || 4096)) { const k = der(u8, o, node.e); out.push(k); o = k.e; } return out; }
function oid(u8, n) {
  const p = []; let v = 0, first = true;
  for (let i = n.v; i < n.e; i++) {
    v = v * 128 + (u8[i] & 0x7f);
    if (!(u8[i] & 0x80)) { if (first) { p.push(Math.min(2, Math.floor(v / 40)), v - 40 * Math.min(2, Math.floor(v / 40))); first = false; } else p.push(v); v = 0; }
  }
  return p.join(".");
}
const RDN = { "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.5": "serialNumber", "1.2.840.113549.1.9.1": "email", "0.9.2342.19200300.100.1.25": "DC" };
const SIGALG = { "1.2.840.113549.1.1.4": "MD5 with RSA", "1.2.840.113549.1.1.5": "SHA-1 with RSA", "1.2.840.113549.1.1.11": "SHA-256 with RSA", "1.2.840.113549.1.1.12": "SHA-384 with RSA", "1.2.840.113549.1.1.13": "SHA-512 with RSA", "1.2.840.113549.1.1.10": "RSA-PSS", "1.2.840.10045.4.1": "SHA-1 with ECDSA", "1.2.840.10045.4.3.2": "SHA-256 with ECDSA", "1.2.840.10045.4.3.3": "SHA-384 with ECDSA", "1.2.840.10045.4.3.4": "SHA-512 with ECDSA", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448", "1.2.840.113549.1.1.2": "MD2 with RSA", "1.2.840.10040.4.3": "SHA-1 with DSA" };
const CURVE = { "1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521", "1.3.132.0.10": "secp256k1" };
const EKU = { "1.3.6.1.5.5.7.3.1": "web server", "1.3.6.1.5.5.7.3.2": "web client", "1.3.6.1.5.5.7.3.3": "code signing", "1.3.6.1.5.5.7.3.4": "email", "1.3.6.1.5.5.7.3.8": "time stamping", "1.3.6.1.5.5.7.3.9": "OCSP signing", "1.3.6.1.4.1.311.10.3.12": "document signing", "1.3.6.1.4.1.311.20.2.2": "smart card logon" };
function asnText(u8, n) {
  const d = u8.subarray(n.v, n.e);
  if (n.tag === 0x1e) { let s = ""; for (let i = 0; i + 1 < d.length; i += 2) s += String.fromCharCode(d[i] << 8 | d[i + 1]); return clean(s); }
  return clean(n.tag === 0x0c ? utf8(d) : latin1(d));
}
function asnTime(u8, n) {
  const s = latin1(u8.subarray(n.v, n.e));
  const m = n.tag === 0x17 ? /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?Z?/.exec(s) : /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?/.exec(s);
  if (!m) return null;
  let y = +m[1]; if (n.tag === 0x17) y += y < 50 ? 2000 : 1900;
  return Date.UTC(y, +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0));
}
function asnName(u8, n) {
  const o = { parts: [], text: "" };
  for (const set of kids(u8, n, 64)) for (const seq of kids(u8, set, 8)) {
    const k = kids(u8, seq, 2); if (k.length < 2) continue;
    const id = oid(u8, k[0]), key = RDN[id] || id, val = asnText(u8, k[1]);
    o.parts.push([key, val]); if (!(key in o)) o[key] = val;
  }
  o.text = o.parts.map(p => p[0] + "=" + p[1]).join(", ");
  o.short = o.CN || o.O || o.OU || o.text;
  return o;
}
function x509(u8, node) {
  const top = kids(u8, node, 3), tbs = kids(u8, top[0], 12);
  let i = 0; const c = { version: 1 };
  if (tbs[0].tag === 0xa0) { c.version = u8[kids(u8, tbs[0], 1)[0].v] + 1; i = 1; }
  c.serial = hexBytes(u8.subarray(tbs[i].v, tbs[i].e)).replace(/^00(?=.)/, ""); i++;
  const sa = oid(u8, kids(u8, tbs[i], 1)[0]); c.sigAlg = SIGALG[sa] || sa; c.sigOid = sa; i++;
  c.issuer = asnName(u8, tbs[i]); c.issuerRaw = u8.subarray(tbs[i].s, tbs[i].e); i++;
  const val = kids(u8, tbs[i], 2); c.notBefore = asnTime(u8, val[0]); c.notAfter = asnTime(u8, val[1]); i++;
  c.subject = asnName(u8, tbs[i]); i++;
  const spki = kids(u8, tbs[i], 2), alg = kids(u8, spki[0], 2), ka = oid(u8, alg[0]); i++;
  if (ka === "1.2.840.113549.1.1.1") {
    c.key = "RSA";
    try { const k = kids(u8, der(u8, spki[1].v + 1, spki[1].e), 2); let len = k[0].e - k[0].v; if (u8[k[0].v] === 0) len--; c.keyBits = len * 8; c.key = "RSA " + c.keyBits + " bits"; } catch (e) { /* keep the short form */ }
  } else if (ka === "1.2.840.10045.2.1") { const cv = alg[1] && alg[1].tag === 6 ? oid(u8, alg[1]) : ""; c.key = "Elliptic curve " + (CURVE[cv] || cv); }
  else c.key = SIGALG[ka] || (ka === "1.2.840.10040.4.1" ? "DSA" : ka);
  c.san = []; c.eku = []; c.ca = false;
  for (; i < tbs.length; i++) if (tbs[i].tag === 0xa3) {
    for (const ext of kids(u8, kids(u8, tbs[i], 1)[0], 64)) {
      const k = kids(u8, ext, 3), id = oid(u8, k[0]), val2 = k[k.length - 1];
      try {
        const inner = der(u8, val2.v, val2.e);
        if (id === "2.5.29.17") for (const g of kids(u8, inner, 200)) {
          if (g.tag === 0x82 || g.tag === 0x81 || g.tag === 0x86) c.san.push(clean(latin1(u8.subarray(g.v, g.e))));
          else if (g.tag === 0x87 && g.e - g.v === 4) c.san.push(Array.from(u8.subarray(g.v, g.e)).join("."));
        }
        else if (id === "2.5.29.19") { const bc = kids(u8, inner, 2); c.ca = bc.length > 0 && bc[0].tag === 1 && u8[bc[0].v] !== 0; }
        else if (id === "2.5.29.37") for (const e of kids(u8, inner, 32)) { const x = oid(u8, e); c.eku.push(EKU[x] || x); }
      } catch (e) { /* an extension this page does not read */ }
    }
  }
  c.selfSigned = c.issuer.text === c.subject.text;
  c.der = u8.subarray(node.s, node.e);
  return c;
}
function certRows(c, now) {
  const rows = [["Issued to", c.subject.text || "(empty)"], ["Issued by", c.issuer.text + (c.selfSigned ? "  (same as the subject: self-signed)" : "")],
    ["Valid from", fmtDate(c.notBefore)], ["Valid until", fmtDate(c.notAfter) + (c.notAfter !== null && c.notAfter < now ? "  (expired)" : c.notBefore !== null && c.notBefore > now ? "  (not valid yet)" : "")],
    ["Serial number", c.serial], ["Key", c.key], ["Signed with", c.sigAlg]];
  if (c.san.length) rows.push(["Other names", c.san.slice(0, 40).join(", ") + (c.san.length > 40 ? " and " + (c.san.length - 40) + " more" : "")]);
  if (c.eku.length) rows.push(["Allowed uses", c.eku.join(", ")]);
  if (c.ca) rows.push(["Certificate authority", "yes: it can sign other certificates"]);
  rows.push(["SHA-256 fingerprint", FD.hash.sha256(c.der)], ["SHA-1 fingerprint", FD.hash.sha1(c.der)]);
  return rows;
}
/* the certificates inside a PKCS#7 "signed data" block, and which of them signed */
function pkcs7(u8, s, e) {
  const top = der(u8, s, e), k = kids(u8, top, 2);
  if (k.length < 2 || oid(u8, k[0]) !== "1.2.840.113549.1.7.2") throw new RangeError("not signed data");
  const sd = kids(u8, kids(u8, k[1], 1)[0], 8);
  const out = { certs: [], signers: [] };
  for (const n of sd) {
    if (n.tag === 0xa0) for (const c of kids(u8, n, 64)) { if (c.tag === 0x30) try { out.certs.push(x509(u8, c)); } catch (err) { /* skip one bad certificate */ } }
    else if (n.tag === 0x31 && n !== sd[1]) for (const si of kids(u8, n, 8)) {
      try {
        const f = kids(u8, si, 3), ias = kids(u8, f[1], 2);
        const serial = hexBytes(u8.subarray(ias[1].v, ias[1].e)).replace(/^00(?=.)/, ""), issuer = asnName(u8, ias[0]).text;
        out.signers.push(out.certs.find(c => c.serial === serial && c.issuer.text === issuer) || { missing: true, serial, issuer: { text: issuer } });
      } catch (err) { /* signer identified another way */ }
    }
  }
  return out;
}
FD.asn = { der, kids, oid, x509, pkcs7, certRows };

function pemBlocks(text) {
  const out = [], re = /-----BEGIN ([A-Z0-9 ]{1,64})-----/g, noEnd = new Set(); let b;
  while ((b = re.exec(text)) && out.length < 200 && noEnd.size < 20) {
    if (noEnd.has(b[1])) continue;
    const close = "-----END " + b[1] + "-----", end = text.indexOf(close, re.lastIndex);
    if (end < 0) { noEnd.add(b[1]); continue; }
    const m = [null, b[1], text.slice(re.lastIndex, end)]; re.lastIndex = end + close.length;
    let bytes = null;
    try { const bin = atob(m[2].replace(/^[A-Za-z-]+:.*$/gm, "").replace(/[^A-Za-z0-9+/=]/g, "")); bytes = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i); } catch (e) { /* not base64 */ }
    out.push({ kind: m[1], bytes, enc: /ENCRYPTED/.test(m[1]) || /Proc-Type: 4,ENCRYPTED/.test(m[2]) });
  }
  return out;
}
function parseCert(c) {
  const u8 = c.u8, now = c.now;
  const show = (cert, title) => {
    c.section(title, certRows(cert, now));
    if (cert.notAfter !== null && cert.notAfter < now) c.flag("info", "cert-expired", "Certificate expired on " + fmtDate(cert.notAfter).slice(0, 10), "An expired certificate should no longer be accepted.");
    if (/MD5|MD2|SHA-1/.test(cert.sigAlg)) c.flag("med", "cert-weak-sig", "Certificate signed with " + cert.sigAlg.split(" ")[0], "This signing method is broken or deprecated; such certificates can be forged.");
    if (cert.keyBits && cert.keyBits < 2048) c.flag("med", "cert-weak-key", "Certificate uses a short RSA key (" + cert.keyBits + " bits)", "Keys under 2048 bits are no longer considered safe.");
    if (cert.selfSigned && !cert.ca) c.flag("info", "cert-self", "Self-signed certificate", "Nobody else vouches for it. Normal for test and private systems, not for a public website.");
  };
  if (c.type.id === "der") { show(x509(u8, der(u8, 0, u8.length)), "Certificate"); return; }
  if (c.type.id === "p12") { c.section("PKCS#12 bundle", [["Contents", "Usually a certificate together with its private key, protected by a password. The contents are encrypted and are not read here."]]); c.flag("info", "p12", "Bundle that normally holds a private key", "Treat it like a password: whoever has the file and its password can act as the owner."); return; }
  if (c.type.id === "p7") { const p = pkcs7(u8, 0, u8.length); p.certs.slice(0, 20).forEach((x, i) => show(x, "Certificate " + (i + 1) + " of " + p.certs.length)); return; }
  const blocks = pemBlocks(latin1(u8.subarray(0, Math.min(u8.length, 8388608))));
  const kinds = {}; blocks.forEach(b => { kinds[b.kind] = (kinds[b.kind] || 0) + 1; });
  c.section("PEM blocks", Object.keys(kinds).map(k => [k, String(kinds[k])]));
  let n = 0; const total = blocks.filter(b => /CERTIFICATE$/.test(b.kind) && !/REQUEST/.test(b.kind)).length;
  for (const b of blocks) {
    if (/PRIVATE KEY/.test(b.kind)) c.flag("high", "private-key", "Contains a private key" + (b.enc ? " (password-protected)" : " (not password-protected)"), "A private key is a secret. Anyone who has this file can act as its owner" + (b.enc ? " once they know or guess the password." : "."));
    else if (/CERTIFICATE$/.test(b.kind) && !/REQUEST/.test(b.kind) && b.bytes && n < 20) { n++; try { show(x509(b.bytes, der(b.bytes, 0, b.bytes.length)), total > 1 ? "Certificate " + n + " of " + total : "Certificate"); } catch (e) { c.note("Certificate " + n + " could not be read: " + e.message); } }
  }
}

/* ---------- Windows programs (PE) ---------- */
const MACHINE = { 0x14c: "x86 (32-bit)", 0x8664: "x64 (64-bit)", 0x1c0: "ARM", 0x1c4: "ARM (Thumb-2)", 0xaa64: "ARM64", 0x200: "Itanium", 0xebc: "EFI byte code", 0x5032: "RISC-V 32", 0x5064: "RISC-V 64" };
const SUBSYS = { 1: "driver or native", 2: "Windows (graphical)", 3: "Windows (console)", 5: "OS/2 console", 7: "POSIX console", 9: "Windows CE", 10: "EFI application", 11: "EFI boot driver", 12: "EFI runtime driver", 14: "Xbox", 16: "Windows boot application" };
const PACKERS = [[/^UPX[0-9!]$/i, "UPX"], [/^\.?aspack$|^\.adata$/i, "ASPack"], [/^\.themida$|^\.winlice$/i, "Themida / WinLicense"], [/^\.vmp[0-9]$/i, "VMProtect"], [/^\.MPRESS[12]$/i, "MPRESS"], [/^\.petite$/i, "Petite"], [/^\.nsp[012]$|^nsp[012]$/i, "NsPack"], [/^\.enigma[12]$/i, "Enigma Protector"], [/^pec[12]$|^PEC2(TO|MO)?$/i, "PECompact"], [/^\.perplex$/i, "Perplex"], [/^FSG!$/i, "FSG"], [/^\.boom$/i, "Boomerang"], [/^\.yP$|^\.y0da$/i, "Yoda's Protector"], [/^\.packed$|^\.RLPack$/i, "RLPack"], [/^\.svkp$/i, "SVK Protector"], [/^\.taz$|^\.tsuarch$|^\.tsustub$/i, "PESpin / TSULoader"], [/^\.spack$/i, "Simple Pack"], [/^\.ccg$/i, "CCG"], [/^BitArts$/i, "Crunch"], [/^\.neolit?e?$/i, "NeoLite"], [/^\.shrink[123]$/i, "Shrinker"], [/^\.wwpack$|^\.WWP32$/i, "WWPack"], [/^\.mackt$/i, "ImpRec-rebuilt"], [/^\.sforce3$/i, "StarForce"], [/^kkrunchy$/i, "kkrunchy"], [/^\.obsidium$/i, "Obsidium"], [/^\.pelock$/i, "PELock"]];
const CAPS = [
  ["Runs code inside other programs", /^(VirtualAllocEx|WriteProcessMemory|CreateRemoteThread(Ex)?|NtWriteVirtualMemory|NtCreateThreadEx|RtlCreateUserThread|QueueUserAPC|NtQueueApcThread|SetThreadContext|NtUnmapViewOfSection|ZwUnmapViewOfSection|NtMapViewOfSection)$/],
  ["Watches keys or the screen", /^(SetWindowsHookEx[AW]|GetAsyncKeyState|GetKeyboardState|GetRawInputData|RegisterRawInputDevices|BitBlt|GetForegroundWindow)$/],
  ["Downloads or talks to the internet", /^(URLDownloadToFile[AW]|URLDownloadToCacheFile[AW]|InternetOpen[AW]|InternetOpenUrl[AW]|InternetConnect[AW]|HttpSendRequest[AW]|WinHttpOpen|WinHttpConnect|WinHttpSendRequest|WSAStartup|connect|send|recv|socket|getaddrinfo|gethostbyname|DnsQuery_[AW])$/],
  ["Starts other programs", /^(CreateProcess[AW]|CreateProcessAsUser[AW]|ShellExecute(Ex)?[AW]|WinExec|system|_wsystem|CreateProcessInternalW)$/],
  ["Checks whether it is being analysed", /^(IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|OutputDebugString[AW]|NtSetInformationThread)$/],
  ["Encrypts or decrypts data", /^(CryptEncrypt|CryptDecrypt|CryptGenKey|CryptDeriveKey|CryptAcquireContext[AW]|BCryptEncrypt|BCryptDecrypt|BCryptGenerateSymmetricKey|CryptProtectData|CryptUnprotectData)$/],
  ["Starts with Windows or changes services", /^(CreateService[AW]|StartService[AW]|OpenSCManager[AW]|ChangeServiceConfig[AW]|RegSetValue(Ex)?[AW]|RegCreateKey(Ex)?[AW])$/],
  ["Changes its rights", /^(AdjustTokenPrivileges|OpenProcessToken|LookupPrivilegeValue[AW]|ImpersonateLoggedOnUser|DuplicateTokenEx)$/],
  ["Loads code at run time", /^(LoadLibrary(Ex)?[AW]|GetProcAddress|LdrLoadDll|VirtualProtect(Ex)?|VirtualAlloc)$/],
];
function parsePE(c) {
  const u8 = c.u8, rd = new Rd(u8), pe = rd.u32(0x3c), coff = pe + 4;
  const machine = rd.u16(coff), nsec = rd.u16(coff + 2), stamp = rd.u32(coff + 4), optSize = rd.u16(coff + 16), chars = rd.u16(coff + 18);
  const opt = coff + 20, magic = rd.u16(opt), plus = magic === 0x20b;
  if (magic !== 0x10b && magic !== 0x20b) { c.note("The program header has an unknown format number (" + hex(magic) + "); details were not read."); return; }
  const entry = rd.u32(opt + 16), base = plus ? rd.u64(opt + 24) : rd.u32(opt + 28), hdrSize = rd.u32(opt + 60), subsys = rd.u16(opt + 68), dllch = rd.u16(opt + 70);
  const nDir = Math.min(16, rd.u32(opt + (plus ? 108 : 92))), dirs = [];
  for (let i = 0; i < nDir; i++) { const o = opt + (plus ? 112 : 96) + i * 8; dirs.push(o + 8 <= opt + optSize ? [rd.u32(o), rd.u32(o + 4)] : [0, 0]); }
  while (dirs.length < 16) dirs.push([0, 0]);
  const secs = [], st = opt + optSize;
  for (let i = 0; i < Math.min(nsec, 96); i++) {
    const o = st + i * 40;
    const s = { name: clean(rd.cstr(o, 8)), vsize: rd.u32(o + 8), va: rd.u32(o + 12), rsize: rd.u32(o + 16), raw: rd.u32(o + 20), ch: rd.u32(o + 36) };
    s.ent = s.rsize ? entropy(u8, s.raw, s.raw + s.rsize) : 0;
    secs.push(s);
  }
  const off = rva => {
    for (const s of secs) if (rva >= s.va && rva < s.va + Math.max(s.vsize, s.rsize)) { const o = rva - s.va + s.raw; return rva - s.va < s.rsize ? o : -1; }
    return rva < hdrSize ? rva : -1;
  };
  const isDll = !!(chars & 0x2000), isDriver = subsys === 1, dotnet = dirs[14][0] !== 0;
  const kind = isDll ? "library (DLL)" : isDriver ? "driver" : "program (EXE)";
  c.setLabel("Windows " + kind + ", " + (MACHINE[machine] || hex(machine, 4)) + (dotnet ? ", .NET" : ""));
  const now = c.now, tms = stamp * 1000;
  const rows = [["Kind", kind], ["Processor", MACHINE[machine] || hex(machine, 4)], ["Runs as", SUBSYS[subsys] || "type " + subsys],
    ["Compile time (as written in the file)", stamp ? fmtDate(tms) : "0 (removed)"], ["Entry point", hex(entry, 8)], ["Preferred load address", hex(base, plus ? 16 : 8)],
    [".NET program", dotnet ? "yes" : "no"],
    ["Memory protections", [(dllch & 0x40) ? "ASLR on" : "ASLR off", (dllch & 0x100) ? "DEP on" : "DEP off", (dllch & 0x4000) ? "control-flow guard on" : "control-flow guard off", (plus && (dllch & 0x20)) ? "high-entropy ASLR on" : null].filter(Boolean).join(", ")]];
  c.section("Program header", rows);
  let repro = false;

  /* debug directory: PDB path */
  try {
    const [dr, ds] = dirs[6], d0 = dr ? off(dr) : -1;
    if (d0 >= 0) for (let i = 0; i + 28 <= Math.min(ds, 28 * 16); i += 28) {
      const type = rd.u32(d0 + i + 12), size = rd.u32(d0 + i + 16), ptr = rd.u32(d0 + i + 24);
      if (type === 16) repro = true;
      if (type === 2 && size >= 24 && rd.str(ptr, 4) === "RSDS") {
        const g = rd.bytes(ptr + 4, 16), guid = [hexBytes([g[3], g[2], g[1], g[0]]), hexBytes([g[5], g[4]]), hexBytes([g[7], g[6]]), hexBytes(g.subarray(8, 10)), hexBytes(g.subarray(10, 16))].join("-");
        const path = clean(utf8(rd.bytes(ptr + 24, Math.min(size - 24, 520))).replace(/\0[\s\S]*$/, ""));
        c.section("Debug information", [["PDB path", path], ["PDB identity", guid.toUpperCase() + ", age " + rd.u32(ptr + 20)]]);
        const user = /[\\/]Users[\\/]([^\\/]+)[\\/]/i.exec(path);
        if (user) c.flag("info", "pdb-user", "Build path names a user folder: " + user[1], "The path where the program was built is stored inside it and can identify the developer's account.");
      }
    }
  } catch (e) { c.note("Debug information could not be read (" + e.message + ")."); }
  if (repro) rows[3][1] += "  (reproducible build: this value is a fingerprint, not a date)";
  else if (stamp && (tms > now + 86400000 || stamp < 631152000)) c.flag("info", "pe-time", "Compile time looks wrong: " + fmtDate(tms).slice(0, 10), "A date in the future or before 1990 usually means the value was edited or generated, so it says nothing about when the program was built.");

  /* sections */
  const sflag = s => [(s.ch & 0x20000000) ? "run" : "", (s.ch & 0x40000000) ? "read" : "", (s.ch & 0x80000000) ? "write" : ""].filter(Boolean).join("+");
  c.table("Sections", ["Name", "Size on disk", "Size in memory", "Entropy", "Rights"], secs.map(s => [s.name || "(no name)", s.rsize.toLocaleString("en-US"), s.vsize.toLocaleString("en-US"), s.rsize ? s.ent.toFixed(2) : "-", sflag(s)]),
    "Entropy runs from 0 to 8. Ordinary code is around 6; above about 7.2 the content is compressed or encrypted.");

  /* imports */
  const imports = []; let nfun = 0, impOk = true, impNote = "";
  try {
    const i0 = dirs[1][0] ? off(dirs[1][0]) : -1;
    if (i0 >= 0) for (let d = i0, n = 0; n < 1000; d += 20, n++) {
      const oft = rd.u32(d), nameRva = rd.u32(d + 12), ft = rd.u32(d + 16);
      if (!nameRva && !ft) break;
      const no = off(nameRva); if (no < 0) break;
      const lib = { name: clean(rd.cstr(no, 256)), funcs: [] };
      let t = off(oft || ft);
      for (let k = 0; t >= 0 && k < 5000 && nfun + lib.funcs.length < 20000; k++, t += plus ? 8 : 4) {
        const lo = rd.u32(t), hi = plus ? rd.u32(t + 4) : 0;
        if (!lo && !hi) break;
        if (plus ? (hi & 0x80000000) : (lo & 0x80000000)) lib.funcs.push({ ord: lo & 0xffff });
        else { const fo = off(lo); if (fo < 0) break; lib.funcs.push({ name: clean(rd.cstr(fo + 2, 256)) }); }
      }
      nfun += lib.funcs.length; imports.push(lib);
      if (nfun >= 20000) { impOk = false; impNote = "The import table is implausibly large; only the first 20,000 functions are listed."; break; }
    }
  } catch (e) { impOk = false; impNote = "The import table is damaged or deliberately broken (" + e.message + ")."; }
  if (imports.length) {
    c.table("Imports: " + imports.length + " libraries, " + nfun + " functions", ["Library", "Functions"], imports.map(l => [l.name, l.funcs.map(f => f.name || "#" + f.ord).join(", ")]), impNote || "The Windows functions this program asks for. They show what it is able to do, not what it does.");
    /* imphash, as pefile calculates it */
    const parts = []; let known = true;
    for (const l of imports) {
      let lib = l.name.toLowerCase(); const m = /^(.*)\.(dll|ocx|sys)$/.exec(lib); if (m) lib = m[1];
      for (const f of l.funcs) {
        if (f.name) parts.push(lib + "." + f.name.toLowerCase());
        else if (FD.ordinals && FD.ordinals[lib]) { const nm = FD.ordinals[lib][f.ord]; parts.push(lib + "." + (nm ? nm.toLowerCase() : "ord" + f.ord)); }
        else if (/^(oleaut32|ws2_32|wsock32)$/.test(lib)) known = false;
        else parts.push(lib + ".ord" + f.ord);
      }
    }
    if (impOk && known) c.hashExtra("imphash", "Import hash (imphash)", FD.hash.md5(new TextEncoder().encode(parts.join(","))));
    else c.note("Import hash (imphash) left out: " + (impOk ? "the table of numbered functions is missing." : "the import table could not be read in full."));
    const caps = [];
    const names = new Set(); imports.forEach(l => l.funcs.forEach(f => f.name && names.add(f.name)));
    for (const [label, re] of CAPS) { const hit = [...names].filter(x => re.test(x)); if (hit.length) caps.push([label, hit.slice(0, 12).join(", ") + (hit.length > 12 ? " and " + (hit.length - 12) + " more" : "")]); }
    if (caps.length) c.section("What the imports suggest", caps, "Most of these are also used by ordinary programs. They describe ability, not intent.");
    if (["VirtualAllocEx", "WriteProcessMemory"].every(x => names.has(x)) && (names.has("CreateRemoteThread") || names.has("CreateRemoteThreadEx") || names.has("QueueUserAPC")))
      c.flag("med", "pe-inject", "Imports the functions used to run code inside another program", "VirtualAllocEx, WriteProcessMemory and CreateRemoteThread together are the classic code-injection set. Debuggers and some security tools use them too.");
  } else if (impNote) c.note(impNote);

  /* exports */
  try {
    const e0 = dirs[0][0] ? off(dirs[0][0]) : -1;
    if (e0 >= 0) {
      const dllName = off(rd.u32(e0 + 12)), nFn = rd.u32(e0 + 20), nNames = rd.u32(e0 + 24), an = off(rd.u32(e0 + 32)), names = [];
      for (let i = 0; an >= 0 && i < Math.min(nNames, 3000); i++) { const o = off(rd.u32(an + i * 4)); if (o < 0) break; names.push(clean(rd.cstr(o, 256))); }
      c.section("Exports", [["Internal name", dllName >= 0 ? clean(rd.cstr(dllName, 256)) : ""], ["Functions", nFn + " (" + nNames + " with a name)"], ["Names", names.slice(0, 400).join(", ") + (nNames > 400 ? " and " + (nNames - 400) + " more" : "")]]);
      const inner = dllName >= 0 ? rd.cstr(dllName, 256).toLowerCase() : "";
      if (inner && c.name && !isDriver && inner.replace(/\.[a-z0-9]+$/, "") !== c.name.toLowerCase().replace(/\.[a-z0-9]+$/, "")) c.flag("info", "pe-name", "Internal name differs from the file name: " + clean(inner), "The library was built under another name. Renamed system libraries are sometimes used to hide a file, and are also common in ordinary software.");
    }
  } catch (e) { c.note("The export table could not be read (" + e.message + ")."); }

  /* resources: version information */
  let version = null;
  try {
    const r0 = dirs[2][0] ? off(dirs[2][0]) : -1;
    if (r0 >= 0) {
      const types = [], dirAt = o => { const n = rd.u16(o + 12) + rd.u16(o + 14), out = []; for (let i = 0; i < Math.min(n, 512); i++) out.push([rd.u32(o + 16 + i * 8), rd.u32(o + 20 + i * 8)]); return out; };
      let leaf = -1;
      for (const [id, ptr] of dirAt(r0)) {
        types.push(id);
        if (id === 16 && (ptr & 0x80000000)) { const l2 = dirAt(r0 + (ptr & 0x7fffffff)); if (l2.length && (l2[0][1] & 0x80000000)) { const l3 = dirAt(r0 + (l2[0][1] & 0x7fffffff)); if (l3.length && !(l3[0][1] & 0x80000000)) leaf = r0 + l3[0][1]; } }
      }
      if (leaf >= 0) {
        const vo = off(rd.u32(leaf)), vs = rd.u32(leaf + 4);
        if (vo >= 0) version = peVersion(rd, vo, Math.min(vs, 65536));
      }
    }
  } catch (e) { c.note("Version information could not be read (" + e.message + ")."); }
  if (version && version.length) {
    c.section("Version information", version, "Written by whoever built the program. Nothing checks it, so it can claim any company or product.");
    const orig = (version.find(r => r[0] === "OriginalFilename") || [])[1];
    if (orig && c.name && orig.toLowerCase() !== c.name.toLowerCase() && orig.toLowerCase().replace(/\.[a-z0-9]+$/, "") !== c.name.toLowerCase().replace(/\.[a-z0-9]+$/, "").replace(/\.mui$/, ""))
      c.flag("info", "pe-orig", "File was renamed: its original name is " + orig, "The name stored inside the program differs from the file name. Common for installers and downloads; also a way to disguise a known tool.");
  }

  /* signature */
  let certOff = dirs[4][0], certSize = dirs[4][1], signer = null;
  if (certOff && certSize) {
    try {
      const len = rd.u32(certOff), type = rd.u16(certOff + 6);
      if (type === 2 && len > 8) {
        const p = pkcs7(u8, certOff + 8, Math.min(u8.length, certOff + len));
        signer = p.signers.find(s => !s.missing) || null;
        const rows2 = [];
        if (signer) rows2.push(["Signed by", signer.subject.text], ["Signer's certificate issued by", signer.issuer.text], ["Certificate valid", fmtDate(signer.notBefore).slice(0, 10) + " to " + fmtDate(signer.notAfter).slice(0, 10)], ["Certificate serial", signer.serial], ["Certificate SHA-1 fingerprint", FD.hash.sha1(signer.der)]);
        else rows2.push(["Signed by", "a signature block is present but its signer certificate could not be identified"]);
        rows2.push(["Certificates in the file", p.certs.map(x => x.subject.short).join("  |  ")]);
        c.section("Digital signature", rows2, "Not verified. This page reads the name out of the signature block; it does not check that the signature matches the file or that the certificate is trusted or still valid. Check in Windows: Properties, Digital Signatures.");
      } else c.section("Digital signature", [["Signature block", "present, in a format this page does not read (type " + type + ")"]]);
    } catch (e) { c.section("Digital signature", [["Signature block", "present but could not be read (" + e.message + ")"]]); }
  } else c.section("Digital signature", [["Signature block", "none inside the file"]], "Many genuine Windows files carry no signature inside the file; Windows checks them against a separate catalogue instead. Missing here does not mean unsigned.");

  /* packer hints */
  const hints = [];
  for (const s of secs) for (const [re, nm] of PACKERS) if (re.test(s.name)) { if (!hints.includes(nm)) hints.push(nm); }
  if (secs.some(s => /^\.ndata$/i.test(s.name))) c.info("Looks like an NSIS installer (a common, legitimate installer maker).");
  if (hints.length) c.flag("med", "pe-packer", "Section names of a packer: " + hints.join(", "), "A packer compresses or scrambles a program so its real content cannot be read from the file. Legitimate software uses packers to save space; malware uses them to hide.");
  const hot = secs.filter(s => s.rsize >= 4096 && s.ent >= 7.2 && (s.ch & 0x20000000));
  if (hot.length && !hints.length) c.flag("med", "pe-packed", "Code section with very high entropy: " + hot.map(s => (s.name || "(no name)") + " " + s.ent.toFixed(2)).join(", "), "Real machine code is not this random. The program is probably compressed or encrypted and unpacks itself when it runs.");
  const wx = secs.filter(s => (s.ch & 0x20000000) && (s.ch & 0x80000000));
  if (wx.length) c.flag(hints.length || hot.length ? "info" : "med", "pe-wx", "Section that is both writable and runnable: " + wx.map(s => s.name || "(no name)").join(", "), "Normal compilers keep code read-only. A section the program can rewrite and then run is how self-unpacking code works.");
  const epSec = secs.find(s => entry >= s.va && entry < s.va + Math.max(s.vsize, s.rsize));
  if (entry && !isDll && secs.length > 1 && epSec && epSec === secs[secs.length - 1] && !dotnet) c.flag("info", "pe-ep", "Program starts in its last section (" + (epSec.name || "no name") + ")", "Programs normally start in the first code section. Starting in the last one is typical of packers and of code added to a file afterwards.");
  if (entry && !epSec && !isDll && !dotnet) c.flag("info", "pe-ep-out", "Entry point is outside every section", "Unusual; seen in hand-made or tampered files.");
  if (!dotnet && impOk && !isDll && !isDriver && nfun > 0 && nfun < 6 && !hints.length) c.flag("info", "pe-few-imports", "Asks Windows for only " + nfun + " function" + (nfun === 1 ? "" : "s"), "Very few imports usually mean the real ones are looked up at run time, which packers and some malware do. Small tools written in Go, Rust or assembly can look like this too.");

  /* real end of the program: last section, then the signature block if it follows directly */
  let end = hdrSize; for (const s of secs) if (s.rsize) end = Math.max(end, s.raw + s.rsize);
  end = Math.min(end, u8.length);
  c.setEnd(end, "after the last section", certOff && certOff >= end && certOff + certSize <= u8.length ? [certOff, certOff + certSize] : null);
  c.kv.pe = { machine: MACHINE[machine] || hex(machine), compiled: stamp ? fmtDate(tms) : "", signer: signer ? signer.subject.short : "", dotnet };
}
function peVersion(rd, start, size) {
  const out = [], end = start + size;
  const node = (o, depth) => {
    if (o + 6 > end) return o + 4;
    const len = rd.u16(o), vlen = rd.u16(o + 2), type = rd.u16(o + 4);
    if (len < 6) return end;
    const key = rd.wstr(o + 6, 128); let p = o + 6 + key.length * 2 + 2; p = (p + 3) & ~3;
    const stop = Math.min(end, o + len);
    if (depth === 0 && vlen >= 52 && rd.u32(p) === 0xfeef04bd) {
      const ms = rd.u32(p + 8), ls = rd.u32(p + 12), pm = rd.u32(p + 16), pl = rd.u32(p + 20);
      out.push(["File version (number)", [ms >>> 16, ms & 0xffff, ls >>> 16, ls & 0xffff].join(".")], ["Product version (number)", [pm >>> 16, pm & 0xffff, pl >>> 16, pl & 0xffff].join(".")]);
    }
    if (depth === 3) { if (vlen && p < stop) out.push([clean(key), clean(rd.wstr(p, Math.min(vlen, (stop - p) >> 1)))]); else out.push([clean(key), ""]); return (o + len + 3) & ~3; }
    let q = type === 1 || depth > 0 ? p + (depth === 0 ? vlen : vlen * (type === 1 ? 2 : 1)) : p + vlen; q = (q + 3) & ~3;
    if (depth > 0 && key === "VarFileInfo") return (o + len + 3) & ~3;
    for (let guard = 0; q + 6 <= stop && guard < 200; guard++) { const nx = node(q, depth + 1); if (nx <= q) break; q = nx; }
    return (o + len + 3) & ~3;
  };
  node(start, 0);
  return out;
}

/* ---------- Linux / Unix programs (ELF) ---------- */
const EM = { 3: "x86 (32-bit)", 62: "x86-64", 40: "ARM (32-bit)", 183: "ARM64", 8: "MIPS", 243: "RISC-V", 20: "PowerPC", 21: "PowerPC 64", 22: "IBM S/390", 2: "SPARC", 43: "SPARC 64", 50: "Itanium", 42: "SuperH", 247: "BPF", 258: "LoongArch" };
function parseELF(c) {
  const u8 = c.u8, is64 = u8[4] === 2, le = u8[5] !== 2, rd = new Rd(u8, le);
  const W = o => is64 ? rd.u64(o) : rd.u32(o);
  const type = rd.u16(16), mach = rd.u16(18), entry = W(24);
  const phoff = W(is64 ? 32 : 28), shoff = W(is64 ? 40 : 32), b = is64 ? 52 : 40;
  const phsz = rd.u16(b + 2), phnum = rd.u16(b + 4), shsz = rd.u16(b + 6), shnum = rd.u16(b + 8), shstr = rd.u16(b + 10);
  const kind = { 1: "object file (not yet linked)", 2: "program", 3: "program or shared library", 4: "core dump" }[type] || "type " + type;
  let end = Math.max(is64 ? 64 : 52, phoff + phnum * phsz, shoff + shnum * shsz);
  const segs = []; let interp = "";
  for (let i = 0; i < Math.min(phnum, 256); i++) {
    const o = phoff + i * phsz, t = rd.u32(o);
    const s = is64 ? { t, off: rd.u64(o + 8), va: rd.u64(o + 16), fsz: rd.u64(o + 32), fl: rd.u32(o + 4) } : { t, off: rd.u32(o + 4), va: rd.u32(o + 8), fsz: rd.u32(o + 16), fl: rd.u32(o + 24) };
    segs.push(s); end = Math.max(end, s.off + s.fsz);
    if (t === 3 && s.fsz < 4096) interp = clean(rd.cstr(s.off, s.fsz));
  }
  const secs = [];
  for (let i = 0; i < Math.min(shnum, 2048); i++) {
    const o = shoff + i * shsz;
    const s = is64 ? { n: rd.u32(o), t: rd.u32(o + 4), fl: rd.u64(o + 8), off: rd.u64(o + 24), size: rd.u64(o + 32), link: rd.u32(o + 40), ent: rd.u64(o + 56) }
                   : { n: rd.u32(o), t: rd.u32(o + 4), fl: rd.u32(o + 8), off: rd.u32(o + 16), size: rd.u32(o + 20), link: rd.u32(o + 24), ent: rd.u32(o + 36) };
    secs.push(s); if (s.t !== 8) end = Math.max(end, s.off + s.size);
  }
  if (shstr < secs.length) for (const s of secs) { try { s.name = clean(rd.cstr(secs[shstr].off + s.n, 128)); } catch (e) { s.name = ""; } }
  const byName = n => secs.find(s => s.name === n);
  const needed = []; let soname = "", rpath = "";
  const dyn = secs.find(s => s.t === 6);
  if (dyn && dyn.link < secs.length) {
    const st = secs[dyn.link].off, step = is64 ? 16 : 8;
    for (let o = dyn.off; o + step <= dyn.off + dyn.size && o + step <= u8.length; o += step) {
      const tag = W(o), val = W(o + (is64 ? 8 : 4));
      if (tag === 0) break;
      try { if (tag === 1) needed.push(clean(rd.cstr(st + val, 256))); else if (tag === 14) soname = clean(rd.cstr(st + val, 256)); else if (tag === 15 || tag === 29) rpath = clean(rd.cstr(st + val, 512)); } catch (e) { /* bad string offset */ }
    }
  }
  const imports = [], exports = [];
  const ds = secs.find(s => s.t === 11);
  if (ds && ds.link < secs.length && ds.ent) {
    const st = secs[ds.link].off;
    for (let o = ds.off + ds.ent, n = 0; o + ds.ent <= ds.off + ds.size && n < 20000; o += ds.ent, n++) {
      const nm = rd.u32(o), shndx = is64 ? rd.u16(o + 6) : rd.u16(o + 14), info = is64 ? rd.u8(o + 4) : rd.u8(o + 12);
      if (!nm) continue;
      let name; try { name = clean(rd.cstr(st + nm, 200)); } catch (e) { continue; }
      if (shndx === 0) imports.push(name); else if ((info >> 4) === 1 && (info & 15) === 2) exports.push(name);
    }
  }
  let buildId = "";
  const note = byName(".note.gnu.build-id");
  if (note && note.size >= 16) { const nsz = rd.u32(note.off), dsz = rd.u32(note.off + 4); buildId = hexBytes(rd.bytes(note.off + 12 + ((nsz + 3) & ~3), Math.min(dsz, 64))); }
  const comment = byName(".comment"); let compiler = "";
  if (comment && comment.size) compiler = clean(latin1(rd.bytes(comment.off, Math.min(comment.size, 400))).split("\0").filter(Boolean).join("; "));
  const stripped = !secs.some(s => s.t === 2);
  c.setLabel("Linux / Unix " + (type === 3 ? (interp ? "program" : "shared library") : kind) + ", " + (EM[mach] || "machine " + mach) + ", " + (is64 ? "64-bit" : "32-bit"));
  const rows = [["Kind", kind + (type === 3 && !interp ? " (no program loader named: a shared library)" : "")], ["Processor", (EM[mach] || "machine " + mach) + ", " + (is64 ? "64-bit" : "32-bit") + ", " + (le ? "little-endian" : "big-endian")], ["Entry point", hex(entry)]];
  if (interp) rows.push(["Program loader", interp]);
  rows.push(["Linking", needed.length || interp ? "dynamic" : "static (carries its own libraries)"]);
  if (soname) rows.push(["Library name", soname]);
  if (rpath) rows.push(["Library search path", rpath]);
  if (needed.length) rows.push(["Libraries it needs", needed.join(", ")]);
  if (buildId) rows.push(["Build ID", buildId]);
  if (compiler) rows.push(["Compiler note", compiler]);
  rows.push(["Debug names", shnum === 0 ? "no section table at all" : stripped ? "stripped (function names removed)" : "present (not stripped)"]);
  c.section("Program header", rows);
  if (secs.length) c.table("Sections", ["Name", "Size", "Entropy", "Rights"], secs.filter(s => s.t !== 0).slice(0, 200).map(s => [s.name || "(no name)", s.size.toLocaleString("en-US"), s.t !== 8 && s.size ? entropy(u8, s.off, s.off + s.size).toFixed(2) : "-", [(s.fl & 4) ? "run" : "", (s.fl & 2) ? "load" : "", (s.fl & 1) ? "write" : ""].filter(Boolean).join("+")]));
  if (imports.length) c.section("Imported functions (" + imports.length + ")", [["Names", imports.slice(0, 600).join(", ") + (imports.length > 600 ? " and " + (imports.length - 600) + " more" : "")]]);
  if (exports.length) c.section("Exported functions (" + exports.length + ")", [["Names", exports.slice(0, 600).join(", ") + (exports.length > 600 ? " and " + (exports.length - 600) + " more" : "")]]);
  if (find(u8, A("UPX!"), 0, Math.min(u8.length, 4096)) >= 0 || findLast(u8, A("UPX!")) > u8.length - 64) c.flag("med", "elf-upx", "Carries the mark of the UPX packer", "The program is compressed and unpacks itself when run, so its real content cannot be read from the file.");
  else if (shnum === 0 && type !== 4 && u8.length > 4096) c.flag("info", "elf-nosec", "No section table", "Linkers normally write one. Its absence is typical of packed or deliberately stripped programs.");
  const wx = segs.filter(s => s.t === 1 && (s.fl & 1) && (s.fl & 2));
  if (wx.length) c.flag("info", "elf-wx", "A loaded part is both writable and runnable", "Normal builds keep code read-only. Self-modifying or self-unpacking code needs this.");
  c.setEnd(Math.min(end, u8.length), "after the last section or segment");
  c.kv.elf = { buildId };
}

/* ---------- macOS programs (Mach-O) ---------- */
const CPU = { 7: "x86 (32-bit)", 0x1000007: "x86-64", 12: "ARM (32-bit)", 0x100000c: "ARM64", 18: "PowerPC", 0x1000012: "PowerPC 64", 0x200000c: "ARM64 (32-bit pointers)" };
const MHTYPE = { 1: "object file", 2: "program", 6: "shared library (dylib)", 7: "dynamic linker", 8: "bundle (plug-in)", 10: "debug symbols (dSYM)", 11: "kernel extension", 4: "core dump" };
function parseMachO(c) {
  const u8 = c.u8, top = new Rd(u8, false), m = top.u32(0);
  const slices = [];
  if (m === 0xcafebabe) {
    const n = top.u32(4);
    for (let i = 0; i < Math.min(n, 8); i++) slices.push({ off: top.u32(8 + i * 20 + 8), size: top.u32(8 + i * 20 + 12) });
    c.section("Container", [["Processor types inside", String(n)]], "One file that holds a separate copy of the program for each processor type.");
  } else slices.push({ off: 0, size: u8.length });
  let end = 0, first = true;
  for (const sl of slices) {
    if (sl.off + sl.size > u8.length || sl.size < 28) { c.note("A part of the file points past its end."); continue; }
    const b = u8.subarray(sl.off, sl.off + sl.size), mg = new Rd(b, false).u32(0);
    const le = mg === 0xcefaedfe || mg === 0xcffaedfe, is64 = mg === 0xfeedfacf || mg === 0xcffaedfe, rd = new Rd(b, le);
    if (![0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(mg)) { c.note("A part of the file is not a Mach-O program."); continue; }
    const cpu = rd.u32(4), ft = rd.u32(12), ncmds = rd.u32(16), flags = rd.u32(24);
    const libs = [], rows = [["Kind", MHTYPE[ft] || "type " + ft], ["Processor", CPU[cpu] || hex(cpu)]], segs = [];
    let o = is64 ? 32 : 28, uuid = "", minos = "", sig = null, enc = false, rpaths = [], idName = "", sEnd = 0;
    for (let i = 0; i < Math.min(ncmds, 2000); i++) {
      const cmd = rd.u32(o), sz = rd.u32(o + 4); if (sz < 8) break;
      const base = cmd & 0x7fffffff;
      if (cmd === 0x19 || cmd === 1) {
        const s64 = cmd === 0x19, name = clean(rd.cstr(o + 8, 16));
        const fo = s64 ? rd.u64(o + 40) : rd.u32(o + 32), fs = s64 ? rd.u64(o + 48) : rd.u32(o + 36), prot = rd.u32(o + (s64 ? 60 : 44));
        segs.push([name, fs.toLocaleString("en-US"), fs && fo + fs <= b.length ? entropy(b, fo, fo + fs).toFixed(2) : "-", [(prot & 4) ? "run" : "", (prot & 1) ? "read" : "", (prot & 2) ? "write" : ""].filter(Boolean).join("+")]);
        sEnd = Math.max(sEnd, fo + fs);
      } else if (base === 0xc || base === 0x18 || base === 0x1f || base === 0x23) libs.push(clean(rd.cstr(o + rd.u32(o + 8), sz - rd.u32(o + 8))) + (cmd === 0x80000018 ? " (optional)" : ""));
      else if (cmd === 0xd) idName = clean(rd.cstr(o + rd.u32(o + 8), sz - rd.u32(o + 8)));
      else if (cmd === 0x1b) uuid = hexBytes(rd.bytes(o + 8, 16)).toUpperCase();
      else if (cmd === 0x32) { const v = rd.u32(o + 12); minos = ({ 1: "macOS", 2: "iOS", 3: "tvOS", 4: "watchOS", 6: "Mac Catalyst", 7: "iOS simulator" }[rd.u32(o + 8)] || "platform " + rd.u32(o + 8)) + " " + (v >>> 16) + "." + ((v >> 8) & 255) + "." + (v & 255); }
      else if (cmd === 0x24 || cmd === 0x25) { const v = rd.u32(o + 8); minos = (cmd === 0x24 ? "macOS " : "iOS ") + (v >>> 16) + "." + ((v >> 8) & 255) + "." + (v & 255); }
      else if (cmd === 0x1d) { sig = { off: rd.u32(o + 8), size: rd.u32(o + 12) }; sEnd = Math.max(sEnd, sig.off + sig.size); }
      else if (cmd === 0x21 || cmd === 0x2c) enc = rd.u32(o + 16) !== 0;
      else if (cmd === 0x8000001c) rpaths.push(clean(rd.cstr(o + rd.u32(o + 8), sz - rd.u32(o + 8))));
      else if (cmd === 2) { sEnd = Math.max(sEnd, rd.u32(o + 8) + rd.u32(o + 12) * (is64 ? 16 : 12), rd.u32(o + 16) + rd.u32(o + 20)); }
      o += sz;
    }
    if (idName) rows.push(["Library name", idName]);
    if (minos) rows.push(["Built for", minos + " or later"]);
    if (uuid) rows.push(["UUID", uuid]);
    rows.push(["Position independent (ASLR)", (flags & 0x200000) ? "yes" : "no"]);
    if (rpaths.length) rows.push(["Library search paths", rpaths.join(", ")]);
    if (libs.length) rows.push(["Libraries it needs", libs.join(", ")]);
    if (enc) rows.push(["Encrypted", "yes (App Store protection): the code inside cannot be read from this file"]);
    const title = slices.length > 1 ? "Program header: " + (CPU[cpu] || hex(cpu)) : "Program header";
    c.section(title, rows);
    if (segs.length) c.table(slices.length > 1 ? "Segments: " + (CPU[cpu] || hex(cpu)) : "Segments", ["Name", "Size on disk", "Entropy", "Rights"], segs);
    if (sig && sig.off + sig.size <= b.length && sig.size >= 12) {
      const br = new Rd(b.subarray(sig.off, sig.off + sig.size), false), rows2 = [];
      try {
        if (br.u32(0) === 0xfade0cc0) for (let i = 0, n = Math.min(br.u32(8), 32); i < n; i++) {
          const bo = br.u32(12 + i * 8 + 4), bm = br.u32(bo), bl = br.u32(bo + 4);
          if (bm === 0xfade0c02 && !rows2.some(r => r[0] === "Identifier")) {
            const ver = br.u32(bo + 8), fl = br.u32(bo + 12);
            rows2.push(["Identifier", clean(br.cstr(bo + br.u32(bo + 20), 256))]);
            if (ver >= 0x20200 && br.u32(bo + 48)) rows2.push(["Team ID", clean(br.cstr(bo + br.u32(bo + 48), 64))]);
            rows2.push(["Kind of signature", (fl & 2) ? "ad hoc: signed without any identity (anyone can make one)" : "signed with a certificate"]);
            if (fl & 0x10000) rows2.push(["Hardened runtime", "yes"]);
          } else if (bm === 0xfade0b01 && bl > 8) {
            try { const p = pkcs7(b, sig.off + bo + 8, sig.off + bo + bl); const s = p.signers.find(x => !x.missing); if (s) rows2.push(["Signed by", s.subject.text]); if (p.certs.length) rows2.push(["Certificates in the file", p.certs.map(x => x.subject.short).join("  |  ")]); } catch (e) { /* empty block in ad hoc signatures */ }
          }
        }
      } catch (e) { rows2.push(["Signature block", "present but damaged"]); }
      if (first) c.kv.macho = { signer: (rows2.find(r => r[0] === "Signed by") || rows2.find(r => r[0] === "Identifier") || [])[1] || "" };
      c.section(slices.length > 1 ? "Code signature: " + (CPU[cpu] || hex(cpu)) : "Code signature", rows2.length ? rows2 : [["Signature block", "present"]], "Not verified. The names are read from the file; this page does not check the signature or whether Apple trusts it.");
    } else if (ft === 2 || ft === 6 || ft === 8) c.section(slices.length > 1 ? "Code signature: " + (CPU[cpu] || hex(cpu)) : "Code signature", [["Signature block", "none"]], "Recent macOS refuses to run unsigned programs on Apple-silicon Macs.");
    if (first) c.setLabel("macOS " + (MHTYPE[ft] || "file") + ", " + (slices.length > 1 ? slices.length + " processor types" : CPU[cpu] || hex(cpu)));
    end = Math.max(end, sl.off + Math.min(sEnd, sl.size)); first = false;
    if (slices.length > 1) end = Math.max(end, sl.off + sl.size);
  }
  if (end) c.setEnd(Math.min(end, u8.length), "after the last segment");
}

FD.parsers = { pe: parsePE, elf: parseELF, macho: parseMachO, der: parseCert, pem: parseCert, p12: parseCert, p7: parseCert };
if (typeof module !== "undefined" && module.exports) module.exports = FD;
})(typeof globalThis !== "undefined" ? globalThis : this);
