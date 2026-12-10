/* File DNA — reading file formats, part 2: images, PDF, Office, archives, shortcuts, email, text. */
(function (root) {
"use strict";
const FD = root.FD;
const { Rd, latin1, utf8, clean, hex, hexBytes, fmtSize, fmtDate, filetime, entropy, find, findLast, A, starts, inflate, inflateLoose } = FD.util;
const P = FD.parsers;
const num = n => n.toLocaleString("en-US");

/* ---------- nearest city to a GPS position (offline, from the built-in GeoNames list) ---------- */
let placeIndex = null;
FD.nearestCity = function (lat, lon) {
  const D = FD.placeData; if (!D) return null;
  if (!placeIndex) {
    const bin = atob(D.points), n = Math.floor(bin.length / 6), la = new Float32Array(n), lo = new Float32Array(n), cc = new Uint8Array(n), rad = new Float32Array(n);
    const s16 = (i) => { const v = bin.charCodeAt(i) | bin.charCodeAt(i + 1) << 8; return v > 32767 ? v - 65536 : v; };
    /* rad: a rough radius for the city from its population, so a point inside a big city is not given to a suburb or district */
    for (let i = 0; i < n; i++) { la[i] = s16(i * 6) / 32767 * 90; lo[i] = s16(i * 6 + 2) / 32767 * 180; cc[i] = bin.charCodeAt(i * 6 + 4); rad[i] = Math.min(15, 0.012 * Math.sqrt(Math.pow(2, bin.charCodeAt(i * 6 + 5) / 10))); }
    placeIndex = { n, la, lo, cc, rad, names: D.names.split("|") };
  }
  const P = placeIndex, R = Math.PI / 180, cl = Math.cos(lat * R); let best = -1, bd = Infinity;
  for (let i = 0; i < P.n; i++) {          /* flat approximation to pick the candidate, exact distance afterwards */
    const dy = P.la[i] - lat; if (dy > 6 || dy < -6) continue;
    let dx = P.lo[i] - lon; if (dx > 180) dx -= 360; else if (dx < -180) dx += 360;
    dx *= cl; const d = Math.sqrt(dx * dx + dy * dy) * 111.2 - P.rad[i]; if (d < bd) { bd = d; best = i; }
  }
  if (best < 0) return null;
  const a = Math.sin((P.la[best] - lat) * R / 2) ** 2 + cl * Math.cos(P.la[best] * R) * Math.sin((P.lo[best] - lon) * R / 2) ** 2;
  return { city: P.names[best], country: D.countries[P.cc[best]], km: 6371 * 2 * Math.asin(Math.min(1, Math.sqrt(a))) };
};
function placeText(lat, lon) {
  const p = FD.nearestCity(lat, lon); if (!p) return "";
  const km = p.km < 10 ? Math.round(p.km) : Math.round(p.km / 5) * 5;
  if (p.km > 100) return "no city within 100 km; the closest in the list is " + p.city + ", " + p.country + " (about " + km + " km away)";
  return p.city + ", " + p.country + (p.km < 1 ? " (its centre is under 1 km away)" : " (its centre is about " + km + " km away)");
}
/* place names a camera app or photo program wrote into the picture (IPTC block inside a JPEG) */
function iptcPlace(u8, s, e) {
  const out = {};
  if (!starts(u8, A("Photoshop 3.0\0"), s)) return out;
  let o = s + 14; const rd = new Rd(u8, false);
  for (let g = 0; o + 12 <= e && g < 200; g++) {
    if (!starts(u8, A("8BIM"), o)) break;
    const id = rd.u16(o + 4), nl = u8[o + 6]; let p = o + 7 + nl; if ((nl + 1) & 1) p++;
    const size = rd.u32(p); p += 4;
    if (id === 0x0404) for (let q = p; q + 5 <= Math.min(e, p + size) && u8[q] === 0x1c;) {
      const rec = u8[q + 1], ds = u8[q + 2], len = rd.u16(q + 3), v = clean(utf8(u8.subarray(q + 5, Math.min(e, q + 5 + len)))).trim();
      if (rec === 2 && v) { if (ds === 90) out.city = v; else if (ds === 92) out.sub = v; else if (ds === 95) out.state = v; else if (ds === 101) out.country = v; else if (ds === 80 && !out.by) out.by = v; }
      q += 5 + len;
    }
    o = p + size + (size & 1);
  }
  return out;
}
function xmpPlace(text) {
  const g = k => { const m = new RegExp(k + '(?:="([^"]*)"|>([^<]*)<)').exec(text); return m ? clean((m[1] || m[2] || "").trim()).slice(0, 120) : ""; };
  return { city: g("photoshop:City"), state: g("photoshop:State"), country: g("photoshop:Country") || g("Iptc4xmpCore:CountryName"), sub: g("Iptc4xmpCore:Location") };
}
const placeJoin = p => [p.sub, p.city, p.state, p.country].filter(Boolean).join(", ");

/* ---------- EXIF (a small TIFF reader) ---------- */
const EXIF0 = { 0x010e: "Description", 0x010f: "Camera maker", 0x0110: "Camera model", 0x0131: "Software", 0x0132: "File changed", 0x013b: "Artist", 0x8298: "Copyright", 0x013c: "Host computer", 0x9c9b: "Title (Windows)", 0x9c9c: "Comment (Windows)", 0x9c9d: "Author (Windows)", 0x9c9e: "Keywords (Windows)", 0x9c9f: "Subject (Windows)", 0xc614: "Camera model (unique)" };
const EXIFX = { 0x9003: "Taken", 0x9004: "Digitised", 0x9010: "Time zone", 0x9011: "Time zone when taken", 0xa430: "Camera owner", 0xa431: "Camera serial number", 0xa433: "Lens maker", 0xa434: "Lens model", 0xa435: "Lens serial number", 0xa420: "Image unique ID", 0x9286: "User comment", 0x829a: "Exposure time", 0x829d: "F-number", 0x8827: "ISO", 0x920a: "Focal length (mm)", 0xa002: "Width", 0xa003: "Height" };
function exif(tiff, c, title) {
  if (tiff.length < 8) return null;
  const le = tiff[0] === 0x49, rd = new Rd(tiff, le);
  if (rd.u16(2) !== 42) return null;
  const SZ = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8];
  const ifd = o => {
    const out = new Map(); if (!o || o + 2 > tiff.length) return { tags: out, next: 0 };
    const n = Math.min(rd.u16(o), 500);
    for (let i = 0; i < n; i++) {
      const e = o + 2 + i * 12; if (e + 12 > tiff.length) break;
      const tag = rd.u16(e), type = rd.u16(e + 2), cnt = rd.u32(e + 4), size = (SZ[type] || 0) * cnt;
      if (!size || size > 65536) continue;
      const at = size <= 4 ? e + 8 : rd.u32(e + 8);
      if (at + size > tiff.length) continue;
      let v;
      if (type === 2) v = clean(utf8(tiff.subarray(at, at + cnt)).replace(/\0+$/, "").trim());
      else if (type === 5 || type === 10) { v = []; for (let k = 0; k < cnt; k++) { const a = type === 5 ? rd.u32(at + k * 8) : rd.i32(at + k * 8), b = type === 5 ? rd.u32(at + k * 8 + 4) : rd.i32(at + k * 8 + 4); v.push(b ? a / b : 0); } }
      else if (type === 3) { v = []; for (let k = 0; k < cnt; k++) v.push(rd.u16(at + k * 2)); }
      else if (type === 4) { v = []; for (let k = 0; k < cnt; k++) v.push(rd.u32(at + k * 4)); }
      else v = tiff.subarray(at, at + size);
      out.set(tag, v);
    }
    const nx = o + 2 + n * 12; return { tags: out, next: nx + 4 <= tiff.length ? rd.u32(nx) : 0 };
  };
  const show = v => Array.isArray(v) ? v.map(x => Math.round(x * 1000) / 1000).join(", ") : v instanceof Uint8Array ? "" : String(v);
  const i0 = ifd(rd.u32(4)), rows = [], res = { rows, gps: null, thumb: null, dims: null };
  for (const [tag, v] of i0.tags) {
    if (EXIF0[tag]) {
      let s = show(v);
      if (tag >= 0x9c9b && tag <= 0x9c9f && v instanceof Uint8Array) s = clean(new Rd(v).wstr(0, v.length >> 1));
      if (s) rows.push([EXIF0[tag], s]);
    }
  }
  if (i0.tags.has(0x100) && i0.tags.has(0x101)) res.dims = [i0.tags.get(0x100)[0], i0.tags.get(0x101)[0]];
  const xo = i0.tags.get(0x8769);
  if (xo) for (const [tag, v] of ifd(xo[0]).tags) {
    if (!EXIFX[tag]) continue;
    let s = show(v);
    if (tag === 0x9286 && v instanceof Uint8Array) s = clean(latin1(v.subarray(8)).replace(/\0/g, "").trim());
    if (tag === 0x829a && Array.isArray(v) && v[0] > 0 && v[0] < 1) s = "1/" + Math.round(1 / v[0]) + " s";
    if (s) rows.push([EXIFX[tag], s]);
  }
  const go = i0.tags.get(0x8825);
  if (go) {
    const g = ifd(go[0]).tags, la = g.get(2), lo = g.get(4);
    if (Array.isArray(la) && Array.isArray(lo) && la.length === 3 && lo.length === 3) {
      let lat = la[0] + la[1] / 60 + la[2] / 3600, lon = lo[0] + lo[1] / 60 + lo[2] / 3600;
      if (/^S/i.test(g.get(1) || "")) lat = -lat; if (/^W/i.test(g.get(3) || "")) lon = -lon;
      if ((lat || lon) && Math.abs(lat) <= 90 && Math.abs(lon) <= 180) {
        res.gps = [lat, lon];
        rows.push(["GPS position", lat.toFixed(6) + ", " + lon.toFixed(6)]);
        res.near = placeText(lat, lon); if (res.near) rows.push(["Nearest city (approximate)", res.near]);
        const alt = g.get(6); if (Array.isArray(alt)) rows.push(["GPS altitude", (g.get(5) && g.get(5)[0] === 1 ? "-" : "") + Math.round(alt[0]) + " m"]);
        const ds = g.get(0x1d), ts = g.get(7); if (ds) rows.push(["GPS time", ds + (Array.isArray(ts) ? " " + ts.map(x => String(Math.floor(x)).padStart(2, "0")).join(":") + " UTC" : "")]);
      }
    }
  }
  if (i0.next) {
    const t = ifd(i0.next).tags, to = t.get(0x201), tl = t.get(0x202);
    if (to && tl && to[0] + tl[0] <= tiff.length && tl[0] > 16 && tl[0] < 1048576 && tiff[to[0]] === 0xff && tiff[to[0] + 1] === 0xd8) res.thumb = tiff.slice(to[0], to[0] + tl[0]);
  }
  if (c) exifReport(c, res, title);
  return res;
}
function exifReport(c, res, title) {
  if (!res.gps && res.rows.length) res.rows.push(["GPS position", "none stored in this file"]);
  if (res.rows.length || res.thumb) c.section(title || "Hidden details in the picture (EXIF)", res.rows, null, res.thumb ? { thumb: res.thumb, thumbNote: "Small preview stored inside the file. It is made when the photo is taken and is sometimes not updated when the picture is cropped or edited, so it can show what was cut away." } : null);
  if (res.gps) c.flag("med", "gps", "Stores the place where it was taken: " + res.gps[0].toFixed(5) + ", " + res.gps[1].toFixed(5) + (res.near && !/^no city/.test(res.near) ? ", near " + res.near.replace(/ \(.*$/, "") : ""), "The GPS position is written inside the picture. Anyone who receives the file can read it. The city is the nearest one in a built-in list, so it is approximate.");
  const serial = res.rows.find(r => /serial number|Camera owner/.test(r[0]));
  if (serial) c.flag("info", "exif-serial", "Stores a " + serial[0].toLowerCase() + ": " + serial[1], "This ties the picture to one device or person.");
  if (res.thumb) c.kv.thumb = true;
}
/* The text between <tag ...> and </tag>, found without backtracking, so a crafted file cannot stall the page. */
function tagBody(x, tag) {
  const re = new RegExp("<" + tag + "(?=[\\s/>])", "g"); let m;
  while ((m = re.exec(x))) {
    const gt = x.indexOf(">", m.index); if (gt < 0) return null;
    if (x[gt - 1] === "/") continue;
    const end = x.indexOf("</" + tag + ">", gt + 1);
    return end < 0 ? null : x.slice(gt + 1, Math.min(end, gt + 1 + 20000));
  }
  return null;
}
function xmpRows(text) {
  const rows = [], tidy = v => v ? clean(v.slice(0, 20000).replace(/<[^<>]*>/g, " ").replace(/\s+/g, " ").trim()).slice(0, 300) : "";
  const get = re => { const m = re.exec(text); return m ? tidy(m[1]) : ""; }, tag = t => tidy(tagBody(text, t));
  const add = (k, v) => { if (v) rows.push([k, v]); };
  add("Made with", get(/xmp:CreatorTool(?:="([^"]*)"|>([^<]*)<)/) || get(/<xmp:CreatorTool>([^<]*)</));
  add("Creator", tag("dc:creator"));
  add("Created", get(/xmp:CreateDate(?:=")?>?([^"<]*)/));
  add("Changed", get(/xmp:ModifyDate(?:=")?>?([^"<]*)/));
  add("PDF producer", get(/pdf:Producer(?:=")?>?([^"<]*)/));
  add("Document ID", get(/xmpMM:DocumentID(?:=")?>?([^"<]*)/));
  return rows;
}

/* ---------- images ---------- */
P.jpeg = function (c) {
  const u8 = c.u8, rd = new Rd(u8, false);
  let o = 2, dims = null, end = -1, comments = [], jfif = false, xmp = null, ex = null, progressive = false, seg = 0, place = {};
  while (o + 2 <= u8.length && seg++ < 5000) {
    if (u8[o] !== 0xff) { const nx = find(u8, [0xff], o); if (nx < 0) break; o = nx; continue; }
    const m = u8[o + 1];
    if (m === 0xff) { o++; continue; }
    if (m === 0xd9) { end = o + 2; break; }
    if ((m >= 0xd0 && m <= 0xd7) || m === 0x01 || m === 0xd8) { o += 2; continue; }
    if (o + 4 > u8.length) break;
    const len = rd.u16(o + 2), body = o + 4, stop = o + 2 + len;
    if (len < 2 || stop > u8.length) break;
    if (m === 0xe1 && starts(u8, A("Exif\0\0"), body)) { try { ex = exif(u8.subarray(body + 6, stop), c); } catch (e) { c.note("The EXIF block is damaged."); } }
    else if (m === 0xe1 && starts(u8, A("http://ns.adobe.com/xap/1.0/\0"), body)) xmp = utf8(u8.subarray(body + 29, stop));
    else if (m === 0xe0 && starts(u8, A("JFIF\0"), body)) jfif = true;
    else if (m === 0xed) { try { place = Object.assign(iptcPlace(u8, body, stop), place); } catch (e) { /* damaged IPTC block */ } }
    else if (m === 0xfe) comments.push(clean(utf8(u8.subarray(body, stop))).slice(0, 500));
    else if (m >= 0xc0 && m <= 0xcf && m !== 0xc4 && m !== 0xc8 && m !== 0xcc && len >= 7) { dims = [rd.u16(body + 3), rd.u16(body + 1)]; progressive = m === 0xc2; }
    o = stop;
    if (m === 0xda) {            /* picture data: runs until the next real marker */
      let p = o;
      for (;;) { p = u8.indexOf(0xff, p); if (p < 0 || p + 1 >= u8.length) { p = -1; break; } const x = u8[p + 1]; if (x === 0 || (x >= 0xd0 && x <= 0xd7) || x === 0xff) { p += x === 0xff ? 1 : 2; continue; } break; }
      if (p < 0) break; o = p;
    }
  }
  const rows = []; if (dims) rows.push(["Size", dims[0] + " x " + dims[1] + " pixels"]);
  rows.push(["Kind", (progressive ? "progressive" : "baseline") + (jfif ? ", JFIF" : "") + (ex ? ", with EXIF" : "")]);
  comments.forEach(t => rows.push(["Comment", t]));
  if (xmp) { const xp = xmpPlace(xmp); for (const k of Object.keys(xp)) if (xp[k] && !place[k]) place[k] = xp[k]; }
  if (placeJoin(place)) rows.push(["Place written in the file", placeJoin(place)]);
  if (!ex && !placeJoin(place)) rows.push(["Camera details and place", "none stored in this file"]);
  if (place.by) rows.push(["Photographer written in the file", place.by]);
  c.section("Picture", rows);
  if (placeJoin(place)) c.flag("med", "place-text", "Names the place where it was taken: " + placeJoin(place), "A camera app or photo program wrote the place name into the picture as text. Anyone who receives the file can read it.");
  if (xmp) { const xr = xmpRows(xmp); if (xr.length) c.section("Editing history (XMP)", xr); }
  if (dims) c.setLabel("JPEG image, " + dims[0] + " x " + dims[1]);
  if (end > 0) c.setEnd(end, "after the end-of-image mark"); else c.note("The end-of-image mark is missing: the picture is cut off or damaged.");
};
P.png = function (c) {
  const u8 = c.u8, rd = new Rd(u8, false), rows = [], text = [];
  let o = 8, end = -1, anim = false, n = 0;
  while (o + 12 <= u8.length && n++ < 100000) {
    const len = rd.u32(o), type = rd.str(o + 4, 4), body = o + 8;
    if (body + len + 4 > u8.length) break;
    if (type === "IHDR" && len >= 13) { rows.push(["Size", rd.u32(body) + " x " + rd.u32(body + 4) + " pixels"], ["Colour", ({ 0: "greyscale", 2: "RGB", 3: "palette", 4: "greyscale with transparency", 6: "RGB with transparency" }[u8[body + 9]] || "?") + ", " + u8[body + 8] + " bits"]); c.setLabel("PNG image, " + rd.u32(body) + " x " + rd.u32(body + 4)); }
    else if (type === "tEXt") { const z = u8.indexOf(0, body); if (z > 0 && z < body + len) text.push([clean(latin1(u8.subarray(body, z))), clean(latin1(u8.subarray(z + 1, body + len))).slice(0, 2000)]); }
    else if (type === "iTXt") { const z = u8.indexOf(0, body); if (z > 0 && z < body + len) { let p = z + 3; for (let k = 0; k < 2; k++) { const q = u8.indexOf(0, p); if (q < 0 || q >= body + len) { p = -1; break; } p = q + 1; } if (p > 0 && u8[z + 1] === 0) text.push([clean(latin1(u8.subarray(body, z))), clean(utf8(u8.subarray(p, body + len))).slice(0, 2000)]); else text.push([clean(latin1(u8.subarray(body, z))), "(compressed text)"]); } }
    else if (type === "zTXt") { const z = u8.indexOf(0, body); if (z > 0 && z < body + len) text.push([clean(latin1(u8.subarray(body, z))), "(compressed text)"]); }
    else if (type === "eXIf") { try { exif(u8.subarray(body, body + len), c); } catch (e) { c.note("The EXIF block is damaged."); } }
    else if (type === "tIME" && len >= 7) rows.push(["Last changed", fmtDate(Date.UTC(rd.u16(body), u8[body + 2] - 1, u8[body + 3], u8[body + 4], u8[body + 5], u8[body + 6]))]);
    else if (type === "acTL") anim = true;
    o = body + len + 4;
    if (type === "IEND") { end = o; break; }
  }
  if (anim) rows.push(["Animated", "yes"]);
  c.section("Picture", rows);
  if (text.length) {
    const xm = text.find(t => /XML:com\.adobe\.xmp/.test(t[0]));
    c.section("Text stored in the picture", text.filter(t => t !== xm).map(t => [t[0], t[1]]).concat(xm ? xmpRows(xm[1]) : []));
    if (text.some(t => /^(parameters|prompt|workflow)$/i.test(t[0]))) c.info("Carries the settings of an AI image generator.");
  }
  if (end > 0) c.setEnd(end, "after the IEND chunk"); else c.note("The closing IEND chunk is missing: the picture is cut off or damaged.");
};
P.gif = function (c) {
  const u8 = c.u8, rd = new Rd(u8), w = rd.u16(6), h = rd.u16(8), pf = u8[10];
  let o = 13 + ((pf & 0x80) ? 3 * (1 << ((pf & 7) + 1)) : 0), frames = 0, end = -1, comments = [], n = 0;
  const skip = p => { for (let k = 0; k < 1000000 && p < u8.length; k++) { const s = u8[p]; p += 1 + s; if (!s) return p; } return -1; };
  while (o < u8.length && n++ < 200000) {
    const b = u8[o];
    if (b === 0x3b) { end = o + 1; break; }
    if (b === 0x21) {
      const label = u8[o + 1];
      if (label === 0xfe) { let p = o + 2, s = ""; while (p < u8.length && u8[p]) { s += latin1(u8.subarray(p + 1, p + 1 + u8[p])); p += 1 + u8[p]; } comments.push(clean(s).slice(0, 500)); }
      o = skip(o + 2);
    } else if (b === 0x2c) { frames++; const lf = rd.u8(o + 9); o = skip(o + 10 + ((lf & 0x80) ? 3 * (1 << ((lf & 7) + 1)) : 0) + 1); }
    else break;
    if (o < 0) break;
  }
  c.setLabel("GIF image, " + w + " x " + h);
  c.section("Picture", [["Size", w + " x " + h + " pixels"], ["Frames", String(frames) + (frames > 1 ? " (animated)" : "")]].concat(comments.map(t => ["Comment", t])));
  if (end > 0) c.setEnd(end, "after the end mark");
};
P.bmp = function (c) { const rd = new Rd(c.u8), w = rd.i32(18), h = Math.abs(rd.i32(22)); c.section("Picture", [["Size", w + " x " + h + " pixels"], ["Bits per pixel", String(rd.u16(28))]]); c.setLabel("BMP image, " + w + " x " + h); const sz = rd.u32(2); if (sz > 54 && sz <= c.u8.length) c.setEnd(sz, "after the size written in the header"); };
P.tiff = function (c) { const r = exif(c.u8, null); if (r) { if (r.dims) { r.rows.unshift(["Size", r.dims[0] + " x " + r.dims[1] + " pixels"]); c.setLabel("TIFF image, " + r.dims[0] + " x " + r.dims[1]); } r.thumb = null; exifReport(c, r, "Picture details"); } };
P.webp = function (c) {
  const u8 = c.u8, rd = new Rd(u8), total = rd.u32(4) + 8; let o = 12, rows = [], n = 0;
  while (o + 8 <= Math.min(u8.length, total) && n++ < 10000) {
    const id = rd.str(o, 4), len = rd.u32(o + 4), body = o + 8;
    if (body + len > u8.length) break;
    if (id === "VP8X" && len >= 10) { const w = 1 + (u8[body + 4] | u8[body + 5] << 8 | u8[body + 6] << 16), h = 1 + (u8[body + 7] | u8[body + 8] << 8 | u8[body + 9] << 16); rows.push(["Size", w + " x " + h + " pixels"]); c.setLabel("WebP image, " + w + " x " + h); if (u8[body] & 2) rows.push(["Animated", "yes"]); }
    else if (id === "EXIF") { try { exif(u8.subarray(body + (starts(u8, A("Exif\0\0"), body) ? 6 : 0), body + len), c); } catch (e) { c.note("The EXIF block is damaged."); } }
    else if (id === "XMP ") { const xr = xmpRows(utf8(u8.subarray(body, body + len))); if (xr.length) c.section("Editing history (XMP)", xr); }
    o = body + len + (len & 1);
  }
  if (rows.length) c.section("Picture", rows);
  if (total <= u8.length) c.setEnd(total, "after the size written in the header");
};
/* HEIC and AVIF: the picture is a set of numbered items; one of them, of type "Exif", holds the camera details */
P.heic = P.avif = function (c) {
  const u8 = c.u8, rd = new Rd(u8, false), kind = c.type.id === "avif" ? "AVIF" : "HEIC";
  const boxes = (s, e, fn) => { for (let o = s, g = 0; o + 8 <= e && g < 5000; g++) { let len = rd.u32(o), hd = 8; const t = rd.str(o + 4, 4); if (len === 1) { len = rd.u64(o + 8); hd = 16; } else if (len === 0) len = e - o; if (len < hd || o + len > e) break; fn(t, o + hd, o + len); o += len; } };
  let exifId = -1, where = null, dims = null, found = false;
  try {
    boxes(0, u8.length, (t, s, e) => {
      if (t !== "meta") return;
      boxes(s + 4, e, (t2, s2, e2) => {
        if (t2 === "iinf") { const v = u8[s2]; boxes(s2 + (v === 0 ? 6 : 8), e2, (t3, s3) => { const v3 = u8[s3]; if (t3 !== "infe" || v3 < 2) return; const id = v3 === 2 ? rd.u16(s3 + 4) : rd.u32(s3 + 4); if (rd.str(s3 + (v3 === 2 ? 8 : 10), 4) === "Exif") exifId = id; }); }
        else if (t2 === "iprp") boxes(s2, e2, (t3, s3, e3) => { if (t3 === "ipco") boxes(s3, e3, (t4, s4) => { if (t4 === "ispe") { const w = rd.u32(s4 + 4), h = rd.u32(s4 + 8); if (!dims || w * h > dims[0] * dims[1]) dims = [w, h]; } }); });
        else if (t2 === "iloc") where = [s2, e2];
      });
    });
    if (exifId >= 0 && where) {
      let p = where[0]; const v = u8[p], os = u8[p + 4] >> 4, ls = u8[p + 4] & 15, bs = u8[p + 5] >> 4, is = v ? u8[p + 5] & 15 : 0; p += 6;
      const num = (n) => { const x = n === 8 ? rd.u64(p) : n === 4 ? rd.u32(p) : n === 2 ? rd.u16(p) : 0; p += n; return x; };
      const count = num(v < 2 ? 2 : 4);
      for (let i = 0; i < count && p < where[1] && !found; i++) {
        const id = num(v < 2 ? 2 : 4), method = v ? num(2) & 15 : 0; p += 2; const base = num(bs), ext = num(2);
        for (let k = 0; k < ext; k++) {
          p += is; const off = num(os), len = num(ls);
          if (id === exifId && k === 0 && method === 0 && len > 12 && base + off + len <= u8.length) {
            const at = base + off, skip = 4 + rd.u32(at);
            if (skip < len) { exif(u8.subarray(at + skip, at + len), c); found = true; }
          }
        }
      }
    }
  } catch (e) { /* damaged structure: fall through to the search below */ }
  if (!found) {          /* last resort: look for the EXIF block by its marker */
    for (let o = find(u8, A("Exif\0\0"), 0), g = 0; o >= 0 && g < 20 && !found; o = find(u8, A("Exif\0\0"), o + 6), g++) {
      if (starts(u8, A("II*\0"), o + 6) || starts(u8, A("MM\0*"), o + 6)) { try { exif(u8.subarray(o + 6, Math.min(u8.length, o + 6 + 262144)), c); found = true; } catch (e) { /* keep looking */ } }
    }
  }
  if (dims) { c.section("Picture", [["Size", dims[0] + " x " + dims[1] + " pixels"]]); c.setLabel(kind + " image, " + dims[0] + " x " + dims[1]); }
  if (!found) c.note("No camera details (EXIF) were found in this " + kind + " picture, so it stores no GPS position that this page can read.");
};

/* ---------- PDF ---------- */
function pdfString(t, o) {     /* reads a (literal) or <hex> string that starts at o */
  let s = "";
  if (t[o] === "(") {
    let depth = 1, i = o + 1;
    for (; i < t.length && i < o + 4096; i++) {
      const ch = t[i];
      if (ch === "\\") { const n = t[++i]; const map = { n: "\n", r: "\r", t: "\t", b: "\b", f: "\f" }; if (n in map) s += map[n]; else if (/[0-7]/.test(n)) { let oct = n; while (oct.length < 3 && /[0-7]/.test(t[i + 1])) oct += t[++i]; s += String.fromCharCode(parseInt(oct, 8) & 255); } else if (n === "\r" || n === "\n") { if (n === "\r" && t[i + 1] === "\n") i++; } else s += n; }
      else if (ch === "(") { depth++; s += ch; } else if (ch === ")") { if (--depth === 0) break; s += ch; } else s += ch;
    }
  } else if (t[o] === "<" && t[o + 1] !== "<") {
    const e = t.indexOf(">", o); if (e < 0 || e - o > 8192) return null;
    const h = t.slice(o + 1, e).replace(/\s+/g, ""); for (let i = 0; i + 1 < h.length; i += 2) s += String.fromCharCode(parseInt(h.substr(i, 2), 16));
  } else return null;
  if (s.charCodeAt(0) === 0xfe && s.charCodeAt(1) === 0xff) { let u = ""; for (let i = 2; i + 1 < s.length; i += 2) u += String.fromCharCode((s.charCodeAt(i) & 255) << 8 | (s.charCodeAt(i + 1) & 255)); s = u; }
  else if (s.charCodeAt(0) === 0xef && s.charCodeAt(1) === 0xbb && s.charCodeAt(2) === 0xbf) { const b = new Uint8Array(s.length - 3); for (let i = 3; i < s.length; i++) b[i - 3] = s.charCodeAt(i); s = utf8(b); }
  return clean(s);
}
function pdfDate(s) {
  const m = /^D:(\d{4})(\d\d)?(\d\d)?(\d\d)?(\d\d)?(\d\d)?\s*([Zz]|[+-]\d\d)?'?(\d\d)?/.exec(s || "");
  if (!m) return s;
  return m[1] + "-" + (m[2] || "01") + "-" + (m[3] || "01") + (m[4] ? " " + m[4] + ":" + (m[5] || "00") + ":" + (m[6] || "00") : "") + (m[7] ? (/z/i.test(m[7]) ? " UTC" : " UTC" + m[7] + ":" + (m[8] || "00")) : "");
}
const PDFKEYS = ["JS", "JavaScript", "OpenAction", "AA", "Launch", "EmbeddedFile", "Encrypt", "ObjStm", "URI", "AcroForm", "XFA", "RichMedia", "JBIG2Decode", "SubmitForm", "GoToR", "GoToE", "ImportData", "Page", "Sig"];
P.pdf = async function (c) {
  const u8 = c.u8, at = c.type.pdfAt || 0;
  const text = latin1Big(u8);
  const counts = {}, hidden = {}; PDFKEYS.forEach(k => { counts[k] = 0; hidden[k] = 0; });
  const scan = t => { const re = /\/([A-Za-z0-9#]{1,400})/g; let m; while ((m = re.exec(t))) { let nm = m[1], obf = false; if (nm.includes("#")) { const d = nm.replace(/#([0-9A-Fa-f]{2})/g, (x, h) => String.fromCharCode(parseInt(h, 16))); obf = d !== nm; nm = d; } if (nm in counts) { counts[nm]++; if (obf) hidden[nm]++; } } };
  scan(text);
  /* objects packed inside compressed streams are invisible to a plain scan: unpack them */
  let unpacked = 0, failed = 0, packedText = "";
  if (counts.ObjStm || /\/Type\s*\/XRef/.test(text)) {
    const re = /\/Type\s*\/ObjStm[\s\S]{0,400}?stream\r?\n/g; let m, budget = 33554432;
    while ((m = re.exec(text)) && unpacked + failed < 3000 && budget > 0) {
      const s = m.index + m[0].length; let e = text.indexOf("endstream", s);
      if (e < 0) break;
      const stop = e; if (u8[e - 1] === 10) e--; if (u8[e - 1] === 13) e--;
      if (!/\/FlateDecode/.test(m[0]) || /\/DecodeParms/.test(m[0])) { failed++; continue; }
      const out = await inflateLoose(u8.subarray(s, e), Math.min(budget, 8388608));
      if (out) { unpacked++; budget -= out.length; const t = latin1(out); scan(t); if (packedText.length < 4194304) packedText += t + "\n"; } else failed++;
      re.lastIndex = stop;
    }
  }
  const ver = /%PDF-(\d\.\d)/.exec(text.slice(at, at + 16));
  const rows = [["PDF version", ver ? ver[1] : "?"], ["Pages", String(counts.Page || "?")]];
  /* document information */
  const info = [], both = text + "\n" + packedText;
  const ref = /\/Info\s+(\d+)\s+(\d+)\s+R/.exec(text) || /\/Info\s+(\d+)\s+(\d+)\s+R/.exec(packedText);
  let dict = "";
  if (ref) { const m = new RegExp("(?:^|[\\r\\n\\s])" + ref[1] + "\\s+" + ref[2] + "\\s+obj\\b").exec(text); if (m) dict = text.slice(m.index, m.index + 8192).split("endobj")[0]; }
  for (const [key, label] of [["Title", "Title"], ["Author", "Author"], ["Subject", "Subject"], ["Keywords", "Keywords"], ["Creator", "Made with"], ["Producer", "PDF producer"], ["CreationDate", "Created"], ["ModDate", "Changed"]]) {
    const re = new RegExp("/" + key + "\\s*(?=[(<])");
    let m = re.exec(dict), src = dict;
    if (!m && !dict) { m = re.exec(both); src = both; }
    if (m) { let v = pdfString(src, m.index + m[0].length); if (v) { if (/Date/.test(key)) v = pdfDate(v); info.push([label, v.slice(0, 500)]); } }
  }
  const xa = text.indexOf("<x:xmpmeta"), xb = xa < 0 ? -1 : text.indexOf("</x:xmpmeta>", xa);
  if (xb > 0 && xb - xa < 200000) for (const r of xmpRows(text.slice(xa, xb + 12))) if (!info.some(i => i[0] === r[0])) info.push(r);
  c.section("Document", rows.concat(info), info.length ? null : "No author or program details were found in a readable place.");
  /* what is inside */
  const inside = [], add = (k, label) => { if (counts[k]) inside.push([label, String(counts[k]) + (hidden[k] ? "  (" + hidden[k] + " written in disguised form)" : "")]); };
  add("JavaScript", "JavaScript"); add("JS", "JavaScript code blocks"); add("OpenAction", "Action on opening"); add("AA", "Automatic actions"); add("Launch", "Launch a program"); add("EmbeddedFile", "Files attached inside"); add("AcroForm", "Fillable form"); add("XFA", "XFA form"); add("SubmitForm", "Form that sends data"); add("ImportData", "Imports data"); add("RichMedia", "Embedded media (Flash)"); add("JBIG2Decode", "JBIG2 images"); add("GoToR", "Links to other files"); add("GoToE", "Links to attached files"); add("URI", "Web links"); add("Sig", "Digital signatures"); add("Encrypt", "Encryption"); add("ObjStm", "Compressed object groups");
  if (counts.ObjStm) inside.push(["Compressed groups unpacked", unpacked + " of " + (unpacked + failed) + (failed ? " (the rest could not be unpacked, so their contents were not checked)" : "")]);
  c.section("What is inside", inside.length ? inside : [["Active content", "none found"]], "Counts of the PDF features that matter for safety. Found by reading the file's structure, not by opening it.");
  const js = counts.JS + counts.JavaScript, auto = counts.OpenAction + counts.AA;
  if (js && auto) c.flag("high", "pdf-js-auto", "JavaScript that can run by itself when the PDF is opened", "The document contains JavaScript together with an automatic action. That combination is how malicious PDFs start their code without a click.");
  else if (js) c.flag("med", "pdf-js", "Contains JavaScript", "PDF JavaScript is legitimate in forms, and it is also the usual way a malicious PDF attacks the reader program.");
  else if (auto) c.flag("info", "pdf-auto", "Does something automatically when opened", "An opening action is set. Usually it only jumps to a page or sets the zoom.");
  if (counts.Launch) c.flag("high", "pdf-launch", "Can ask the reader to start a program", "A Launch action runs a program or opens a file outside the PDF. Modern readers warn first; there is almost no honest reason for it.");
  if (counts.EmbeddedFile) c.flag("med", "pdf-embedded", "Carries " + counts.EmbeddedFile + " attached file" + (counts.EmbeddedFile === 1 ? "" : "s") + " inside", "A PDF can hold other files, of any type, that the reader offers to open.");
  if (counts.GoToE && counts.EmbeddedFile) c.flag("med", "pdf-gotoe", "Can open one of its attached files by itself", "A GoToE action jumps into an attached file.");
  if (counts.SubmitForm) c.flag("med", "pdf-submit", "Has a form that sends what you type to a server", "Phishing PDFs use this to collect passwords.");
  if (counts.XFA || counts.RichMedia) c.flag("info", "pdf-legacy", "Uses " + [counts.XFA ? "XFA forms" : "", counts.RichMedia ? "embedded media" : ""].filter(Boolean).join(" and "), "Older features with a long history of security holes in reader programs.");
  if (counts.Encrypt) c.flag("info", "pdf-encrypted", "The PDF is encrypted", "Its text and streams are scrambled, so content inside them could not be checked. Many ordinary PDFs use this only to restrict printing or copying.");
  const hid = Object.keys(hidden).filter(k => hidden[k] && k !== "Page" && k !== "URI");
  if (hid.length) c.flag("high", "pdf-obfuscated", "Feature names are written in disguised form: " + hid.join(", "), "The names are spelled with number codes instead of letters, which only serves to get past scanners.");
  if (at > 0) c.flag("med", "pdf-prefix", num(at) + " bytes come before the PDF header", "Readers accept this, so a file can be a valid PDF and something else at the same time.");
  /* real end */
  const eofs = (text.match(/%%EOF/g) || []).length, last = text.lastIndexOf("%%EOF");
  if (eofs > 1) c.info("Saved " + eofs + " times in a way that keeps the earlier versions inside the file. Earlier text or pages can sometimes be recovered.");
  if (last >= 0) { let e = last + 5; while (e < u8.length && (u8[e] === 10 || u8[e] === 13 || u8[e] === 32 || u8[e] === 0 || u8[e] === 9)) e++; c.setEnd(e, "after the last end-of-file mark"); }
  else c.note("The end-of-file mark is missing: the PDF is cut off or damaged.");
  c.kv.pdf = { js, auto, embedded: counts.EmbeddedFile };
};
function latin1Big(u8) { const parts = []; for (let i = 0; i < u8.length; i += 1048576) parts.push(latin1(u8.subarray(i, i + 1048576))); return parts.join(""); }

/* ---------- ZIP and everything built on it ---------- */
function zipRead(u8) {
  const rd = new Rd(u8);
  let eo = findLast(u8, [0x50, 0x4b, 5, 6]);
  while (eo >= 0 && eo + 22 + rd.u16(eo + 20) > u8.length) eo = findLast(u8, [0x50, 0x4b, 5, 6], eo + 3);
  if (eo < 0 || eo < u8.length - 65557 - 22) return null;
  let count = rd.u16(eo + 10), cdSize = rd.u32(eo + 12), cdOff = rd.u32(eo + 16);
  const cmt = rd.u16(eo + 20), z = { entries: [], end: eo + 22 + cmt, comment: cmt ? clean(latin1(u8.subarray(eo + 22, eo + 22 + cmt))) : "", start: 0, total: count };
  if (count === 0xffff || cdOff === 0xffffffff || cdSize === 0xffffffff) {
    const lo = eo - 20;
    if (lo >= 0 && rd.u32(lo) === 0x07064b50) { const e64 = rd.u64(lo + 8); if (e64 + 56 <= u8.length && rd.u32(e64) === 0x06064b50) { count = rd.u64(e64 + 32); cdSize = rd.u64(e64 + 40); cdOff = rd.u64(e64 + 48); z.total = count; } }
  }
  /* archives with data in front (self-extractors) record offsets as if that data were not there */
  let shift = 0;
  if (cdOff + cdSize < eo && rd.u32(eo - cdSize) === 0x02014b50 && !(cdOff + 4 <= u8.length && rd.u32(cdOff) === 0x02014b50)) shift = eo - cdSize - cdOff;
  let o = cdOff + shift, first = Infinity;
  for (let i = 0; i < count && i < 100000; i++) {
    if (o + 46 > u8.length || rd.u32(o) !== 0x02014b50) { z.broken = true; break; }
    const flags = rd.u16(o + 8), method = rd.u16(o + 10), time = rd.u16(o + 12), date = rd.u16(o + 14);
    let csize = rd.u32(o + 20), usize = rd.u32(o + 24), local = rd.u32(o + 42);
    const nl = rd.u16(o + 28), xl = rd.u16(o + 30), cl = rd.u16(o + 32);
    const raw = u8.subarray(o + 46, o + 46 + nl), name = (flags & 0x800) ? utf8(raw) : latin1(raw);
    for (let x = o + 46 + nl, xe = x + xl; x + 4 <= xe;) {
      const id = rd.u16(x), sz = rd.u16(x + 2);
      if (id === 1) { let p = x + 4; if (usize === 0xffffffff && p + 8 <= xe) { usize = rd.u64(p); p += 8; } if (csize === 0xffffffff && p + 8 <= xe) { csize = rd.u64(p); p += 8; } if (local === 0xffffffff && p + 8 <= xe) local = rd.u64(p); }
      x += 4 + sz;
    }
    local += shift; first = Math.min(first, local);
    z.entries.push({ name, csize, usize, method, enc: !!(flags & 1), aes: method === 99, local, dir: /\/$/.test(name),
      time: Date.UTC(1980 + (date >> 9), ((date >> 5) & 15) - 1, date & 31, time >> 11, (time >> 5) & 63, (time & 31) * 2) });
    o += 46 + nl + xl + cl;
  }
  z.start = isFinite(first) ? first : 0;
  z.get = async (name, limit) => {
    const e = typeof name === "string" ? z.entries.find(x => x.name === name) : name;
    if (!e || e.enc || e.usize > (limit || 8388608)) return null;
    if (e.local + 30 > u8.length || rd.u32(e.local) !== 0x04034b50) return null;
    const ds = e.local + 30 + rd.u16(e.local + 26) + rd.u16(e.local + 28);
    if (ds + e.csize > u8.length) return null;
    const data = u8.subarray(ds, ds + e.csize);
    if (e.method === 0) return data;
    if (e.method === 8) return inflate(data, true, limit || 8388608);
    return null;
  };
  return z;
}
FD.zipRead = zipRead;
const xmlText = (x, tag) => { const v = tagBody(x || "", tag); return v !== null ? clean(v.replace(/<[^<>]*>/g, "").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'").trim()).slice(0, 400) : ""; };
const unent = s => clean(String(s).replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'"));
P.zip = async function (c) {
  const u8 = c.u8, z = zipRead(u8);
  if (!z) { c.note("The list of contents at the end of the archive is missing or damaged, so the contents could not be listed."); c.flag("info", "zip-broken", "Archive without a readable contents list", "It may be cut off, or it may not really be a ZIP archive."); return; }
  const names = z.entries.map(e => e.name), has = re => names.some(n => re.test(n));
  let kind = "zip";
  if (has(/^\[Content_Types\]\.xml$/)) kind = has(/^word\//) ? "docx" : has(/^xl\//) ? "xlsx" : has(/^ppt\//) ? "pptx" : has(/^visio\//) ? "vsdx" : has(/^AppxManifest\.xml$/) ? "appx" : has(/\.nuspec$/) ? "nupkg" : "opc";
  else if (names[0] === "mimetype" && has(/^META-INF\/manifest\.xml$/)) kind = "odf";
  else if (names[0] === "mimetype" && has(/^META-INF\/container\.xml$/)) kind = "epub";
  else if (has(/^AndroidManifest\.xml$/) && has(/^classes\.dex$/)) kind = "apk";
  else if (has(/^META-INF\/MANIFEST\.MF$/)) kind = "jar";
  else if (has(/^Payload\/[^/]+\.app\//)) kind = "ipa";
  else if (has(/^extension\.vsixmanifest$/)) kind = "vsix";
  else if (has(/^manifest\.json$/) && (has(/^background\.js$/) || c.ext === "crx" || c.ext === "xpi")) kind = "webext";
  const macro = has(/vbaProject\.bin$/i);
  const KIND = { docx: ["Word document", ["docx", "docm", "dotx", "dotm"]], xlsx: ["Excel workbook", ["xlsx", "xlsm", "xltx", "xltm", "xlam", "xlsb"]], pptx: ["PowerPoint presentation", ["pptx", "pptm", "ppsx", "ppsm", "potx", "potm", "ppam"]], vsdx: ["Visio drawing", ["vsdx", "vsdm"]], appx: ["Windows app package", ["appx", "msix", "appxbundle", "msixbundle"]], nupkg: ["NuGet package", ["nupkg"]], opc: ["Office-style package", ["xps", "oxps", "vsix", "3mf", "dwfx"]], odf: ["OpenDocument file", ["odt", "ods", "odp", "odg", "ott", "ots", "otp", "odf"]], epub: ["EPUB e-book", ["epub"]], apk: ["Android app (APK)", ["apk", "xapk"]], jar: ["Java archive (JAR)", ["jar", "war", "ear", "aar"]], ipa: ["iOS app (IPA)", ["ipa"]], vsix: ["Visual Studio extension", ["vsix"]], webext: ["Browser extension", ["crx", "xpi", "zip"]] };
  if (KIND[kind]) c.setType(kind, KIND[kind][0] + (macro && /docx|xlsx|pptx/.test(kind) ? " with macros" : ""), KIND[kind][1], /docx|xlsx|pptx|vsdx|odf|epub|opc/.test(kind) ? "doc" : /apk|jar|ipa|appx|vsix|webext/.test(kind) ? "exe" : "archive");
  const files = z.entries.filter(e => !e.dir), encN = files.filter(e => e.enc).length;
  const usum = files.reduce((a, e) => a + e.usize, 0), csum = files.reduce((a, e) => a + e.csize, 0);
  const rows = [["Files inside", num(files.length) + (z.total > z.entries.length ? " listed of " + num(z.total) : "")], ["Size when unpacked", fmtSize(usum)], ["Password-protected", encN ? (encN === files.length ? "yes, all files" : encN + " of " + files.length + " files") + (files.some(e => e.aes) ? " (AES)" : " (old ZIP encryption)") : "no"]];
  if (z.comment) rows.push(["Archive comment", z.comment.slice(0, 500)]);
  const newest = files.reduce((a, e) => Math.max(a, isFinite(e.time) ? e.time : 0), 0); if (newest) rows.push(["Newest file inside", fmtDate(newest).replace(" UTC", "") + " (local time of whoever made it)"]);
  c.section("Archive", rows);
  c.table("Contents (not extracted)", ["Name", "Size", "Packed", "Notes"], z.entries.slice(0, 2000).map(e => [clean(e.name), e.dir ? "folder" : num(e.usize), e.dir ? "" : num(e.csize), [e.enc ? "password" : "", e.method !== 0 && e.method !== 8 && e.method !== 99 && !e.dir ? "method " + e.method : ""].filter(Boolean).join(", ")]), z.entries.length > 2000 ? "Showing the first 2,000 of " + num(z.entries.length) + " entries." : null);
  archiveFlags(c, z.entries.map(e => ({ name: e.name, usize: e.usize, csize: e.csize, enc: e.enc, dir: e.dir })), encN, files.length, /docx|xlsx|pptx|vsdx|odf|epub|opc|apk|jar|ipa|appx|vsix|webext|nupkg/.test(kind));
  if (usum > 104857600 && csum > 0 && usum / csum > 200) c.flag("med", "zip-bomb", "Unpacks to " + Math.round(usum / csum) + " times its size", "A tiny archive that expands to a huge amount of data can fill a disk or crash the program that opens it.");
  if (z.broken) c.flag("info", "zip-damaged", "The contents list is damaged part-way", "Only part of the archive could be listed.");
  /* Office (OOXML) */
  if (/docx|xlsx|pptx|vsdx/.test(kind)) {
    const core = utf8((await z.get("docProps/core.xml")) || new Uint8Array(0)), app = utf8((await z.get("docProps/app.xml")) || new Uint8Array(0));
    const info = [["Author", xmlText(core, "dc:creator")], ["Last saved by", xmlText(core, "cp:lastModifiedBy")], ["Created", xmlText(core, "dcterms:created")], ["Last saved", xmlText(core, "dcterms:modified")], ["Last printed", xmlText(core, "cp:lastPrinted")], ["Title", xmlText(core, "dc:title")], ["Subject", xmlText(core, "dc:subject")], ["Description", xmlText(core, "dc:description")], ["Keywords", xmlText(core, "cp:keywords")], ["Times saved", xmlText(core, "cp:revision")],
      ["Program", [xmlText(app, "Application"), xmlText(app, "AppVersion")].filter(Boolean).join(" ")], ["Company", xmlText(app, "Company")], ["Manager", xmlText(app, "Manager")], ["Template", xmlText(app, "Template")], ["Editing time (minutes)", xmlText(app, "TotalTime")], ["Pages", xmlText(app, "Pages")]].filter(r => r[1]);
    c.section("Document details", info.length ? info : [["Details", "none stored"]]);
    if (macro) c.flag(/^(docm|xlsm|pptm|dotm|xltm|xlam|ppam|potm|ppsm|xlsb)$/.test(c.ext) ? "med" : "high", "macros", "Contains macros (VBA code)", "Macros are programs inside the document. They are the most common way an Office file infects a computer. Office blocks them in files from the internet unless you allow them." + (/^(docx|xlsx|pptx)$/.test(c.ext) ? " A file with this ending should not be able to hold macros at all." : ""));
    const ext = [], links = new Set();
    for (const e of z.entries.filter(x => /\.rels$/i.test(x.name)).slice(0, 400)) {
      const x = utf8((await z.get(e, 2097152)) || new Uint8Array(0)), re = /<Relationship\b([^<>]{0,8192})>/g; let m;
      while ((m = re.exec(x))) {
        const attr = k => { const a = new RegExp("(?:^|\\s)" + k + "\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)')", "i").exec(m[1]); return a ? a[1] !== undefined ? a[1] : a[2] : ""; };
        if (attr("TargetMode").toLowerCase() !== "external") continue;
        const type = attr("Type"), target = unent(attr("Target"));
        const t = type.split("/").pop();
        if (t === "hyperlink") links.add(target); else ext.push([t, target, e.name]);
      }
    }
    if (ext.length) {
      c.table("Things it loads from outside the file", ["Kind", "Target", "Declared in"], ext.slice(0, 200).map(r => [clean(r[0]), r[1].slice(0, 500), clean(r[2])]), "These are fetched when the document is opened or updated, without a click.");
      const tpl = ext.filter(r => /attachedTemplate/i.test(r[0])), ole = ext.filter(r => /oleObject|frame|subDocument|externalLink|package|control/i.test(r[0])), other = ext.filter(r => !tpl.includes(r) && !ole.includes(r));
      if (tpl.length) c.flag("high", "remote-template", "Loads a template from outside when opened: " + tpl[0][1].slice(0, 200), "The document itself has no macros, but it pulls in a template that can. This is known as remote template injection.");
      if (ole.length) c.flag("med", "remote-object", "Links to an outside object: " + ole[0][1].slice(0, 200), "Linked objects are fetched from a server or another file when the document opens.");
      if (other.length) c.flag("med", "remote-content", "Loads outside content (" + clean(other[0][0]) + "): " + other[0][1].slice(0, 200), "Remote pictures and other linked content tell the sender when and where the file was opened, and some kinds can deliver an exploit.");
    }
    if (links.size) c.section("Links in the document (" + links.size + ")", [["Addresses", [...links].slice(0, 200).join("\n")]]);
    c.linkList = [...links];
    if (has(/\/embeddings\//i)) { const em = names.filter(n => /\/embeddings\//i.test(n)); c.flag(em.some(n => /\.(bin|exe|dll|js|vbs|scr|bat|cmd|ps1|hta|lnk)$/i.test(n)) ? "med" : "info", "embedded-objects", "Has " + em.length + " embedded object" + (em.length === 1 ? "" : "s"), "Files placed inside the document that open with a double-click: " + em.slice(0, 6).map(clean).join(", ")); }
    if (has(/\/activeX\//i)) c.flag("med", "activex", "Contains ActiveX controls", "Small programs embedded in the document. Rare in honest files today.");
    const main = kind === "docx" ? utf8((await z.get("word/document.xml", 33554432)) || new Uint8Array(0)) : "";
    if (/DDEAUTO|<w:instrText[^<>]{0,500}>\s{0,500}DDE\b/i.test(main)) c.flag("high", "dde", "Uses DDE to run a command", "A DDE field can start a program when the document opens, without macros.");
    c.kv.office = { author: xmlText(core, "dc:creator"), lastBy: xmlText(core, "cp:lastModifiedBy"), macros: macro };
  } else if (kind === "odf") {
    const meta = utf8((await z.get("meta.xml")) || new Uint8Array(0));
    const info = [["First author", xmlText(meta, "meta:initial-creator")], ["Last saved by", xmlText(meta, "dc:creator")], ["Created", xmlText(meta, "meta:creation-date")], ["Last saved", xmlText(meta, "dc:date")], ["Title", xmlText(meta, "dc:title")], ["Program", xmlText(meta, "meta:generator")], ["Times saved", xmlText(meta, "meta:editing-cycles")]].filter(r => r[1]);
    if (info.length) c.section("Document details", info);
    if (has(/^Basic\/|^Scripts\//)) c.flag("med", "macros", "Contains macros", "Macros are programs inside the document.");
  } else if (kind === "jar") {
    const mf = utf8((await z.get("META-INF/MANIFEST.MF")) || new Uint8Array(0)), rows2 = [];
    for (const k of ["Main-Class", "Created-By", "Built-By", "Implementation-Title", "Implementation-Version", "Implementation-Vendor"]) { const m = new RegExp("^" + k + ":\\s*(.*)$", "mi").exec(mf); if (m) rows2.push([k, clean(m[1].trim())]); }
    if (rows2.length) c.section("Java manifest", rows2);
    c.flag("info", "runs-code", "A Java program", "Opening a JAR with Java installed runs it like any other program.");
  }
  if (z.start > 0) c.flag(c.type.id === "zip" ? "med" : "info", "zip-prefix", num(z.start) + " bytes come before the archive", "A ZIP archive may have other data in front of it. Self-extracting archives are built this way (a program first), and so are files made to look like one type while carrying another.");
  c.setEnd(z.end, "after the archive's end record");
};
function archiveFlags(c, entries, encN, total, isPackage) {
  const bad = entries.filter(e => /(^|[\\/])\.\.([\\/]|$)/.test(e.name) || /^[\\/]/.test(e.name) || /^[A-Za-z]:/.test(e.name));
  if (bad.length) c.flag("high", "path-escape", "Contains file names that escape the unpack folder: " + clean(bad[0].name).slice(0, 120), "Names with ../ or an absolute path make careless unpackers write files outside the folder you chose, for example into the Windows startup folder.");
  if (isPackage) return;
  const run = entries.filter(e => !e.dir && FD.RUNS.includes((/\.([^./\\]+)$/.exec(e.name) || [])[1] ? /\.([^./\\]+)$/.exec(e.name)[1].toLowerCase() : "") && !/\.(docm|xlsm|pptm|inf|one|sh|app|desktop)$/i.test(e.name));
  if (run.length) c.flag(total <= 3 || encN ? "med" : "info", "archive-runs", (run.length === 1 ? "Holds a file that runs when opened: " : "Holds " + run.length + " files that run when opened: ") + run.slice(0, 5).map(e => clean(e.name.split(/[\\/]/).pop())).join(", ") + (run.length > 5 ? " ..." : ""), "Programs, scripts, shortcuts and disc images inside an archive are the usual way malware is mailed. Normal in software downloads.");
  const dbl = entries.filter(e => { const n = e.name.replace(/\s{7,}/g, "      "); return /\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|rtf|zip|mp[34]|csv|html?)\s*\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta|lnk|ps1|msi|jar|cpl)$/i.test(n) || /\s{6}\.[a-z0-9]{2,4}$/i.test(n); });
  if (dbl.length) c.flag("high", "archive-double-ext", "A file inside pretends to be a document: " + clean(dbl[0].name.split(/[\\/]/).pop()).slice(0, 120), "Two endings, or a long run of spaces before the real ending, hide that the file is a program.");
  if (encN) c.flag("med", "archive-password", "Password-protected archive", "Mail and download scanners cannot look inside. Attackers send the password in the message for exactly that reason; it is also a normal way to protect private files.");
  const nested = entries.filter(e => /\.(zip|rar|7z|iso|img|vhdx?|cab|gz|tar|ace|arj)$/i.test(e.name));
  if (nested.length) c.info("Holds " + nested.length + " more archive" + (nested.length === 1 ? "" : "s") + " or disc image" + (nested.length === 1 ? "" : "s") + " inside: " + nested.slice(0, 4).map(e => clean(e.name.split(/[\\/]/).pop())).join(", "));
}

/* ---------- older Office and MSI (compound file) ---------- */
function cfb(u8) {
  const rd = new Rd(u8), ss = 1 << rd.u16(0x1e), ms = 1 << rd.u16(0x20);
  if (ss !== 512 && ss !== 4096) throw new RangeError("unknown sector size");
  const sec = n => (n + 1) * ss, END = 0xfffffffe, nFat = rd.u32(0x2c), cutoff = rd.u32(0x38);
  const difat = []; for (let i = 0; i < 109; i++) difat.push(rd.u32(0x4c + i * 4));
  for (let s = rd.u32(0x44), g = 0; s < END && g < 4096; g++) { for (let i = 0; i < ss / 4 - 1; i++) difat.push(rd.u32(sec(s) + i * 4)); s = rd.u32(sec(s) + ss - 4); }
  const fatSecs = difat.filter(x => x < END).slice(0, nFat);
  const fatAt = n => { const fs = fatSecs[Math.floor(n / (ss / 4))]; if (fs === undefined) return END; return rd.u32(sec(fs) + (n % (ss / 4)) * 4); };
  const chain = (s, max) => { const out = [], most = Math.min(max || 1048576, Math.ceil(u8.length / ss) + 1); for (let g = 0; s < END && g < most; g++) { out.push(s); s = fatAt(s); } return out; };
  const readChain = (s, size) => { const ch = chain(s, Math.ceil(size / ss) + 1), out = new Uint8Array(Math.min(size, ch.length * ss)); ch.forEach((x, i) => { const o = sec(x); if (o < u8.length) out.set(u8.subarray(o, Math.min(u8.length, o + Math.min(ss, out.length - i * ss))), i * ss); }); return out; };
  const dirBytes = readChain(rd.u32(0x30), 16777216), dr = new Rd(dirBytes), entries = [];
  for (let o = 0; o + 128 <= dirBytes.length && entries.length < 20000; o += 128) {
    const nl = dr.u16(o + 0x40), type = dirBytes[o + 0x42];
    entries.push({ name: nl >= 2 && nl <= 64 ? dr.utf16(o, nl / 2 - 1) : "", type, left: dr.u32(o + 0x44), right: dr.u32(o + 0x48), child: dr.u32(o + 0x4c), clsid: hexBytes(dirBytes.subarray(o + 0x50, o + 0x60)), mtime: filetime(dr.u32(o + 0x6c), dr.u32(o + 0x70)), start: dr.u32(o + 0x74), size: dr.u32(o + 0x78) });
  }
  const paths = [], seen = new Set();
  const walk = (i, prefix, depth) => { if (i >= entries.length || i === 0xffffffff || seen.has(i) || depth > 64) return; seen.add(i); const e = entries[i]; walk(e.left, prefix, depth + 1); e.path = prefix + e.name; paths.push(e); if (e.type === 1) walk(e.child, e.path + "/", depth + 1); walk(e.right, prefix, depth + 1); };
  if (entries.length) walk(entries[0].child, "", 0);
  const rootE = entries[0] || { start: END, size: 0 };
  let mini = null;
  const read = (e, limit) => {
    const size = Math.min(e.size, limit || 4194304);
    if (e.size >= cutoff) return readChain(e.start, size);
    if (!mini) { mini = { data: readChain(rootE.start, Math.min(rootE.size, 67108864)), fat: readChain(rd.u32(0x3c), rd.u32(0x40) * ss) }; mini.rd = new Rd(mini.fat); }
    const out = new Uint8Array(size); let s = e.start;
    for (let i = 0, g = 0; i < size && s < END && g < 1048576; i += ms, g++) { const o = s * ms; if (o + 1 > mini.data.length) break; out.set(mini.data.subarray(o, Math.min(mini.data.length, o + Math.min(ms, size - i))), i); if (s * 4 + 4 > mini.fat.length) break; s = mini.rd.u32(s * 4); }
    return out;
  };
  return { entries: paths, root: rootE, read, find: re => paths.find(e => e.type === 2 && re.test(e.path)) };
}
function propSet(b) {            /* a Windows "property set" stream: SummaryInformation and friends */
  const rd = new Rd(b), out = {};
  if (b.length < 48 || rd.u16(0) !== 0xfffe) return out;
  const off = rd.u32(0x2c), n = Math.min(rd.u32(off + 4), 200);
  let cp = 1252; const raw = {};
  for (let i = 0; i < n; i++) {
    const id = rd.u32(off + 8 + i * 8), p = off + rd.u32(off + 12 + i * 8), t = rd.u32(p) & 0xffff;
    if (t === 2) raw[id] = rd.u16(p + 4); else if (t === 3) raw[id] = rd.u32(p + 4);
    else if (t === 0x1e) { const len = rd.u32(p + 4); raw[id] = rd.bytes(p + 8, Math.min(len, 4096)); }
    else if (t === 0x1f) { const len = rd.u32(p + 4); raw[id] = clean(rd.utf16(p + 8, Math.min(len, 2048)).replace(/\0[\s\S]*$/, "")); }
    else if (t === 0x40) raw[id] = { time: filetime(rd.u32(p + 4), rd.u32(p + 8)), ticks: rd.u32(p + 8) * 4294967296 + rd.u32(p + 4) };
  }
  if (typeof raw[1] === "number") cp = raw[1] & 0xffff;
  for (const k of Object.keys(raw)) { const v = raw[k]; out[k] = v instanceof Uint8Array ? clean((cp === 65001 ? utf8(v) : latin1(v)).replace(/\0[\s\S]*$/, "")) : v; }
  return out;
}
P.ole = function (c) {
  const f = cfb(c.u8), streams = f.entries.filter(e => e.type === 2), has = re => f.entries.some(e => re.test(e.path));
  let kind = "ole", label = "Microsoft compound file", exts = c.type.exts;
  if (has(/^WordDocument$/)) { kind = "doc"; label = "Word 97-2003 document"; exts = ["doc", "dot", "wbk", "wiz"]; }
  else if (has(/^(Workbook|Book)$/i)) { kind = "xls"; label = "Excel 97-2003 workbook"; exts = ["xls", "xlt", "xla", "xlm", "xlw"]; }
  else if (has(/^PowerPoint Document$/)) { kind = "ppt"; label = "PowerPoint 97-2003 presentation"; exts = ["ppt", "pps", "pot", "ppa"]; }
  else if (/^8[246]100c0000000000c000000000000046$/.test(f.root.clsid)) { kind = "msi"; label = "Windows installer package (MSI)"; exts = ["msi", "msp", "mst", "msm"]; }
  else if (has(/^__properties_version1\.0$/)) { kind = "msg"; label = "Outlook message (MSG)"; exts = ["msg", "oft"]; }
  else if (has(/^EncryptedPackage$/)) { kind = "enc"; label = "Password-protected Office document"; exts = ["docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "doc", "xls", "ppt"]; }
  else if (has(/^VisioDocument$/)) { kind = "vsd"; label = "Visio drawing"; exts = ["vsd", "vss", "vst"]; }
  else if (has(/^Contents$/) && has(/^\u0005SummaryInformation$/) && c.ext === "pub") { label = "Publisher document"; exts = ["pub"]; }
  c.setType(kind, label, exts, kind === "msi" ? "exe" : "doc");
  const rows = [];
  const si = f.find(/^\u0005SummaryInformation$/), dsi = f.find(/^\u0005DocumentSummaryInformation$/);
  let author = "", lastBy = "";
  try {
    if (si) {
      const p = propSet(f.read(si)), T2 = v => v && v.time !== null && v.time > 0 ? fmtDate(v.time) : "";
      author = p[4] || ""; lastBy = p[8] || "";
      const map = kind === "msi" ? [[2, "Title"], [3, "Subject (product)"], [4, "Author (maker)"], [5, "Keywords"], [6, "Comments"], [7, "Platform and language"], [9, "Package code"], [18, "Made with"]] : [[2, "Title"], [3, "Subject"], [4, "Author"], [5, "Keywords"], [6, "Comments"], [7, "Template"], [8, "Last saved by"], [9, "Times saved"], [18, "Program"]];
      for (const [id, name] of map) if (p[id] !== undefined && p[id] !== "") rows.push([name, String(p[id]).slice(0, 500)]);
      if (T2(p[12])) rows.push(["Created", T2(p[12])]); if (T2(p[13])) rows.push(["Last saved", T2(p[13])]); if (T2(p[11])) rows.push(["Last printed", T2(p[11])]);
      if (p[10] && p[10].ticks) rows.push(["Editing time (minutes)", String(Math.round(p[10].ticks / 600000000))]);
    }
    if (dsi) { const p = propSet(f.read(dsi)); if (p[15]) rows.push(["Company", p[15]]); if (p[14]) rows.push(["Manager", p[14]]); }
  } catch (e) { c.note("The document details are damaged (" + e.message + ")."); }
  c.section("Document details", rows.length ? rows : [["Details", "none stored"]]);
  const M64 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";
  const msiName = s => { let o = ""; for (const ch of s) { let x = ch.charCodeAt(0); if (x >= 0x3800 && x < 0x4800) { x -= 0x3800; o += M64[x & 63] + M64[(x >> 6) & 63]; } else if (x >= 0x4800 && x < 0x4840) o += M64[x - 0x4800]; else if (x === 0x4840) o += "!"; else o += ch; } return o; };
  const shown = e => kind === "msi" ? msiName(e.path) : e.path;
  c.table("Streams inside (" + streams.length + ")", ["Name", "Size"], f.entries.slice(0, 400).map(e => [clean(shown(e)) + (e.type === 1 ? "/" : ""), e.type === 1 ? "folder" : num(e.size)]), f.entries.length > 400 ? "Showing the first 400." : null);
  const ds = f.find(/^\x05DigitalSignature$/);
  if (ds) { try { const b = f.read(ds, 1048576), p = FD.asn.pkcs7(b, 0, b.length), sg = p.signers.find(x => !x.missing); c.section("Digital signature", [["Signed by", sg ? sg.subject.text : "a signature is present but its signer could not be identified"], ["Signer's certificate issued by", sg ? sg.issuer.text : ""], ["Certificates in the file", p.certs.map(x => x.subject.short).join("  |  ")]], "Not verified. This page reads the name out of the signature; it does not check that the signature matches the file or that the certificate is trusted."); } catch (e) { c.section("Digital signature", [["Signature", "present but could not be read"]]); } }
  const vba = has(/(^|\/)(_VBA_PROJECT_CUR|Macros|VBA)\/(VBA\/)?(dir|_VBA_PROJECT)$/i) || has(/(^|\/)VBA\/dir$/i);
  if (vba) c.flag("med", "macros", "Contains macros (VBA code)", "Macros are programs inside the document. They are the most common way an Office file infects a computer. Office blocks them in files from the internet unless you allow them.");
  if (kind === "enc") c.flag("med", "office-encrypted", "Password-protected Office document", "The real document is encrypted inside, so nothing in it could be checked. Attackers use a password, sent in the same message, to get past mail scanners.");
  if (has(/Equation Native$/i)) c.flag("med", "equation", "Contains an Equation Editor object", "The old Equation Editor has a well-known security hole (CVE-2017-11882) that is still used in attacks on unpatched Office.");
  if (has(/\u0001Ole10Native$/i) || has(/^ObjectPool\//i)) c.flag("info", "embedded-objects", "Has embedded objects", "Other files are placed inside this document and open with a double-click.");
  if (kind === "xls") { const wb = f.find(/^(Workbook|Book)$/i); if (wb) { const b = f.read(wb, 8388608), r = new Rd(b); try { for (let o = 0, g = 0; o + 4 <= b.length && g < 200000; g++) { const id = r.u16(o), len = r.u16(o + 2); if (id === 0x85 && len >= 6 && (b[o + 4 + 5] === 1)) { c.flag("med", "xlm", "Contains an Excel 4.0 macro sheet", "A very old kind of macro that still runs, and that many scanners miss."); break; } if (id === 0x0a) break; o += 4 + len; } } catch (e) { /* record list ended */ } } }
  if (kind === "msi") c.flag("info", "runs-code", "An installer", "Opening it starts an installation that can run programs with high rights.");
  c.kv.office = { author, lastBy, macros: vba };
};

P.rtf = function (c) {
  const t = latin1Big(c.u8), cnt = re => (t.match(re) || []).length;
  const obj = cnt(/\\object\b/g), data = cnt(/\\objdata\b/g), upd = cnt(/\\objupdate\b/g), link = cnt(/\\objautlink\b|\\objlink\b/g), dde = cnt(/\\ddeauto\b|DDEAUTO/g), ole = /d0cf11e0a1b11ae1/i.test(t.replace(/[\s{}]/g, "").slice(0, 50000000)), tmpl = /\{\\\*\\template\s+([^}]*)\}/.exec(t);
  const info = /\{\\info([\s\S]{0,4000})/.exec(t), g = k => { const m = new RegExp("\\{\\\\" + k + "\\s+([^{}]*)\\}").exec(info ? info[1] : ""); return m ? clean(m[1].trim()).slice(0, 300) : ""; };
  c.section("Document", [["Author", g("author")], ["Last saved by", g("operator")], ["Title", g("title")], ["Company", g("company")], ["Embedded objects", String(obj)], ["Object data blocks", String(data)]].filter(r => r[1] && r[1] !== "0"));
  if (data) c.flag(upd || ole ? "high" : "med", "rtf-object", "Carries " + data + " embedded object" + (data === 1 ? "" : "s") + (upd ? ", set to load without a click" : ""), "RTF files can hold OLE objects. With the auto-update switch they load without a click, which is how most RTF exploits (for example for the Equation Editor) are delivered.");
  if (link) c.flag("med", "rtf-link", "Links to an outside object", "Fetched from a server or file when the document opens.");
  if (dde) c.flag("high", "dde", "Uses DDE to run a command", "A DDE field can start a program when the document opens.");
  if (tmpl && /https?:|\\\\\\\\/i.test(tmpl[1])) c.flag("high", "remote-template", "Loads a template from outside: " + clean(tmpl[1]).slice(0, 200), "The template is fetched when the document opens and can carry macros.");
  let depth = 0, e = -1; for (let i = 0; i < t.length; i++) { const ch = t.charCodeAt(i); if (ch === 92) { i++; continue; } if (ch === 123) depth++; else if (ch === 125 && --depth === 0) { e = i + 1; break; } }
  if (e > 0) { while (e < c.u8.length && (c.u8[e] === 10 || c.u8[e] === 13 || c.u8[e] === 0 || c.u8[e] === 32)) e++; c.setEnd(e, "after the closing bracket"); }
};

/* ---------- other archives ---------- */
P.rar4 = function (c) {
  const u8 = c.u8, rd = new Rd(u8), list = []; let o = 7, encHead = false, n = 0, end = 0, solid = false;
  while (o + 7 <= u8.length && n++ < 100000) {
    const type = u8[o + 2], flags = rd.u16(o + 3), hs = rd.u16(o + 5);
    if (hs < 7) break;
    let add = (flags & 0x8000) && type !== 0x74 && type !== 0x7a ? rd.u32(o + 7) : 0;
    if (type === 0x73) { encHead = !!(flags & 0x80); solid = !!(flags & 8); if (encHead) { end = u8.length; break; } }
    else if (type === 0x74 || type === 0x7a) {
      let ps = rd.u32(o + 7), us = rd.u32(o + 11); const nl = rd.u16(o + 26); let p = o + 32;
      if (flags & 0x100) { ps += rd.u32(p) * 4294967296; us += rd.u32(p + 4) * 4294967296; p += 8; }
      if (type === 0x74) { const raw = rd.bytes(p, Math.min(nl, 2048)), z = raw.indexOf(0); list.push({ name: (flags & 0x200) && z >= 0 ? utf8(raw.subarray(0, z)) : utf8(raw), usize: us, csize: ps, enc: !!(flags & 4), dir: (flags & 0xe0) === 0xe0 }); }
      add = ps;
    } else if (type === 0x7b) { end = o + hs; break; }
    else if (type < 0x72 || type > 0x7b) break;
    o += hs + add; end = Math.min(o, u8.length);
  }
  rarReport(c, list, encHead, end, solid);
};
P.rar5 = function (c) {
  const u8 = c.u8, rd = new Rd(u8), list = []; let o = 8, encHead = false, n = 0, end = 0;
  const vint = p => { let v = 0, m = 1; for (let i = 0; i < 10; i++) { const b = rd.u8(p.o++); v += (b & 0x7f) * m; m *= 128; if (!(b & 0x80)) break; } return v; };
  while (o + 7 <= u8.length && n++ < 100000) {
    const p = { o: o + 4 }, hs = vint(p), hstart = p.o, type = vint(p), flags = vint(p);
    const extra = (flags & 1) ? vint(p) : 0, data = (flags & 2) ? vint(p) : 0, hend = hstart + hs;
    if (hs < 1 || hend > u8.length) break;
    if (type === 4) { encHead = true; end = u8.length; break; }
    if (type === 2) {
      const ff = vint(p), us = vint(p); vint(p); if (ff & 2) p.o += 4; if (ff & 4) p.o += 4; vint(p); vint(p);
      const nl = vint(p), name = utf8(rd.bytes(p.o, Math.min(nl, 4096))); let enc = false;
      for (let x = hend - extra, g = 0; extra && x < hend && g < 32; g++) { const q = { o: x }, sz = vint(q), body = q.o, t = vint(q); if (t === 1) enc = true; if (sz < 1) break; x = body + sz; }
      list.push({ name, usize: us, csize: data, enc, dir: !!(ff & 1) });
    }
    o = hend + data; end = Math.min(o, u8.length);
    if (type === 5) break;
  }
  rarReport(c, list, encHead, end, false);
};
function rarReport(c, list, encHead, end, solid) {
  const files = list.filter(e => !e.dir), encN = files.filter(e => e.enc).length;
  if (encHead) { c.section("Archive", [["Contents", "hidden: the file names are encrypted as well as the files"]]); c.flag("med", "archive-password", "Password-protected archive with hidden file names", "Nothing inside can be seen or scanned without the password."); return; }
  c.section("Archive", [["Files inside", num(files.length)], ["Size when unpacked", fmtSize(files.reduce((a, e) => a + e.usize, 0))], ["Password-protected", encN ? (encN === files.length ? "yes, all files" : encN + " of " + files.length + " files") : "no"]]);
  c.table("Contents (not extracted)", ["Name", "Size", "Packed", "Notes"], list.slice(0, 2000).map(e => [clean(e.name), e.dir ? "folder" : num(e.usize), e.dir ? "" : num(e.csize), e.enc ? "password" : ""]));
  archiveFlags(c, list, encN, files.length, false);
  if (end) c.setEnd(end, "after the archive's last block");
}
P["7z"] = function (c) {
  const u8 = c.u8, rd = new Rd(u8), no = rd.u64(12), ns = rd.u64(20), hs = 32 + no, end = hs + ns;
  const rows = [["Format version", u8[6] + "." + u8[7]]];
  if (end > u8.length) { c.section("Archive", rows.concat([["Contents", "the archive is cut off: its contents list lies past the end of the file"]])); c.flag("info", "zip-damaged", "Archive is cut off", "It may be one part of a split archive, or an incomplete download."); return; }
  const head = u8.subarray(hs, end), aes = find(head, [0x06, 0xf1, 0x07, 0x01]) >= 0;
  if (head[0] === 0x17) { rows.push(["Contents", aes ? "hidden: the file names are encrypted as well as the files" : "the list of names is compressed inside the archive and cannot be read without unpacking"]); if (aes) c.flag("med", "archive-password", "Password-protected archive with hidden file names", "Nothing inside can be seen or scanned without the password."); }
  else if (head[0] === 0x01) {
    const names = []; const p = find(head, [0x11]);   /* the names block: UTF-16 text, zero-ended */
    if (p >= 0) { const r = new Rd(head); for (let o = p + 1; o + 1 < head.length && names.length < 2000; o++) { const s = r.wstr(o, 400); if (s.length >= 3 && /^[\x20-\x7e -￿]+$/.test(s) && /[.\\/]/.test(s)) { names.push(s); o += s.length * 2 + 1; } } }
    rows.push(["Contents", names.length ? num(names.length) + " names found" : "could not be listed"]);
    if (names.length) { c.table("Contents (names only, not extracted)", ["Name"], names.map(n => [clean(n)])); archiveFlags(c, names.map(n => ({ name: n, usize: 0, csize: 0, enc: aes, dir: false })), aes ? names.length : 0, names.length, false); }
    else if (aes) c.flag("med", "archive-password", "Password-protected archive", "Mail and download scanners cannot look inside.");
  }
  c.section("Archive", rows, "7-Zip archives normally compress their own list of contents, so this page can say little about what is inside.");
  c.setEnd(end, "after the archive's contents list");
};
P.gzip = function (c) {
  const u8 = c.u8, rd = new Rd(u8), fl = u8[3], mt = rd.u32(4), rows = [["Method", u8[2] === 8 ? "deflate" : "method " + u8[2]]];
  let o = 10; if (fl & 4) o += 2 + rd.u16(o);
  if (fl & 8) { const nm = rd.cstr(o, 1024); rows.push(["Original file name", clean(nm)]); o += nm.length + 1; const e = (/\.([^.]+)$/.exec(nm) || [])[1]; if (e && FD.RUNS.includes(e.toLowerCase())) c.flag("info", "archive-runs", "Holds a file that runs when opened: " + clean(nm), "The compressed file inside is a program, script or shortcut."); }
  if (fl & 16) rows.push(["Comment", clean(rd.cstr(o, 1024))]);
  if (mt) rows.push(["Time of the original file", fmtDate(mt * 1000)]);
  rows.push(["Made on", { 0: "Windows (FAT)", 3: "Unix / Linux", 7: "macOS", 10: "Windows (NTFS)", 11: "Windows (NTFS)", 255: "unknown" }[u8[9]] || "system " + u8[9]]);
  if (u8.length >= 18) rows.push(["Size when unpacked", num(rd.u32(u8.length - 4)) + " bytes (as written in the file; wraps around above 4 GB)"]);
  c.section("Compressed file", rows);
};
P.tar = function (c) {
  const u8 = c.u8, rd = new Rd(u8), list = []; let o = 0, n = 0;
  const oct = (p, l) => parseInt(latin1(u8.subarray(p, p + l)).replace(/\0.*$/, "").trim() || "0", 8) || 0;
  while (o + 512 <= u8.length && n++ < 100000) {
    if (u8[o] === 0) { if (o + 1024 <= u8.length && u8[o + 512] === 0) { o += 1024; break; } o += 512; continue; }
    const pre = rd.cstr(o + 345, 155), name = (pre ? pre + "/" : "") + rd.cstr(o, 100), size = oct(o + 124, 12), tf = String.fromCharCode(u8[o + 156] || 48);
    if (tf !== "x" && tf !== "g" && tf !== "L") list.push({ name: utf8(Uint8Array.from(name, ch => ch.charCodeAt(0))), usize: size, csize: size, enc: false, dir: tf === "5", link: tf === "1" || tf === "2" ? rd.cstr(o + 157, 100) : "", time: oct(o + 136, 12) * 1000 });
    o += 512 + Math.ceil(size / 512) * 512;
  }
  const files = list.filter(e => !e.dir);
  c.section("Archive", [["Files inside", num(files.length)], ["Total size", fmtSize(files.reduce((a, e) => a + e.usize, 0))]]);
  c.table("Contents (not extracted)", ["Name", "Size", "Changed", "Notes"], list.slice(0, 2000).map(e => [clean(e.name), e.dir ? "folder" : num(e.usize), fmtDate(e.time), e.link ? "link to " + clean(e.link) : ""]));
  archiveFlags(c, list, 0, files.length, false);
  const esc = list.filter(e => e.link && (/^\//.test(e.link) || /\.\.\//.test(e.link)));
  if (esc.length) c.flag("med", "tar-link", "Contains a link that points outside the archive: " + clean(esc[0].name) + " to " + clean(esc[0].link), "Unpacking can then write through the link to a place you did not choose.");
};
P.iso = P.vhd = function (c) { c.flag(/^(iso|img|vhd|vhdx)$/.test(c.ext) ? "med" : "info", "disk-image", "A disc image", "Double-clicking it in Windows opens it like a drive. Files inside can lose the mark that says they came from the internet, so Windows shows fewer warnings; attackers mail disc images for that reason. This page does not list what is inside."); };
P.cab = function (c) { const rd = new Rd(c.u8); c.section("Archive", [["Files inside", String(rd.u16(28))], ["Size written in the header", num(rd.u32(8)) + " bytes"]], "The names inside are not listed."); if (rd.u32(8) <= c.u8.length) c.setEnd(rd.u32(8), "after the size written in the header"); };

/* ---------- Windows shortcut (.lnk) ---------- */
P.lnk = function (c) {
  const u8 = c.u8, rd = new Rd(u8), fl = rd.u32(20), show = rd.u32(60), uni = !!(fl & 0x80);
  const T2 = o => { const t = filetime(rd.u32(o), rd.u32(o + 4)); return t ? fmtDate(t) : ""; };
  let o = 76, base = "", net = "", suffix = "";
  if (fl & 1) o += 2 + rd.u16(o);
  if (fl & 2) {
    const size = rd.u32(o), hs = rd.u32(o + 4), lf = rd.u32(o + 8);
    try {
      if (lf & 1) base = hs >= 0x24 && rd.u32(o + 28) ? rd.wstr(o + rd.u32(o + 28), 520) : rd.cstr(o + rd.u32(o + 16), 520);
      if (lf & 2) { const no = o + rd.u32(o + 20); net = rd.cstr(no + rd.u32(no + 8), 520); }
      suffix = hs >= 0x24 && rd.u32(o + 32) ? rd.wstr(o + rd.u32(o + 32), 520) : rd.cstr(o + rd.u32(o + 24), 520);
    } catch (e) { /* damaged link information */ }
    o += size;
  }
  const str = []; for (let bit = 2; bit <= 6; bit++) { if (fl & (1 << bit)) { const n = rd.u16(o); o += 2; str[bit] = clean(uni ? rd.utf16(o, n) : rd.str(o, n)); o += uni ? n * 2 : n; } else str[bit] = ""; }
  let envTarget = "", machine = "", mac = "", extraEnd = o;
  for (let g = 0; o + 8 <= u8.length && g < 64; g++) {
    const size = rd.u32(o); if (size < 4) { extraEnd = o + 4; break; }
    if (o + size > u8.length) break;
    const sig = rd.u32(o + 4);
    if (sig === 0xa0000001 && size >= 788) envTarget = clean(rd.wstr(o + 268, 260) || rd.cstr(o + 8, 260));
    else if (sig === 0xa0000003 && size >= 96) { machine = clean(rd.cstr(o + 16, 16)); const d = rd.bytes(o + 32 + 16, 16); if ((d[7] >> 4) === 1) mac = hexBytes(d.subarray(10, 16), ":"); }
    o += size; extraEnd = o;
  }
  const target = clean(base ? base + suffix : net ? net + (suffix ? "\\" + suffix : "") : envTarget || str[3] || "");
  const args = str[5], rows = [["Opens", target || "(target stored only as an internal ID list)"]];
  if (args) rows.push(["With these arguments", args.length > 3000 ? args.slice(0, 3000) + " ... (" + num(args.length) + " characters)" : args]);
  if (str[4]) rows.push(["Starts in", str[4]]);
  if (str[2]) rows.push(["Description", str[2]]);
  if (str[6]) rows.push(["Icon taken from", str[6]]);
  rows.push(["Window", { 1: "normal", 3: "maximised", 7: "minimised (hidden from view)" }[show] || "mode " + show]);
  rows.push(["Target created", T2(28)], ["Target last changed", T2(44)], ["Target size", num(rd.u32(52)) + " bytes"]);
  if (machine) rows.push(["Made on the computer named", machine]);
  if (mac) rows.push(["Network card of that computer", mac]);
  c.section("Shortcut", rows.filter(r => r[1]), "A shortcut is a small file that starts something else. The times and size describe the target as it was when the shortcut was made.");
  const all = (target + " " + args).toLowerCase(), prog = (target.split(/[\\/]/).pop() || "").toLowerCase();
  const LOL = /^(cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|msiexec|conhost|forfiles|wmic|curl|scriptrunner|pcalua|ssh|explorer|msbuild|installutil|regasm|odbcconf|cmstp|hh|control|schtasks|ftp|finger)(\.exe)?$/;
  if (LOL.test(prog) && prog.replace(".exe", "") !== "explorer") c.flag("high", "lnk-interpreter", "The shortcut starts " + prog + (args ? " with a command" : ""), "A real shortcut to a document opens that document. One that starts a command interpreter or a Windows helper program is running a command instead.");
  else if (LOL.test(prog) && args) c.flag("med", "lnk-interpreter", "The shortcut starts " + prog + " with arguments", "Windows Explorer with arguments can be used to open or run something indirectly.");
  if (/https?:\/\/|\\\\[a-z0-9.-]+\\/i.test(args) || /^\\\\/.test(target)) c.flag("high", "lnk-remote", "The shortcut reaches out to another computer", "It names a web address or a network share, so opening it fetches or runs something from there.");
  if (args.length > 260 || /\s{20,}/.test(args)) c.flag("high", "lnk-long", "Unusually long or padded arguments (" + num(args.length) + " characters)", "Long runs of spaces push the real command out of sight in the Properties window.");
  if (/-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,}|frombase64string|-w(indowstyle)?\s+h(idden)?|iex\b|invoke-expression|downloadstring|downloadfile|bypass/i.test(all)) c.flag("high", "lnk-ps", "The command hides itself or downloads something", "It uses the PowerShell options for hidden windows, encoded commands or downloads.");
  if (show === 7 && (LOL.test(prog) || args)) c.flag("med", "lnk-min", "Runs minimised", "The window is kept out of view while the command runs.");
  const iconExt = (/\.([a-z0-9]+)$/i.exec(str[6]) || [])[1], tExt = (/\.([a-z0-9]+)$/i.exec(target) || [])[1];
  if (str[6] && /\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|zip)$/i.test(str[6]) && tExt && iconExt.toLowerCase() !== tExt.toLowerCase()) c.flag("med", "lnk-icon", "Wears the icon of a ." + iconExt.toLowerCase() + " file", "The icon is chosen to look like a document while the shortcut starts something else.");
  c.setEnd(Math.min(extraEnd, u8.length), "after the shortcut's last block");
  c.kv.lnk = { target, args };
};
P.url = function (c) { const t = latin1(c.u8.subarray(0, 65536)), m = /^URL\s*=\s*(.+)$/mi.exec(t), ic = /^IconFile\s*=\s*(.+)$/mi.exec(t); c.section("Internet shortcut", [["Opens", m ? clean(m[1].trim()) : ""], ["Icon taken from", ic ? clean(ic[1].trim()) : ""]].filter(r => r[1])); if (m && /^(file:|\\\\)/i.test(m[1].trim())) c.flag("high", "url-file", "Points to a file or network share, not a website", "An internet shortcut that targets a file can run it, or make Windows send your sign-in details to another computer."); if (ic && /^(\\\\|https?:)/i.test(ic[1].trim())) c.flag("med", "url-icon", "Loads its icon from another computer", "Just showing the folder makes Windows contact that computer."); };

/* ---------- saved email: headers only ---------- */
function mimeWord(s) {
  return s.replace(/=\?([^?]+)\?([bBqQ])\?([^?]*)\?=(\s+(?==\?))?/g, (x, cs, enc, data) => {
    try {
      let bytes;
      if (/b/i.test(enc)) { const bin = atob(data.replace(/[^A-Za-z0-9+/=]/g, "")); bytes = Uint8Array.from(bin, ch => ch.charCodeAt(0)); }
      else { const t = data.replace(/_/g, " ").replace(/=([0-9A-Fa-f]{2})/g, (y, h) => String.fromCharCode(parseInt(h, 16))); bytes = Uint8Array.from(t, ch => ch.charCodeAt(0) & 255); }
      try { return new TextDecoder(cs.toLowerCase()).decode(bytes); } catch (e) { return utf8(bytes); }
    } catch (e) { return x; }
  });
}
P.eml = function (c) {
  const t = latin1(c.u8.subarray(0, Math.min(c.u8.length, 1048576))).replace(/^﻿|^ï»¿/, "");
  const head = t.split(/\r?\n\r?\n/)[0].replace(/\r?\n[ \t]+/g, " "), h = {};
  for (const line of head.split(/\r?\n/)) { const m = /^([A-Za-z0-9-]+):\s?(.*)$/.exec(line); if (m) (h[m[1].toLowerCase()] = h[m[1].toLowerCase()] || []).push(m[2]); }
  const g = k => h[k] ? clean(mimeWord(utf8(Uint8Array.from(h[k][0], ch => ch.charCodeAt(0) & 255)))).slice(0, 600) : "";
  const rows = [["From", g("from")], ["To", g("to")], ["Cc", g("cc")], ["Subject", g("subject")], ["Date", g("date")], ["Reply-To", g("reply-to")], ["Return-Path", g("return-path")], ["Message-ID", g("message-id")], ["Mail program", g("x-mailer") || g("user-agent")], ["Sent from address", g("x-originating-ip")], ["Checks on arrival", g("authentication-results")], ["Passed through", (h.received || []).length + " mail servers"]].filter(r => r[1]);
  c.section("Email headers", rows, "Headers only. The message body, links and attachments are not examined here. Everything except the newest 'Received' lines can be written by the sender.");
  const fm = /@([A-Za-z0-9.-]+)/.exec(g("from")), rm = /@([A-Za-z0-9.-]+)/.exec(g("reply-to"));
  if (fm && rm && fm[1].toLowerCase() !== rm[1].toLowerCase()) c.flag("med", "eml-replyto", "Replies go to a different domain: " + rm[1], "The answer would not go back to the address the message claims to come from.");
};

/* ---------- text, scripts, web pages ---------- */
P.text = P.script = P.html = P.xml = P.svg = P.json = P.reg = function (c) {
  const u8 = c.u8, cap = Math.min(u8.length, 16777216), enc = c.type.enc || "";
  const t = /UTF-16/.test(enc) ? new TextDecoder(/big/.test(enc) ? "utf-16be" : "utf-16le").decode(u8.subarray(0, cap)) : latin1(u8.subarray(0, cap));
  const lines = t.split(/\r\n|\n|\r/), crlf = (t.match(/\r\n/g) || []).length, lf = (t.match(/\n/g) || []).length - crlf;
  const longest = lines.reduce((a, l) => Math.max(a, l.length), 0);
  c.section("Text", [["Encoding", enc || "?"], ["Lines", num(lines.length) + (cap < u8.length ? " in the first 16 MB" : "")], ["Line endings", crlf && lf ? "mixed Windows and Unix" : crlf ? "Windows (CR LF)" : lf ? "Unix (LF)" : "none"], ["Longest line", num(longest) + " characters"]]);
  const ext = c.ext, low = t.toLowerCase();
  const isScript = c.type.id === "script" || /^(ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|sh|py|pl|rb|php|sct|reg)$/.test(ext);
  const b64 = (t.match(/[A-Za-z0-9+/]{400,}={0,2}/g) || []), hits = [];
  const pat = [[/-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{40,}/i, "an encoded PowerShell command"], [/frombase64string|atob\s*\(|base64\s+(-d|--decode)|certutil\s+-decode/i, "decodes hidden (base64) data"], [/\biex\b|invoke-expression|\beval\s*\(|execute(global)?\s*\(|new\s+function\s*\(/i, "runs text as code"], [/downloadstring|downloadfile|invoke-webrequest|\biwr\b|urldownloadtofile|msxml2\.(server)?xmlhttp|winhttp\.winhttprequest|\bcurl\s[^\r\n]{0,500}?https?:|\bwget\s[^\r\n]{0,500}?https?:|bitsadmin\s+\/transfer|start-bitstransfer/i, "downloads from the internet"], [/wscript\.shell|shell\.application|createobject\s*\(|new\s+activexobject|start-process|\.run\s*\(|subprocess\.|os\.system\s*\(|child_process/i, "starts other programs"], [/-w(indowstyle)?\s+h(idden)?|-nop(rofile)?\b|-ep\s+bypass|executionpolicy\s+bypass|set-mppreference|add-mppreference|amsiutils|disableantispyware/i, "hides itself or switches off protection"], [/currentversion\\run|schtasks\s+\/create|register-scheduledtask|startup\\|crontab|\/etc\/rc\.local|launchagents/i, "makes itself start with the computer"], [/chr\(\d+\)\s*[&+]\s*chr\(\d+\)|string\.fromcharcode\(\d+(,\s*\d+){8,}|\[char\]\d+\s*\+\s*\[char\]\d+|\^[a-z]\^[a-z]\^[a-z]/i, "builds its commands letter by letter"]];
  for (const [re, what] of pat) if (re.test(t)) hits.push(what);
  if (isScript) c.flag("info", "runs-code", "A script: it runs when opened", "Scripts are programs in text form. Read what it does before running it.");
  if (hits.length && (isScript || c.type.id === "html" || c.type.id === "xml" || c.type.id === "svg" || hits.length >= 2)) c.flag(hits.length >= 3 || /encoded PowerShell|switches off/.test(hits.join()) ? "high" : "med", "script-patterns", "Script patterns: " + hits.join("; "), "Each of these has honest uses. Together they are what a downloader or dropper script looks like.");
  if (b64.length && (isScript || c.type.id === "html" || c.type.id === "svg")) c.flag("info", "blob", b64.length + " long block" + (b64.length === 1 ? "" : "s") + " of encoded data (longest " + num(b64.reduce((a, s) => Math.max(a, s.length), 0)) + " characters)", "Encoded blocks can hold a hidden file or command. Pictures embedded in web pages look the same.");
  if (longest > 20000 && isScript) c.flag("info", "long-line", "One line is " + num(longest) + " characters long", "Scrambled or machine-packed code is usually a single very long line.");
  if (c.type.id === "html" || c.type.id === "svg") {
    const scripts = (low.match(/<script\b/g) || []).length, forms = [...t.matchAll(/<form\b[^<>]{0,2000}?\baction\s*=\s*["']?([^"'\s<>]{1,2000})/gi)].map(m => clean(m[1]));
    const rows = [["Script blocks", String(scripts)], ["Forms", String((low.match(/<form\b/g) || []).length)], ["Frames", String((low.match(/<iframe\b/g) || []).length)]];
    if (forms.length) rows.push(["Forms send data to", forms.slice(0, 10).join("\n")]);
    c.section(c.type.id === "svg" ? "Picture as code" : "Web page", rows);
    if (c.type.id === "svg" && (scripts || /\bon(load|click|error|mouseover)\s*=/.test(low) || /<foreignobject/.test(low))) c.flag("med", "svg-script", "A picture file that contains code", "SVG pictures can carry scripts and whole web pages. Opened in a browser they can show a fake sign-in page or redirect you.");
    if (forms.some(f => /^https?:/i.test(f)) && /type\s*=\s*["']?password/i.test(t)) c.flag("high", "html-phish", "Asks for a password and sends it to " + forms.find(f => /^https?:/i.test(f)).slice(0, 120), "A saved web page with a password box that posts to an outside server is the standard form of an emailed phishing page.");
    else if (/type\s*=\s*["']?password/i.test(t) && c.type.id === "html") c.flag("med", "html-password", "A local web page with a password box", "Real sign-in pages live on the company's website, not in a file sent to you.");
    if (/mssaveoropenblob|new\s+blob\s*\(|createobjecturl/i.test(t) && (b64.length || /atob\s*\(/i.test(t))) c.flag("high", "html-smuggling", "Builds a file inside the page and offers it for download", "Known as HTML smuggling: the file is hidden in the page as encoded text, so scanners on the way see only a web page.");
    if (/<meta[^<>]{1,500}?http-equiv\s*=\s*["']?refresh[^<>]{1,500}?url\s*=/i.test(t) || /(window\.|document\.)?location(\.href|\.replace)?\s*[=(]\s*["']https?:/i.test(t)) c.flag("info", "html-redirect", "Sends the browser on to another address", "The page redirects by itself.");
    if (/<hta:application/i.test(t) || ext === "hta") c.flag("high", "hta", "An HTML application (HTA)", "It looks like a web page but runs with the full rights of a program, outside the browser.");
  }
};

P.mz = function (c) { c.note("An old DOS-style program without a Windows header. Only the general checks apply."); };
if (typeof module !== "undefined" && module.exports) module.exports = FD;
})(typeof globalThis !== "undefined" ? globalThis : this);
