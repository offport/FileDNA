/* File DNA page logic: choosing files, showing the result, saving reports.
   Everything that comes from a file is put on the page with textContent, never as markup. */
(() => {
  "use strict";
  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined && text !== null) e.textContent = text; return e; };
  const num = (n) => n.toLocaleString("en-US");
  const { fmtSize, clean } = FD.util;
  let busy = false, cancel = false, current = null, shown = [], thumbUrl = null;
  const pair = { a: null, b: null };

  function say(node, kind, text) { node.className = "note " + kind; node.textContent = text; node.hidden = !text; }
  function download(text, name, type) {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 120000);
  }
  async function copy(text, btn) {
    let ok = false;
    try { await navigator.clipboard.writeText(text); ok = true; }
    catch (e) { const t = document.createElement("textarea"); t.value = text; document.body.appendChild(t); t.select(); try { ok = document.execCommand("copy"); } catch (e2) { ok = false; } t.remove(); }
    if (btn) { const old = btn.textContent; btn.textContent = ok ? "Copied" : "Not copied"; setTimeout(() => { btn.textContent = old; }, 1400); }
  }
  const safeName = (s) => (String(s || "file").replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^[._]+/, "").slice(0, 80) || "file");
  const source = (file) => ({ name: file.name, size: file.size, mime: file.type, modified: file.lastModified, read: async (o, n) => new Uint8Array(await file.slice(o, o + n).arrayBuffer()) });

  /* ── theme switch and tabs ─────────────────────────────────────── */
  try { if (localStorage.getItem("filedna-mode") === "light") document.documentElement.dataset.mode = "light"; } catch (e) {}
  $("mode").addEventListener("click", () => {
    const light = document.documentElement.dataset.mode !== "light";
    if (light) document.documentElement.dataset.mode = "light"; else delete document.documentElement.dataset.mode;
    try { localStorage.setItem("filedna-mode", light ? "light" : "dark"); } catch (e) {}
  });
  function showTab(which) {
    if (busy) return;
    for (const t of ["one", "two"]) { $("tab-" + t).setAttribute("aria-selected", String(t === which)); $("pane-" + t).hidden = t !== which; }
  }
  $("tab-one").addEventListener("click", () => showTab("one"));
  $("tab-two").addEventListener("click", () => showTab("two"));

  /* ── choosing a file ───────────────────────────────────────────── */
  function wireDrop(zone, input, pick, onFile) {
    pick.addEventListener("click", () => input.click());
    input.addEventListener("change", () => { if (input.files[0]) onFile(input.files[0]); input.value = ""; });
    zone.addEventListener("dragover", (e) => { e.preventDefault(); zone.classList.add("over"); });
    zone.addEventListener("dragleave", () => zone.classList.remove("over"));
    zone.addEventListener("drop", (e) => {
      e.preventDefault(); zone.classList.remove("over");
      const dt = e.dataTransfer, f = dt.files && dt.files[0];
      const item = dt.items && dt.items[0], entry = item && item.webkitGetAsEntry ? item.webkitGetAsEntry() : null;
      if (entry && entry.isDirectory) return onFile(null, "That is a folder. File DNA looks at one file at a time.");
      if (f) onFile(f, dt.files.length > 1 ? "Several files were dropped. Only the first one is shown: " + f.name.replace(/[\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "\ufffd") : "");
    });
  }
  window.addEventListener("dragover", (e) => e.preventDefault());
  window.addEventListener("drop", (e) => e.preventDefault());

  async function run(file, fill, status, wrap) {
    wrap.hidden = false; fill.style.width = "0";
    const t0 = performance.now();
    try {
      return await FD.analyze(source(file), {
        cancelled: () => cancel,
        onProgress: (p, label) => { fill.style.width = Math.round(p * 100) + "%"; status.textContent = label + " · " + Math.round(p * 100) + "% of " + fmtSize(file.size).split(" (")[0]; },
      });
    } finally { wrap.hidden = true; status.textContent = ""; void t0; }
  }

  async function inspect(file, warn) {
    if (busy) return;
    if (!file) return say($("one-msg"), "warn", warn || "");
    busy = true; cancel = false;
    $("result").hidden = true; say($("one-msg"), "", ""); $("one-name").textContent = "";
    try {
      const a = await run(file, $("one-fill"), $("one-status"), $("one-progress"));
      current = a; render(a);
      $("one-name").textContent = clean(file.name);
      if (warn) say($("one-msg"), "warn", warn);
    } catch (e) {
      if (e && e.message === "cancelled") say($("one-msg"), "", "Cancelled.");
      else if (e && (e.name === "NotReadableError" || e.name === "NotFoundError")) say($("one-msg"), "err", "The browser could not read this file. It may have been moved, be open in another program, or be blocked by your antivirus.");
      else say($("one-msg"), "err", "The file could not be analysed: " + (e && e.message ? e.message : e) + (file.size > 1073741824 ? " Very large files can exceed what the browser allows." : ""));
    } finally { busy = false; }
  }
  wireDrop($("one-drop"), $("one-file"), $("one-pick"), inspect);
  $("one-cancel").addEventListener("click", () => { cancel = true; });
  function example(key) {
    const ex = EXAMPLES[key], bin = atob(ex.data), u8 = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
    inspect(new File([u8], ex.name, { type: ex.type, lastModified: Date.UTC(2026, 0, 15, 10, 30) }));
  }
  $("ex-photo").addEventListener("click", () => example("photo"));
  $("ex-lnk").addEventListener("click", () => example("lnk"));

  /* ── showing the result ────────────────────────────────────────── */
  function kv(dl, rows) { dl.textContent = ""; for (const [k, v] of rows) { dl.appendChild(el("dt", "", k)); dl.appendChild(el("dd", "", v)); } }
  function table(cols, rows, cap) {
    const wrap = el("div", "scroll"), t = el("table", "tbl"), hr = el("tr");
    cols.forEach(c => hr.appendChild(el("th", "", c))); t.appendChild(hr);
    rows.slice(0, cap || 2000).forEach(r => { const tr = el("tr"); r.forEach(c => tr.appendChild(el("td", "", c))); t.appendChild(tr); });
    wrap.appendChild(t); return wrap;
  }
  const SEV = { high: ["hot", "Serious"], med: ["warn", "Look at"], info: ["", "Worth knowing"] };

  function render(a) {
    const s = a.summary;
    $("sum").className = "sum " + (s.level === "none" ? "" : s.level);
    $("sum-head").textContent = s.headline; $("sum-text").textContent = s.text;
    const fl = $("flags"); fl.textContent = "";
    for (const f of a.flags) {
      const d = el("div", "flag " + f.sev), t = el("div", "t");
      t.appendChild(el("span", "pill " + SEV[f.sev][0], SEV[f.sev][1])); t.appendChild(el("span", "", f.title));
      d.appendChild(t); d.appendChild(el("div", "w", f.why)); fl.appendChild(d);
    }
    const nl = $("notes"); nl.textContent = ""; a.notes.forEach(n => nl.appendChild(el("li", "", n))); nl.hidden = !a.notes.length;

    const ext = a.file.ext, mism = a.flags.find(f => f.id === "ext-mismatch");
    kv($("identity"), [["Name", clean(a.file.name)], ["Size", fmtSize(a.file.size)], ["Real type", a.type.label],
      ["Ending", (ext ? "." + ext : "none") + (mism ? "  (does not match the real type)" : a.type.exts && a.type.exts.includes(ext) ? "  (matches the real type)" : "")],
      ["Type the browser reports", a.file.mime || "none"], ["Last changed", a.file.modified || "unknown"],
      ["Entropy", a.entropy.total.toFixed(3) + " of 8  (" + (a.entropy.total >= 7.5 ? "compressed or encrypted" : a.entropy.total >= 6 ? "dense, like program code or mixed data" : a.entropy.total >= 3.5 ? "ordinary, like text or documents" : "very regular or mostly empty") + ")"]]
      .concat(a.extra ? [["Extra data at the end", num(a.extra.size) + " bytes from offset " + num(a.extra.offset) + ": " + a.extra.looksLike]] : []));

    const hs = $("hashes"); hs.textContent = "";
    for (const [id, label, value] of a.hashList) {
      const r = el("div", "hash"); r.dataset.id = id;
      r.appendChild(el("span", "l", label)); r.appendChild(el("span", "v", value));
      if (!/^not /.test(value)) { const b = el("button", "btn btn-sm", "Copy"); b.type = "button"; b.addEventListener("click", () => copy(value, b)); r.appendChild(b); }
      hs.appendChild(r);
    }
    $("verify").value = ""; verify();
    $("vt").href = "https://www.virustotal.com/gui/file/" + a.hashes.sha256;

    drawChart(a);
    const sec = $("sections"); sec.textContent = "";
    if (thumbUrl) { URL.revokeObjectURL(thumbUrl); thumbUrl = null; }
    for (const x of a.sections) {
      const d = el("div", "sec"); d.appendChild(el("h3", "", x.title));
      if (x.rows && x.rows.length) { const dl = el("dl", "kv"); kv(dl, x.rows); d.appendChild(dl); }
      if (x.table) { d.appendChild(table(x.cols, x.table)); if (x.table.length > 2000) d.appendChild(el("p", "small dim", "Showing the first 2,000 of " + num(x.table.length) + " rows. The JSON report has all of them.")); }
      if (x.thumb) {
        const img = el("img", "thumb"); thumbUrl = URL.createObjectURL(new Blob([x.thumb], { type: "image/jpeg" }));
        img.src = thumbUrl; img.alt = "Preview picture stored inside the file"; d.appendChild(img);
        if (x.thumbNote) d.appendChild(el("p", "small dim", x.thumbNote));
      }
      if (x.note) d.appendChild(el("p", "small dim", x.note));
      sec.appendChild(d);
    }

    const ind = $("indicators"), I = a.indicators; ind.textContent = "";
    const names = { urls: "Web addresses", ips: "Possible IP addresses", domains: "Possible domain names", emails: "Email addresses", paths: "File paths", registry: "Registry keys" };
    let any = false;
    for (const k of Object.keys(names)) {
      if (!I[k] || !I[k].length) continue; any = true;
      const box = el("div", "stack"); box.style.gap = "6px";
      const head = el("div", "rowx"); head.appendChild(el("span", "small", names[k] + " (" + num(I[k].length) + ")"));
      const b = el("button", "btn btn-sm", "Copy"); b.type = "button"; b.addEventListener("click", () => copy(I[k].join("\n"), b)); head.appendChild(b);
      const list = el("div", "strs", I[k].slice(0, 500).join("\n")); list.style.maxHeight = "160px"; list.tabIndex = 0;
      box.appendChild(head); box.appendChild(list); ind.appendChild(box);
    }
    $("ind-sec").hidden = !any;
    if (any) ind.appendChild(el("p", "small dim", "Picked out of the strings by pattern. Expect some false matches, especially among domain names and IP addresses in program files. These are not clickable on purpose."));

    $("str-q").value = ""; $("str-kind").value = ""; drawStrings();
    $("str-head").textContent = "Strings (" + num(a.strings.ascii + a.strings.wide) + ")";
    $("hex").textContent = FD.hexDump(a.hex.head, 0) + (a.hex.tail ? "\n   ...\n" + FD.hexDump(a.hex.tail, a.hex.tailAt) : "");
    $("result").hidden = false;
  }

  function drawChart(a) {
    const b = a.entropy.blocks, n = b.length, W = 800, H = 120, NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(NS, "svg"); svg.setAttribute("viewBox", "0 0 " + W + " " + H); svg.setAttribute("preserveAspectRatio", "none");
    svg.setAttribute("role", "img"); svg.setAttribute("aria-label", "Entropy along the file, from its start on the left to its end on the right");
    const mk = (tag, at) => { const e = document.createElementNS(NS, tag); for (const k in at) e.setAttribute(k, at[k]); svg.appendChild(e); return e; };
    for (const v of [2, 4, 6]) mk("path", { d: "M0 " + (H - v / 8 * H) + "H" + W, stroke: "var(--line)", "stroke-width": "1", fill: "none", "vector-effect": "non-scaling-stroke" });
    const w = W / Math.max(1, n);
    for (let i = 0; i < n; i++) { const h = Math.max(1, b[i] / 8 * H); mk("rect", { x: (i * w).toFixed(2), y: (H - h).toFixed(2), width: Math.max(0.5, w - (n > 200 ? 0 : 0.6)).toFixed(2), height: h.toFixed(2), fill: b[i] >= 7.2 ? "var(--red)" : "var(--ink)", opacity: b[i] >= 7.2 ? "1" : ".75" }); }
    $("chart").textContent = ""; $("chart").appendChild(svg);
    const hot = b.filter(v => v >= 7.2).length;
    $("chart-text").textContent = "Each bar is " + fmtSize(a.entropy.blockSize).split(" (")[0] + " of the file, start on the left, end on the right. Height is entropy from 0 to 8; the lines mark 2, 4 and 6. "
      + (hot ? hot + " of " + n + " blocks are above 7.2 (red): compressed or encrypted content." : "No block is above 7.2, so nothing looks compressed or encrypted.");
  }

  function drawStrings() {
    if (!current) return;
    const q = $("str-q").value.toLowerCase(), kind = $("str-kind").value, list = current.strings.list;
    shown = list.filter(s => (!kind || s.k === kind) && (!q || s.s.toLowerCase().includes(q)));
    const box = $("strings"); box.textContent = "";
    const frag = document.createDocumentFragment();
    for (const s of shown.slice(0, 600)) {
      const line = el("div"); line.appendChild(el("i", "", s.o.toString(16).padStart(8, "0") + (s.k === "u" ? " w" : "  "))); line.appendChild(document.createTextNode(s.s + (s.n > s.s.length ? " ... (" + num(s.n) + " characters)" : "")));
      frag.appendChild(line);
    }
    if (!shown.length) frag.appendChild(el("div", "dim", list.length ? "Nothing matches." : "No strings of " + current.strings.min + " or more characters."));
    box.appendChild(frag);
    $("str-text").textContent = "Showing " + num(Math.min(600, shown.length)) + " of " + num(shown.length) + (q || kind ? " matching" : "") + " strings of " + current.strings.min + " or more characters. The number on the left is the position in the file; w marks 16-bit text."
      + (current.strings.capped ? " The file has more strings than the page keeps (" + num(current.strings.ascii + current.strings.wide) + " in all); later ones are kept only when they look like an address, a path or a registry key." : "");
  }
  $("str-q").addEventListener("input", drawStrings);
  $("str-kind").addEventListener("change", drawStrings);
  $("str-copy").addEventListener("click", () => copy(shown.map(s => s.s).join("\n"), $("str-copy")));

  function verify() {
    const raw = $("verify").value.trim(), out = $("verify-out");
    document.querySelectorAll("#hashes .hash").forEach(r => r.classList.remove("hit"));
    if (!raw || !current) { out.hidden = true; return; }
    const want = raw.replace(/^(md5|sha-?1|sha-?256|sha-?512|sha3(-256)?|blake3|crc32|imphash)\s*[:=]\s*/i, "").replace(/\s+/g, "");
    const hit = current.hashList.find(h => h[2].toLowerCase() === want.toLowerCase() || (/ssdeep|tlsh/.test(h[0]) && h[2] === want));
    out.hidden = false;
    if (hit) { out.className = "pill ok"; out.textContent = "Match: " + hit[1]; const row = document.querySelector('#hashes .hash[data-id="' + hit[0] + '"]'); if (row) row.classList.add("hit"); }
    else if (!/^[0-9a-fA-F]+$/.test(want) && !/^\d+:/.test(want) && !/^T1/.test(want)) { out.className = "pill warn"; out.textContent = "Not a hash"; }
    else { out.className = "pill hot"; out.textContent = ({ 8: "CRC32", 32: "MD5", 40: "SHA-1", 64: "SHA-256, SHA3-256 or BLAKE3", 128: "SHA-512" }[want.length] ? "No match" : "No match (unusual length: " + want.length + ")"); }
  }
  $("verify").addEventListener("input", verify);

  $("save-md").addEventListener("click", () => current && download(FD.report.markdown(current), "filedna-" + safeName(current.file.name) + ".md", "text/markdown"));
  $("save-json").addEventListener("click", () => current && download(FD.report.json(current), "filedna-" + safeName(current.file.name) + ".json", "application/json"));
  $("copy-md").addEventListener("click", () => current && copy(FD.report.markdown(current), $("copy-md")));
  $("print").addEventListener("click", () => window.print());

  /* ── two files side by side ────────────────────────────────────── */
  async function load(side, file, warn) {
    if (busy) return;
    if (!file) return say($("two-msg"), "warn", warn || "");
    busy = true; cancel = false; say($("two-msg"), "", ""); $("two-result").hidden = true;
    try {
      pair[side] = await run(file, $("two-fill"), $("two-status"), $("two-progress"));
      $(side + "-name").textContent = clean(file.name) + " · " + fmtSize(file.size).split(" (")[0];
      if (pair.a && pair.b) renderPair(); else say($("two-msg"), "", "Now choose file " + (pair.a ? "B" : "A") + ".");
    } catch (e) { say($("two-msg"), "err", "The file could not be analysed: " + (e && e.message ? e.message : e)); }
    finally { busy = false; }
  }
  wireDrop($("a-drop"), $("a-file"), $("a-pick"), (f, w) => load("a", f, w));
  wireDrop($("b-drop"), $("b-file"), $("b-pick"), (f, w) => load("b", f, w));
  function renderPair() {
    const r = FD.compare(pair.a, pair.b);
    $("two-sum").className = "sum " + (r.identical ? "" : "med");
    $("two-head").textContent = r.identical ? "Identical" : "Different"; $("two-text").textContent = r.verdict;
    const rows = [];
    if (!r.identical) {
      rows.push(["ssdeep similarity", r.ssdeep === null ? "not available" : r.ssdeep + " of 100  (0 = nothing in common, 100 = the same)"]);
      rows.push(["TLSH distance", r.tlsh === null ? "not available" : r.tlsh + "  (0 = the same, under 50 = very similar, over 150 = unrelated)"]);
      if (r.bytes) rows.push(["Byte by byte", r.bytes.differing ? num(r.bytes.differing) + " of the first " + num(r.bytes.compared) + " bytes differ, starting at offset " + num(r.bytes.first) : "the first " + num(r.bytes.compared) + " bytes are the same" + (r.bytes.sizeDiff ? "; one file is " + num(r.bytes.sizeDiff) + " bytes longer" : "")]);
      rows.push(["Strings", num(r.strings.shared) + " shared, " + num(r.strings.a - r.strings.shared) + " only in A, " + num(r.strings.b - r.strings.shared) + " only in B"]);
    }
    kv($("two-kv"), rows);
    const t = $("two-table"); t.textContent = "";
    const hr = el("tr"); ["", "File A", "File B"].forEach(c => hr.appendChild(el("th", "", c))); t.appendChild(hr);
    for (const x of r.rows) { const tr = el("tr", x.same ? "same" : "diff"); tr.appendChild(el("td", "k", x.label)); tr.appendChild(el("td", "", x.a)); tr.appendChild(el("td", "", x.b)); t.appendChild(tr); }
    filterPair();
    $("only-a").textContent = r.strings.onlyA.join("\n") || "none"; $("only-b").textContent = r.strings.onlyB.join("\n") || "none";
    $("only-a-head").textContent = "Strings only in A" + (r.strings.onlyA.length === 200 ? " (first 200)" : ""); $("only-b-head").textContent = "Strings only in B" + (r.strings.onlyB.length === 200 ? " (first 200)" : "");
    say($("two-msg"), "", ""); $("two-result").hidden = false;
  }
  function filterPair() { const only = $("two-diff").checked; document.querySelectorAll("#two-table tr.same").forEach(tr => { tr.hidden = only; }); }
  $("two-diff").addEventListener("change", filterPair);

  if (typeof Blob === "undefined" || !Blob.prototype.arrayBuffer) say($("fatal"), "err", "This browser is too old to read files in the page. Use a current version of Chrome, Edge, Firefox or Safari.");
  window.__fd = { get current() { return current; }, get pair() { return pair; } };     /* for the automated page test */
})();
