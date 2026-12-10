/* End-to-end test of filedna.html opened from disk (file://) in Chrome.
   Needs playwright-core and an installed Chrome:
       npm install --no-save playwright-core
       node tests/browser.js [--shots]
   --shots also writes the README screenshots into docs/. */
const assert = require("node:assert/strict");
const fs = require("node:fs"), path = require("node:path"), crypto = require("node:crypto");
const { pathToFileURL } = require("node:url");
const { chromium } = require("playwright-core");

const ROOT = path.join(__dirname, ".."), PAGE = pathToFileURL(path.join(ROOT, "filedna.html")).href;
const S = f => path.join(__dirname, "samples", f), SHOTS = process.argv.includes("--shots");
const sha = (f, alg) => crypto.createHash(alg || "sha256").update(fs.readFileSync(S(f))).digest("hex");

(async () => {
  const browser = await chromium.launch({ channel: "chrome" });
  const ctx = await browser.newContext({ viewport: { width: 1100, height: 900 }, acceptDownloads: true });
  const page = await ctx.newPage();
  const errors = [], requests = [];
  page.on("pageerror", e => errors.push("pageerror: " + e.message));
  page.on("console", m => { if (m.type() === "error") errors.push("console: " + m.text()); });
  page.on("request", r => { if (!/^(file|blob|data):/.test(r.url())) requests.push(r.url()); });
  await page.goto(PAGE);
  assert.equal(await page.title(), "File DNA");
  assert.equal(await page.locator(".brand span").innerText(), "File DNA");
  assert.equal(await page.locator("#result").isHidden(), true);
  if (SHOTS) await page.screenshot({ path: path.join(ROOT, "docs", "start-dark.png") });

  const hashOf = id => page.locator('#hashes .hash[data-id="' + id + '"] .v').innerText();
  const flagIds = () => page.evaluate(() => window.__fd.current.flags.map(f => f.id));
  const give = async (file, name) => {
    await page.locator("#one-file").setInputFiles(name ? { name, mimeType: "", buffer: fs.readFileSync(S(file)) } : S(file));
    await page.waitForFunction(n => window.__fd.current && window.__fd.current.file.name === n && !document.getElementById("result").hidden, name || file);
  };

  /* the built-in examples */
  await page.click("#ex-photo");
  await page.waitForSelector("#result:not([hidden])");
  assert.equal(await hashOf("sha256"), sha("photo-gps.jpg"));
  assert.equal(await hashOf("md5"), sha("photo-gps.jpg", "md5"));
  assert.equal(await hashOf("sha512"), sha("photo-gps.jpg", "sha512"));
  assert.equal(await hashOf("sha3"), sha("photo-gps.jpg", "sha3-256"));
  assert.ok((await flagIds()).includes("gps"));
  assert.match(await page.locator("#sections").innerText(), /Nearest city \(approximate\)\s+Paris, France/);
  assert.match(await page.locator("#flags").innerText(), /near Paris, France/);
  assert.match(await page.locator("#identity").innerText(), /JPEG image, 320 x 200/);
  await page.waitForFunction(() => { const i = document.querySelector("img.thumb"); return i && i.complete && i.naturalWidth === 80; });
  /* the page's own hashes agree with the browser's built-in ones */
  const subtle = await page.evaluate(async () => { const b = window.__fd.current.bytes, out = {}; for (const [k, a] of [["sha1", "SHA-1"], ["sha256", "SHA-256"], ["sha512", "SHA-512"]]) out[k] = Array.from(new Uint8Array(await crypto.subtle.digest(a, b)), x => x.toString(16).padStart(2, "0")).join(""); return out; });
  for (const k of Object.keys(subtle)) assert.equal(await hashOf(k), subtle[k]);
  /* check box */
  await page.fill("#verify", "SHA256: " + sha("photo-gps.jpg").toUpperCase());
  assert.equal(await page.locator("#verify-out").innerText(), "MATCH: SHA-256");
  await page.fill("#verify", "0".repeat(64)); assert.equal(await page.locator("#verify-out").innerText(), "NO MATCH");
  await page.fill("#verify", "hello there"); assert.equal(await page.locator("#verify-out").innerText(), "NOT A HASH");
  assert.equal(await page.getAttribute("#vt", "href"), "https://www.virustotal.com/gui/file/" + sha("photo-gps.jpg"));
  if (SHOTS) { await page.fill("#verify", ""); await page.click("#mode"); await page.screenshot({ path: path.join(ROOT, "docs", "photo-light.png"), fullPage: true }); await page.click("#mode"); }

  await page.click("#ex-lnk");
  await page.waitForFunction(() => window.__fd.current && window.__fd.current.type.id === "lnk");
  assert.equal(await page.locator("#sum-head").innerText(), "7 FLAGS FOUND");
  assert.match(await page.locator("#sections").innerText(), /powershell\.exe/);
  assert.match(await page.locator("#indicators").innerText(), /https:\/\/files\.example\.invalid\/a\.ps1/);
  if (SHOTS) await page.screenshot({ path: path.join(ROOT, "docs", "result-dark.png"), fullPage: true });
  /* strings filter */
  await page.fill("#str-q", "powershell"); assert.match(await page.locator("#strings").innerText(), /powershell/i);
  await page.fill("#str-q", "zzzz-not-there"); assert.match(await page.locator("#strings").innerText(), /Nothing matches/);
  await page.fill("#str-q", "");

  /* every sample through the real page */
  for (const f of fs.readdirSync(path.join(__dirname, "samples"))) {
    await give(f);
    assert.equal(await hashOf("sha256"), sha(f), f);
    assert.ok(!(await flagIds()).includes("malformed"), f);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, "sideways scroll with " + f);
  }
  await give("hello.exe");
  assert.match(await page.locator("#identity").innerText(), /Windows program \(EXE\), x86 \(32-bit\), \.NET/);
  assert.equal(await hashOf("imphash"), "f34d5f2d4577ed6d9ceec516c1f5a744");
  await give("hidden-js.pdf");                    /* needs the browser's unpacker */
  assert.ok((await flagIds()).includes("pdf-launch"));
  await give("offer-template.docx"); assert.ok((await flagIds()).includes("remote-template"));
  /* text from a file is shown as text, never as markup */
  const evil = '<img src=x onerror="window.__pwned=1"><script>window.__pwned=1</script>.txt';
  await page.locator("#one-file").setInputFiles({ name: evil, mimeType: "text/plain", buffer: Buffer.from('<img src=x onerror="window.__pwned=1"> http://x.example.org/<b>a</b> <script>window.__pwned=1</script>\n') });
  await page.waitForFunction(n => window.__fd.current && window.__fd.current.file.name === n, evil);
  assert.equal(await page.evaluate(() => window.__pwned), undefined);
  assert.equal(await page.locator("#result img:not(.thumb), #result script, #result b:not(#sum-head)").count(), 0);

  /* reports */
  const [dl] = await Promise.all([page.waitForEvent("download"), (async () => { await give("invoice-js.pdf"); await page.click("#save-md"); })()]);
  const md = fs.readFileSync(await dl.path(), "utf8");
  assert.equal(dl.suggestedFilename(), "filedna-invoice-js.pdf.md"); assert.match(md, /^# File DNA report: invoice-js\.pdf/); assert.ok(md.includes(sha("invoice-js.pdf")));
  const [dj] = await Promise.all([page.waitForEvent("download"), page.click("#save-json")]);
  const js = JSON.parse(fs.readFileSync(await dj.path(), "utf8")); assert.equal(js.hashes.sha256, sha("invoice-js.pdf")); assert.ok(js.flags.some(f => f.id === "pdf-js-auto"));

  /* a file above the in-memory limit: hashes still right, details skipped */
  await page.evaluate(() => { FD.FULL_LIMIT = 1000; });
  await give("hello.exe"); assert.equal(await hashOf("sha256"), sha("hello.exe")); assert.match(await page.locator("#notes").innerText(), /larger than/); assert.match(await hashOf("ssdeep"), /not calculated/);
  await page.evaluate(() => { FD.FULL_LIMIT = 256 * 1048576; });

  /* compare */
  await page.click("#tab-two");
  await page.locator("#a-file").setInputFiles(S("photo-clean.jpg")); await page.waitForFunction(() => window.__fd.pair.a);
  await page.locator("#b-file").setInputFiles(S("photo-with-zip.jpg")); await page.waitForSelector("#two-result:not([hidden])");
  assert.equal(await page.locator("#two-head").innerText(), "DIFFERENT"); assert.match(await page.locator("#two-kv").innerText(), /254 bytes longer/);
  await page.check("#two-diff"); assert.equal(await page.locator("#two-table tr.same:visible").count(), 0); assert.ok(await page.locator("#two-table tr.diff").count() >= 5);
  if (SHOTS) await page.screenshot({ path: path.join(ROOT, "docs", "compare-dark.png"), fullPage: true });
  await page.locator("#b-file").setInputFiles(S("photo-clean.jpg")); await page.waitForFunction(() => document.getElementById("two-head").textContent === "Identical");

  /* the page cannot reach the network, and made no request by itself */
  const blocked = await page.evaluate(() => fetch("https://example.org/").then(() => "reached", () => "blocked"));
  assert.equal(blocked, "blocked");
  assert.deepEqual(requests.filter(u => u !== "https://example.org/"), []);
  errors.splice(0, errors.length, ...errors.filter(e => !/example\.org|Content Security Policy/.test(e)));

  /* phone width, light mode */
  await page.setViewportSize({ width: 390, height: 800 });
  await page.click("#tab-one"); await page.click("#ex-lnk"); await page.waitForFunction(() => window.__fd.current && window.__fd.current.type.id === "lnk");
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), true, "sideways scroll at phone width");
  await page.click("#mode"); assert.equal(await page.evaluate(() => document.documentElement.dataset.mode), "light");
  if (SHOTS) await page.screenshot({ path: path.join(ROOT, "docs", "phone-light.png") });

  assert.deepEqual(errors, []);
  await browser.close();
  console.log("browser test passed" + (SHOTS ? ", screenshots written" : ""));
})().catch(e => { console.error(e); process.exit(1); });
