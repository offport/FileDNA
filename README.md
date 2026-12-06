<img src="docs/logo.svg" width="96" alt="FileDNA logo">

# FileDNA

See what a file really is, in your browser, offline.

![A file goes in and is read, not opened. Out comes what it really is, and nothing leaves this computer](docs/overview.svg)

FileDNA is **one file**: `filedna.html`. There is nothing to install. Drop a file on the page and it shows the file's hashes, its real type, the details hidden inside it and anything that looks risky. The file is read, never opened or run, and the page cannot connect to the internet.

![FileDNA in dark mode showing seven flags for a made-up shortcut that starts PowerShell](docs/result-dark.png)

![FileDNA in light mode showing a made-up photo with its GPS position, camera details and embedded preview](docs/photo-light.png)

![FileDNA comparing two files side by side, with the rows that differ highlighted](docs/compare-dark.png)

All screenshots use made-up sample files.

## How to use it

1. Download `filedna.html` (or download this whole project as a ZIP and unpack it).
2. Double-click `filedna.html`. It opens in your browser.
3. **To inspect:** drop a file on the page, or press **Choose a file**. Two **Example** buttons show the result for a made-up photo and a made-up shortcut.
4. **To check a download:** paste the hash its publisher lists into the box under the hashes. The page says which hash matches, or that none does.
5. **To compare:** open the **Compare** tab and choose two files.
6. **To keep the result:** **Save report** (Markdown), **Save as JSON**, **Copy report** or **Print**.

The file you inspect is not changed, and nothing is saved unless you press a save button.

## What it shows

| Part | What you get |
|---|---|
| Summary | The flags found, each with a plain explanation, in three levels: serious, look at, worth knowing |
| Identity | Name, size, real type from the file's first bytes, whether the ending matches, last-changed time, entropy |
| Hashes | MD5, SHA-1, SHA-256, SHA-512, SHA3-256, BLAKE3, CRC32, ssdeep, TLSH, and imphash for Windows programs |
| Entropy | A chart along the file; compressed or encrypted parts stand out in red |
| Format details | See the table below |
| Found in the strings | Web addresses, IP addresses, domain names, email addresses, file paths, registry keys |
| Strings | Plain and 16-bit text of six or more characters, with a filter |
| Bytes | The first 256 and last 128 bytes as a hex view |
| Extra data | Anything stored after the real end of the file, with its size and what it looks like |

| Format | Details read |
|---|---|
| Windows programs (PE) | Processor, compile time, sections with entropy, imports, exports, imphash, version information, PDB path, signer name, packer hints |
| Linux (ELF), macOS (Mach-O) | Processor, libraries needed, sections or segments, build ID, code-signature identity |
| JPEG, PNG, GIF, TIFF, WebP, BMP, HEIC, AVIF | Size, EXIF (camera, software, dates, GPS position), the nearest city and country to that position, place names written into the picture as text, text chunks, the embedded preview picture |
| PDF | Author, producer, dates, pages; JavaScript, automatic actions, attached files, forms that send data, encryption, disguised names |
| Word, Excel, PowerPoint (new and old), RTF, OpenDocument | Author, last saved by, dates, program; macros, outside templates and objects, DDE, embedded objects |
| ZIP, RAR, TAR, GZIP, 7-Zip | Contents without extracting, password protection, file names that escape the folder, programs inside |
| Windows shortcuts (.lnk) | What it starts and with which arguments, icon, the name of the computer it was made on |
| Certificates (PEM, DER) | Subject, issuer, validity, key, other names, fingerprints; private keys are flagged |
| Saved emails (.eml) | Headers only |
| Scripts, web pages, SVG | Downloader and hiding patterns, password forms that post elsewhere, code inside pictures |

## Read this before you rely on it

- **No flags does not mean safe.** FileDNA shows what is inside a file. It is not an antivirus and gives no verdict.
- **A file describes itself, and it can lie.** Authors, dates, company names and signer names are whatever the maker wrote.
- **Signatures are shown, not checked.** A signer name does not prove the signature is valid or trusted. Use the operating system for that.
- The **VirusTotal** line under the hashes is a link you may click. The page sends nothing by itself and never uploads the file, but following the link tells VirusTotal that someone is interested in that hash.
- Browser extensions can read any page you open. For sensitive files, use a private window with extensions switched off.
- This is version 0.1. It has automated tests but has not had an independent security review.

## Limits

- A browser gives a page only a file's name, size, type and last-changed time. Created and opened times, the owner, permissions and the Windows downloaded-from-the-internet mark are not available.
- Files over 256 MB get hashes, entropy, strings and real type only. The format details, ssdeep and the extra-data check need the whole file in memory.
- Speed: about 6 MB per second for the full set of hashes (a 90 MB program took 15 seconds on the development machine).
- The nearest city is an approximation. It comes from a list of about 32,000 cities with more than 15,000 people that is built into the page, so the page still never goes online. In the countryside it names the closest town in the list with its distance, and near a border that town can be in the neighbouring country.
- A photo shows a place only if the position is stored in the file. Many messaging apps, social networks and "share without location" options remove it, and screenshots never have one. The page then says "none stored in this file".
- Packed programs are not unpacked, encrypted content is not decrypted, and macro code is detected but not shown.
- 7-Zip archives usually compress their own contents list, so their file names cannot be shown.
- MP4 and audio tags, and the contents of Outlook `.msg` files are not read.
- One file at a time. It does not scan folders.

## What has been tested

- **Hashes:** every hash against a reference implementation on 37 inputs from 0 bytes to 1 MB, fed whole and in uneven pieces: Python's `hashlib` (MD5, SHA-1, SHA-2, SHA-3, CRC32), the `blake3` package, `ppdeep` (ssdeep) and the `tlsh` npm package (TLSH, for inputs of 256 bytes and more). In Chrome the page's SHA values are also compared with the browser's own.
- **Windows programs:** sections, entropy and imphash were compared with `pefile` on seven real programs during development. Linux, macOS, installer (MSI) and RAR reading were checked by hand on real files. Those files are not in this project.
- **Sample files:** `tests/samples` holds 38 made-up files (documents with a macro marker, PDFs with scripts, a shortcut, pictures with GPS, archives and so on). Each has a test for its type, its flags and the details read from it.
- **Real photos:** GPS reading was checked during development on public sample photos from a Nikon camera and a Nokia phone (JPEG and HEIC). Not checked on an iPhone HEIC file.
- **Places:** the nearest-city lookup is tested on twelve known positions (Paris, Tokyo, New York, London, Geneva, Basel, Newark and others), including that a point inside a big city is not given to one of its suburbs.
- **Damaged files:** samples are cut short and corrupted to confirm the page reports a problem instead of failing.
- **The page:** `tests/browser.js` opens `filedna.html` from disk in Chrome, runs every sample through it, checks the reports, the comparison, a phone-width layout, that file content cannot inject markup, and that the page makes no network request and cannot make one.
- **Not tested:** Firefox, Safari and phones. Files larger than 100 MB in a browser. ssdeep similarity scores follow ssdeep's rules but were compared with a reference only in a variant that counts a changed character as 1 instead of 2.

## For developers

```
python build.py                         # builds filedna.html and its SHA-256 from src/
node --test tests/core.test.js          # logic tests, Node 20 or later
npm install --no-save playwright-core
node tests/browser.js                   # page test in Chrome; add --shots to remake the screenshots
node tests/cli.js <file> [--json|--md]  # run the analysis from the command line
```

`tests/make_samples.py` and `tests/make_vectors.py` rebuild the samples and the reference hash values. `tests/make_places.py` rebuilds the city list from the GeoNames download. They need Python with `pillow`, `piexif`, `cryptography`, `blake3` and `ppdeep`; the Windows samples also need the C# compiler that ships with Windows and 7-Zip.

The page allows its own scripts by hash and nothing else: `default-src 'none'; connect-src 'none'`. `filedna.html.sha256` holds the fingerprint of the built page.

## Credits

- **TLSH** (Trend Micro, Apache 2.0 or BSD): the algorithm, its substitution table and its length table. The code here is a new implementation.
- **pefile** (Ero Carrera, MIT): the tables that name functions imported by number, used for the imphash.
- **GeoNames** ([geonames.org](https://www.geonames.org), Creative Commons Attribution 4.0): the city list (`cities15000`) and country names used to name the place nearest to a GPS position.
- **ssdeep** (Jesse Kornblum and others): the algorithm. The code here is a new implementation and contains no ssdeep code.
- Everything else, including the hash functions and the format readers, was written for this project.

## Family

FileDNA shares its look with [CipherBox](https://github.com/offport/CipherBox) and the other small security tools in the same family. It works alone and does not connect to any of them.
