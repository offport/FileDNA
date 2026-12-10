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

## Flags it can raise

Every flag has one of three levels: **Serious**, **Look at** or **Worth knowing**. A flag describes what is in the file. It is not a verdict that the file is harmful, and a file with no flags is not proven safe. The level shown below is the usual one; a few flags move up or down with the context (for example, macros in a file whose ending does not announce them are Serious).

### Any file

| Level | Flag |
|---|---|
| Serious | The name contains hidden characters that make part of it display backwards |
| Serious | Two endings, such as `.pdf.exe` or `.pdf.lnk` |
| Serious | A long run of spaces before the ending |
| Serious | A program or other file that runs, named with the ending of a document, picture or archive |
| Serious | A second file (a program or an archive) glued to the end |
| Serious | A Windows program stored inside a file that is not a program |
| Look at | The ending and the real type disagree |
| Look at | Extra data after the real end of the file |
| Look at | Looks encrypted or compressed, with no recognisable format |
| Look at | Text with the randomness of encrypted data |
| Worth knowing | This kind of file runs when opened (programs, installers, scripts, shortcuts, Java programs) |
| Worth knowing | Very high entropy overall |
| Worth knowing | Contains a web address that uses a bare number instead of a name |
| Worth knowing | The file's structure is damaged |

### Photos and pictures

| Level | Flag |
|---|---|
| Look at | Stores the place where it was taken (GPS position, with the nearest city) |
| Look at | Names the place where it was taken, as text |
| Look at | A picture file that contains code (SVG) |
| Worth knowing | Stores a camera serial number or the camera owner's name |

### PDF

| Level | Flag |
|---|---|
| Serious | JavaScript that can run by itself when the PDF is opened |
| Serious | Can ask the reader to start a program |
| Serious | Feature names are written in disguised form |
| Look at | Contains JavaScript |
| Look at | Carries attached files |
| Look at | Can open one of its attached files by itself |
| Look at | Has a form that sends what you type to a server |
| Look at | Bytes come before the PDF header |
| Worth knowing | Does something automatically when opened |
| Worth knowing | The PDF is encrypted |
| Worth knowing | Uses old features that readers have dropped or restricted |

### Word, Excel, PowerPoint, RTF

| Level | Flag |
|---|---|
| Serious | Loads a template from outside when opened |
| Serious | Uses DDE to run a command |
| Serious | RTF with an embedded object set to load without a click |
| Look at | Contains macros (VBA code) |
| Look at | Contains an Excel 4.0 macro sheet |
| Look at | Contains ActiveX controls |
| Look at | Contains an Equation Editor object |
| Look at | Links to an outside object, or loads outside content |
| Look at | Password-protected Office document |
| Worth knowing | Has embedded objects |

### Shortcuts (`.lnk`, `.url`)

| Level | Flag |
|---|---|
| Serious | The shortcut starts a command interpreter or a Windows helper program with a command |
| Serious | The command hides itself or downloads something |
| Serious | Unusually long or padded arguments |
| Serious | The shortcut reaches out to another computer |
| Serious | An internet shortcut that points to a file or network share, not a website |
| Look at | Wears the icon of a document |
| Look at | Runs minimised |
| Look at | Loads its icon from another computer |

### Archives and disc images

| Level | Flag |
|---|---|
| Serious | A file inside pretends to be a document (two endings) |
| Serious | Contains file names that escape the unpack folder |
| Look at | Password-protected archive, with or without hidden file names |
| Look at | Contains a link that points outside the archive (TAR) |
| Look at | Unpacks to a very large size compared with the archive |
| Look at | Bytes come before the archive |
| Look at | A disc image (ISO, VHD) |
| Worth knowing | Holds a file that runs when opened |
| Worth knowing | Archive is cut off, or its contents list is damaged or unreadable |

### Programs

| Level | Flag |
|---|---|
| Look at | Section names of a known packer (Windows) |
| Look at | Code section with very high entropy (Windows) |
| Look at | Imports the functions used to run code inside another program (Windows) |
| Look at | Section that is both writable and runnable (Windows) |
| Look at | Carries the mark of the UPX packer (Linux) |
| Worth knowing | File was renamed: its original name or internal name differs (Windows) |
| Worth knowing | Compile time looks wrong (Windows) |
| Worth knowing | Asks Windows for only a handful of functions |
| Worth knowing | Program starts in its last section, or outside every section (Windows) |
| Worth knowing | Build path names a user folder (Windows) |
| Worth knowing | No section table, or a loaded part that is both writable and runnable (Linux) |

### Scripts and web pages

| Level | Flag |
|---|---|
| Serious | A web page that asks for a password and sends it to another address |
| Serious | A web page that builds a file inside the page and offers it for download |
| Serious | An HTML application (HTA) |
| Serious or Look at | Script patterns: an encoded PowerShell command, decoding hidden data, running text as code, downloading from the internet, starting other programs, hiding itself or switching off protection, making itself start with the computer, building its commands letter by letter |
| Look at | A local web page with a password box |
| Worth knowing | Sends the browser on to another address |
| Worth knowing | Long blocks of encoded data |
| Worth knowing | One extremely long line |

### Certificates and saved emails

| Level | Flag |
|---|---|
| Serious | Contains a private key |
| Look at | Certificate uses a short RSA key |
| Look at | Certificate signed with an outdated method |
| Look at | Email whose replies go to a different domain than the sender's |
| Worth knowing | Certificate expired, or self-signed |
| Worth knowing | Bundle that normally holds a private key (`.p12`, `.pfx`) |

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

The page allows its own scripts by hash and nothing else: `default-src 'none'; connect-src 'none'`. That stops the page from fetching or sending anything; links you click still open. `filedna.html.sha256` holds the fingerprint of the built page.

A hosted copy (for example on GitHub Pages) is loaded from the web server on every visit, so it is not offline and you trust that server to send the same file. For sensitive files, download `filedna.html`, check its fingerprint and open it from your computer.

## Credits

- **TLSH** (Trend Micro, Apache 2.0 or BSD): the algorithm, its substitution table and its length table. The code here is a new implementation.
- **pefile** (Ero Carrera, MIT): the tables that name functions imported by number, used for the imphash.
- **GeoNames** ([geonames.org](https://www.geonames.org), Creative Commons Attribution 4.0): the city list (`cities15000`) and country names used to name the place nearest to a GPS position.
- **ssdeep** (Jesse Kornblum and others): the algorithm. The code here is a new implementation and contains no ssdeep code.
- Everything else, including the hash functions and the format readers, was written for this project.

## Licence

MIT, see `LICENSE`. The third-party material above keeps its own licence; the notices are at the top of `filedna.html`. TLSH material is used under its BSD 3-Clause option, and the GeoNames list ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)) is filtered and rounded.

## Family

FileDNA shares its look with [CipherBox](https://github.com/offport/CipherBox) and the other small security tools in the same family. It works alone and does not connect to any of them.
