#!/usr/bin/env python3
"""Build filedna.html from the files in src/.  Developers only: users just open filedna.html.

    python build.py
"""
import base64
import hashlib
import json
import pathlib
import re

VERSION = "0.1.0"
ROOT = pathlib.Path(__file__).parent
SRC = ROOT / "src"


def read(name):
    return (SRC / name).read_text(encoding="utf-8").strip("\n")


def example(path, shown_name, mime):
    data = (ROOT / "tests" / "samples" / path).read_bytes()
    return {"name": shown_name, "type": mime, "data": base64.b64encode(data).decode()}


def main():
    html = read("index.template.html")
    core = read("core.js")
    if f'FD.VERSION = "{VERSION}"' not in core:
        raise SystemExit("VERSION in build.py and src/core.js differ")
    parts = {
        "STYLE": read("style.css"),
        "FIGURE": (ROOT / "docs" / "overview.svg").read_text(encoding="utf-8").replace(' xmlns="http://www.w3.org/2000/svg"', "").strip(),
        "HASHES": read("hashes.js"),
        "ORDINALS": read("ordinals.js"),
        "PLACES": read("places.js"),
        "FORMATS": read("formats.js"),
        "FORMATS2": read("formats2.js"),
        "CORE": core,
        # two made-up files for the "Example" buttons
        "EXAMPLES": json.dumps({"photo": example("photo-gps.jpg", "holiday-photo.jpg", "image/jpeg"),
                                "lnk": example("Invoice 2026.pdf.lnk", "Invoice 2026.pdf.lnk", "")}),
        "APP": read("app.js"),
        "VERSION": VERSION,
    }
    for key, text in parts.items():
        if "</script" in text.lower():
            raise SystemExit(f"{key} contains a closing script tag")
        if any(ord(ch) < 32 and ord(ch) not in (9, 10) for ch in text):
            raise SystemExit(f"{key} contains a control character; a browser would change it and the script hash would not match")
    csp_slot = "{{CSP}}"
    for key, text in parts.items():
        html = html.replace("{{" + key + "}}", text)

    # Allow exactly the scripts in this file, by hash, and nothing from the network.
    hashes = []
    for body in re.findall(r"<script>(.*?)</script>", html, flags=re.S):
        digest = base64.b64encode(hashlib.sha256(body.encode("utf-8")).digest()).decode()
        hashes.append(f"'sha256-{digest}'")
    csp = ("default-src 'none'; script-src " + " ".join(hashes) + "; "
           "style-src 'unsafe-inline'; img-src data: blob:; connect-src 'none'; "
           "form-action 'none'; base-uri 'none'")
    html = html.replace(csp_slot, csp)

    out = ROOT / "filedna.html"
    data = html.encode("utf-8")
    out.write_bytes(data)                      # bytes, so line endings are identical on every system
    sha = hashlib.sha256(data).hexdigest()
    (ROOT / "filedna.html.sha256").write_text(f"{sha}  filedna.html\n", encoding="utf-8", newline="\n")
    print(f"filedna.html  {len(data):,} bytes  sha256 {sha}")


if __name__ == "__main__":
    main()
