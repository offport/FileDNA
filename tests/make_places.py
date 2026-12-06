"""Make src/places.js from the GeoNames city list (cities with more than 15,000 people).

    python tests/make_places.py <folder with cities15000.zip and countryInfo.txt>

Both files come from https://download.geonames.org/export/dump/ (Creative Commons Attribution 4.0)."""
import base64, json, math, pathlib, struct, sys, zipfile

src = pathlib.Path(sys.argv[1])
countries = {}
for line in (src / "countryInfo.txt").read_text(encoding="utf-8").splitlines():
    if line and not line.startswith("#"):
        f = line.split("\t"); countries[f[0]] = f[4]
rows = []
for line in zipfile.ZipFile(src / "cities15000.zip").read("cities15000.txt").decode("utf-8").splitlines():
    f = line.split("\t")
    if len(f) > 14 and f[8] in countries and f[7] != "PPLX":      # PPLX is a district of a city, not a city
        rows.append((f[8], f[1].replace("|", " "), float(f[4]), float(f[5]), max(1, int(f[14] or 1))))
codes = sorted({r[0] for r in rows})
assert len(codes) < 256
rows.sort(key=lambda r: (r[2], r[3]))
blob = b"".join(struct.pack("<hhBB", round(r[2] / 90 * 32767), round(r[3] / 180 * 32767), codes.index(r[0]), min(255, round(math.log2(r[4]) * 10))) for r in rows)
js = """/* FileDNA — a list of cities, used to name the place nearest to a GPS position stored in a photo.
   Data: GeoNames (https://www.geonames.org), cities with more than 15,000 people,
   licensed under Creative Commons Attribution 4.0. Each city is 6 bytes (latitude, longitude, country, population on a log scale) plus its name. */
(function (root) {
"use strict";
const FD = root.FD || (root.FD = {});
FD.placeData = { countries: %s, names: %s, points: "%s" };
if (typeof module !== "undefined" && module.exports) module.exports = FD;
})(typeof globalThis !== "undefined" ? globalThis : this);
""" % (json.dumps([countries[c] for c in codes], ensure_ascii=False, separators=(",", ":")),
       json.dumps("|".join(r[1] for r in rows), ensure_ascii=False), base64.b64encode(blob).decode())
assert "</script" not in js.lower()
out = pathlib.Path(__file__).parent.parent / "src" / "places.js"
out.write_text(js, encoding="utf-8", newline="\n")
print(len(rows), "cities,", len(codes), "countries,", out.stat().st_size, "bytes")
