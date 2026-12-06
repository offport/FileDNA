"""Make tests/vectors.json: expected hashes from reference implementations.
Needs: pip install blake3 ppdeep.  TLSH values are added by tests/make_tlsh_vectors.js."""
import hashlib, json, pathlib, zlib
import blake3, ppdeep

def rnd(n, seed):
    x = seed; out = bytearray(n)
    for i in range(n):
        x = (x * 1103515245 + 12345) & 0x7fffffff
        out[i] = (x >> 16) & 255
    return bytes(out)

WORDS = "the quick brown fox jumps over a lazy dog while seven wizards quietly judge both pack and my box with five dozen liquor jugs".split()
def text(n, seed):
    x = seed; parts = []; size = 0
    while size < n:
        x = (x * 1103515245 + 12345) & 0x7fffffff
        w = WORDS[(x >> 16) % len(WORDS)]
        parts.append(w); size += len(w) + 1
    return (" ".join(parts))[:n].encode()

def change(d, seed, every):
    b = bytearray(d); x = seed
    for i in range(0, len(b), every):
        x = (x * 1103515245 + 12345) & 0x7fffffff
        b[i] = (x >> 16) & 255
    return bytes(b)

cases = []
for kind, n, seed in [("rnd", n, 7 + n) for n in (0, 1, 3, 55, 56, 57, 63, 64, 65, 111, 112, 119, 127, 128, 129, 135, 136, 137, 271, 272,
                                                  1023, 1024, 1025, 2048, 2049, 3072, 4096, 5000, 8192, 65536, 100000, 1048583)] + \
                     [("text", n, 3 + n) for n in (50, 200, 4000, 70000, 600000)]:
    d = rnd(n, seed) if kind == "rnd" else text(n, seed)
    cases.append({"kind": kind, "n": n, "seed": seed,
                  "md5": hashlib.md5(d).hexdigest(), "sha1": hashlib.sha1(d).hexdigest(),
                  "sha256": hashlib.sha256(d).hexdigest(), "sha512": hashlib.sha512(d).hexdigest(),
                  "sha3": hashlib.sha3_256(d).hexdigest(), "blake3": blake3.blake3(d).hexdigest(),
                  "crc32": "%08x" % (zlib.crc32(d) & 0xffffffff), "ssdeep": ppdeep.hash(d)})
pairs = []
for kind, n, seed, every in [("text", 70000, 11, 900), ("text", 70000, 12, 5000), ("text", 4000, 13, 300), ("rnd", 100000, 14, 2000),
                             ("rnd", 5000, 15, 60), ("text", 600000, 16, 40000), ("text", 200, 17, 50)]:
    d = rnd(n, seed) if kind == "rnd" else text(n, seed)
    e = change(d, seed + 1, every)
    a, b = ppdeep.hash(d), ppdeep.hash(e)
    pairs.append({"kind": kind, "n": n, "seed": seed, "every": every, "a": a, "b": b, "score": ppdeep.compare(a, b)})
other = ppdeep.hash(text(70000, 99))
pairs.append({"a": pairs[0]["a"], "b": other, "score": ppdeep.compare(pairs[0]["a"], other)})
out = pathlib.Path(__file__).parent / "vectors.json"
old = json.loads(out.read_text()) if out.exists() else {}
old.update({"cases": cases, "pairs": pairs})
out.write_text(json.dumps(old, indent=1), newline="\n")
print(len(cases), "cases", [p["score"] for p in pairs])
