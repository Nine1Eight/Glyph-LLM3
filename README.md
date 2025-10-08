# Glyph-LLM3
Master Glyph Encoder and Decode
This document specifies the GLYPH-LLM container used for your folded “Book of Knowledge.” It covers the byte-level format, Braille transport, encoding/decoding pipelines, reference algorithms, and operational conventions so you can implement compatible writers/readers in any language.


---

1) Purpose & Design Goals

Single-line page: each page is a single line of Braille glyphs that can live in plain .txt files, logs, or notebooks.

Layered framing: a v3 outer frame (page) wraps a v2 inner leaf (payload container). Both are zlib-compressed and CRC32-guarded.

Self-describing: UTF-8 JSON metadata at both layers.

Append-only: pages are immutable; auditing uses page order.

Stdlib-only: relies on zlib, CRC32, and basic binary packing (little-endian).



---

2) Object Model Overview

Page (v3): one logical page containing metadata and a single framed leaf.

Leaf (v2): a container of one or more blocks (e.g., a blob named "system_spec").

Block (type=1 / BLOB): (name, ndim, min, max, payload); you used it to store JSON, binaries, model shards, etc.



---

3) Common Types & Conventions

MAGIC: ASCII "GLYPHLLM" (8 bytes).

Endianness: little-endian for all integers and floats.

Numbers:

u8 = 1 byte, u16 = 2 bytes, u32 = 4 bytes

f32 = IEEE-754 float32


Strings: UTF-8 for JSON; ASCII for block name.

Compression: DEFLATE via zlib.

Integrity: CRC32 of the compressed bytes, appended as little-endian u32.

Braille transport: each frame byte b becomes Unicode U+2800 + b (0..255 → ⠀..⣿).



---

4) Byte-Level Format (Canonical)

4.1 v2 Leaf (uncompressed structure)

v2_leaf := MAGIC(8) + u8(2) + u16(meta_len) + meta_json[meta_len]
           + block*    # 0 or more blocks; stream ends when bytes end (optional sentinel 0)

block := u8(block_type)      # 1 = BLOB, 0 = (optional) terminator
         u8(name_len) + ascii_name[name_len]
         u16(ndim) + f32(vmin) + f32(vmax)
         u32(payload_len) + payload[payload_len]

Meta (v2): free-form JSON (UTF-8); keep compact (no whitespace).

BLOB (type=1): used for all payloads in your current system.

ndim/vmin/vmax are generic hints; set ndim=0 and zeros for JSON blobs.



Framing for v2:
The raw v2_leaf bytes are compressed with zlib → comp2, then append CRC32(comp2) as LE u32. That v2 framed leaf is what the v3 page stores.

4.2 v3 Page (uncompressed structure, before outer zlib)

v3_page := MAGIC(8) + u8(3) + u16(meta_len) + meta_json[meta_len]
           + u32(inner_len) + inner_framed_v2[inner_len]

Meta (v3): JSON with at least:

{"comp":"book_page","title":<str>,"page_index":<int>,"page_count":<int>,"inner_version":2,"scheme":"single-leaf"}



Framing for v3:
The raw v3_page bytes are compressed with zlib → comp3, then append CRC32(comp3) as LE u32.

4.3 Braille Transport (text line)

Prepend a human-readable header and append a footer (optional but recommended):


"⧈ΩϞ⧉ BOOK:{title} PAGE:{i}/{n} •" + braille(comp3 + crc32) + "• ⧉ϞΩ⧈"

braille(bytes) maps each byte b to chr(0x2800 + b).



---

5) Encoding Pipeline (Writer)

Inputs: v3 meta (dict), v2 meta (dict), one or more v2 blocks.
Output: one Braille line (string) suitable for a .txt page.

1. Build v2 (uncompressed):

Write MAGIC, u8(2), u16(len(v2_meta)), v2_meta_json.

For each block:

Write u8(1) (BLOB), u8(name_len), ascii(name),

u16(ndim), f32(vmin), f32(vmax),

u32(payload_len), payload.


(Optional) Terminator u8(0).



2. Frame v2: comp2 = zlib.compress(v2_bytes), then append u32(crc32(comp2)).


3. Build v3 (uncompressed):

Write MAGIC, u8(3), u16(len(v3_meta)), v3_meta_json,

u32(len(comp2+crc)), then the entire v2 framed bytes.



4. Frame v3: comp3 = zlib.compress(v3_bytes), then append u32(crc32(comp3)).


5. Braille encode: Map every byte of (comp3+crc) to U+2800 + b.


6. Wrap line: prepend header, append footer (recommended).



Notes & tips

Always compute CRC on compressed bytes (inner and outer independently).

Keep JSON minified (separators=(',',':'), sort_keys=True).

Use little-endian consistently.



---

6) Decoding Pipeline (Reader)

Input: page text line.
Outputs: v3 meta (dict), v2 meta (dict), list of blocks (type, name, ndim, vmin, vmax, payload bytes).

1. Extract Braille run: pull only characters in U+2800..U+28FF, convert each to raw byte = codepoint - 0x2800.


2. Verify & decompress v3:

Split into comp3 (all but last 4 bytes) and crc_le.

Compute crc32(comp3) and verify it matches crc_le.

v3_bytes = zlib.decompress(comp3).



3. Parse v3:

Check MAGIC = "GLYPHLLM", version 3.

Read u16(meta_len), parse meta_json.

Read u32(inner_len) and inner_framed_v2[inner_len].



4. Verify & decompress v2:

Split inner_framed_v2 into comp2 and crc_le.

Verify crc32(comp2), then v2_bytes = zlib.decompress(comp2).



5. Parse v2:

MAGIC, version 2, u16(meta_len), parse meta_json.

While bytes remain:

u8(block_type); if 0 → stop (optional).

Read u8(name_len), ascii(name),

u16(ndim), f32(vmin), f32(vmax),

u32(payload_len), payload.





Error handling (recommended)

CRC mismatch: raise immediately (data corruption).

Bad MAGIC / version: raise with layer name (V2, V3).

Bounds checks: ensure lengths don’t exceed remaining bytes.



---

7) Reference Implementations (Concise)

Below are working reference functions (Python-style). These match the implementation you already used.

7.1 Core packers & CRC

import struct, zlib, binascii

def u8(x):  return struct.pack("<B", x & 0xFF)
def u16(x): return struct.pack("<H", x & 0xFFFF)
def u32(x): return struct.pack("<I", x & 0xFFFFFFFF)
def f32(x): return struct.pack("<f", float(x))
def crc32(b: bytes) -> int: return binascii.crc32(b) & 0xFFFFFFFF

7.2 v2 leaf encoder

MAGIC = b"GLYPHLLM"

def encode_v2_leaf(meta: dict, blocks: list[tuple[str,int,float,float,bytes]]) -> bytes:
    # blocks: list of (name, ndim, vmin, vmax, payload)
    body  = MAGIC + u8(2)
    m     = json.dumps(meta, separators=(',',':'), sort_keys=True, allow_nan=False).encode()
    body += u16(len(m)) + m
    for name, ndim, vmin, vmax, payload in blocks:
        nm = name.encode("ascii")[:255]
        body += u8(1) + u8(len(nm)) + nm + u16(ndim) + f32(vmin) + f32(vmax)
        body += u32(len(payload)) + payload
    # optional terminator: body += u8(0)
    comp = zlib.compress(body, 9)
    return comp + u32(crc32(comp))

7.3 v3 page encoder + Braille

BRAILLE_BASE = 0x2800

def bytes_to_braille(b: bytes) -> str:
    return "".join(chr(BRAILLE_BASE + (x & 0xFF)) for x in b)

def encode_v3_page(title: str, v2_framed: bytes, extra_meta: dict|None=None) -> bytes:
    meta = {"comp":"book_page","title":title,"page_index":1,"page_count":1,
            "inner_version":2,"scheme":"single-leaf"}
    if extra_meta: meta.update(extra_meta)
    m = json.dumps(meta, separators=(',',':'), sort_keys=True, allow_nan=False).encode()
    v3 = MAGIC + u8(3) + u16(len(m)) + m + u32(len(v2_framed)) + v2_framed
    comp = zlib.compress(v3, 9)
    return comp + u32(crc32(comp))

def wrap_braille_line(title: str, framed_v3: bytes) -> str:
    return f"⧈ΩϞ⧉ BOOK:{title} PAGE:1/1 •" + bytes_to_braille(framed_v3) + "• ⧉ϞΩ⧈"

7.4 v3/v2 decoder (essentials)

def braille_to_bytes(text: str) -> bytes:
    return bytes((ord(ch) - BRAILLE_BASE) & 0xFF for ch in text if 0x2800 <= ord(ch) <= 0x28FF)

def verify_and_unzip(framed: bytes) -> bytes:
    comp, crc = framed[:-4], framed[-4:]
    exp = int.from_bytes(crc, "little"); act = crc32(comp)
    if exp != act: raise ValueError("CRC mismatch")
    return zlib.decompress(comp)

def parse_v3(raw: bytes) -> tuple[dict, bytes]:
    assert raw[:8] == MAGIC and raw[8] == 3
    off = 9
    mlen = int.from_bytes(raw[off:off+2], "little"); off += 2
    meta = json.loads(raw[off:off+mlen].decode("utf-8")); off += mlen
    ilen = int.from_bytes(raw[off:off+4], "little"); off += 4
    inner = raw[off:off+ilen]
    return meta, inner

def parse_v2(raw: bytes) -> tuple[dict, list[dict]]:
    assert raw[:8] == MAGIC and raw[8] == 2
    off = 9
    mlen = int.from_bytes(raw[off:off+2], "little"); off += 2
    meta = json.loads(raw[off:off+mlen].decode("utf-8")); off += mlen
    blocks=[]
    while off < len(raw):
        btype = raw[off]; off += 1
        if btype == 0: break
        nlen = raw[off]; off += 1
        name = raw[off:off+nlen].decode("ascii", "ignore"); off += nlen
        ndim = int.from_bytes(raw[off:off+2], "little"); off += 2
        vmin = struct.unpack_from("<f", raw, off)[0]; off += 4
        vmax = struct.unpack_from("<f", raw, off)[0]; off += 4
        plen = int.from_bytes(raw[off:off+4], "little"); off += 4
        payload = raw[off:off+plen]; off += plen
        blocks.append({"type":btype,"name":name,"ndim":ndim,"vmin":vmin,"vmax":vmax,"payload":payload})
    return meta, blocks


---

8) Worked Example (Round-Trip)

Goal: encode a JSON note "system_spec" into one page; decode it back.

Encode

1. Make v2 meta: {"comp":"note","title":"ARC-ADI2 System"}


2. Make 1 block: (name="system_spec", ndim=0, vmin=0.0, vmax=0.0, payload=<JSON bytes>)


3. v2_framed = encode_v2_leaf(v2_meta, [block])


4. v3_framed = encode_v3_page("ARC-ADI2 System", v2_framed)


5. line = wrap_braille_line("ARC-ADI2 System", v3_framed) → write to page_0001.txt



Decode

1. Extract bytes: buf = braille_to_bytes(line)


2. v3: v3_raw = verify_and_unzip(buf) → meta3, inner = parse_v3(v3_raw)


3. v2: v2_raw = verify_and_unzip(inner) → meta2, blocks = parse_v2(v2_raw)


4. The block named "system_spec" holds your original JSON payload.




---

9) Error Handling & Robustness

CRC failures: abort with a precise message (V3 CRC mismatch, V2 CRC mismatch).

MAGIC/version mismatch: abort; include which layer failed.

Length safety: check len(remaining) >= reported_length before slicing.

JSON safety: wrap in try/except; propagate errors with offsets for debugging.

Resource limits: when decoding, optionally enforce maximum page size and maximum payload lengths to prevent abuse.



---

10) Interoperability & Forward-Compatibility

Block types:

1 = BLOB (present)

Reserve others (e.g., 2 = NDARRAY, 3 = CHUNK_REF) for future evolution.


Optional v2 terminator (0) is supported by the decoder; writers may omit it.

Meta extensions: additional keys in v2/v3 JSON meta must be ignored by readers.



---

11) Book Conventions (Operational)

File layout: /book/page_0001.txt, /book/page_0002.txt, …

Header/footer: keep BOOK:{title} PAGE:i/n for human sanity; machines should not trust it—derive truth from parsed meta.

Audit tokens: store signed tokens as JSON in BLOB payloads (e.g., "SolveRequest", "Answer", "JudgeDecision").

Determinism: sort JSON keys, fix separators, pin compression level.



---

12) Practical Notes & Limits

Overheads:

v2: ~8 + 1 + 2 + |meta| + (1 + 1 + |name| + 2 + 4 + 4 + 4) + |payload| before zlib/CRC

v3: ~8 + 1 + 2 + |meta| + 4 + |v2_framed| before zlib/CRC


Compression: Small JSON compresses well; already-compressed binaries won’t.

Braille safety: the byte→Braille map is 1:1; do not reflow/wrap the line—keep it intact.



---

13) QA Checklist

[ ] v2/v3 MAGIC and versions correct

[ ] JSON meta is UTF-8 minified

[ ] All integers/floats are little-endian

[ ] CRC32 computed over compressed bytes, appended LE

[ ] Single Braille line preserved (no extra whitespace)

[ ] Decoder rejects malformed lengths and bad CRCs



---

14) Minimal Encoder/Decoder Contract (One-Pager)

Encode: raw_v2 → comp2+crc2 → raw_v3(comp2+crc2) → comp3+crc3 → braille(comp3+crc3)

Decode: braille → comp3+crc3 (verify) → raw_v3 → comp2+crc2 (verify) → raw_v2 → blocks
