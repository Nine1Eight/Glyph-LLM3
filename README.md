# Glyph-LLM3
Master Glyph Encoder and Decode

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
glyph_llm3.py — Master encoder/decoder for GLYPH-LLM v3 (Braille transport) with v2 inner leaves.

Features
--------
- Encode: Build a v2 leaf (one or more BLOB blocks), frame+CRC, wrap in a v3 page, frame+CRC,
  then emit a single-line Braille string (safe for .txt, logs, notebooks).
- Decode: From a line containing Braille, extract, CRC-verify, zlib-decompress, parse v3/v2,
  and write out contained payloads.
- Stdlib-only. No network or external dependencies.

Format (canonical)
------------------
V2 leaf (uncompressed):
  MAGIC="GLYPHLLM"(8) + u8(2) + u16(meta_len) + meta_json
  + blocks*
Block (type=1 BLOB):
  u8(1) + u8(name_len) + ascii_name + u16(ndim) + f32(vmin) + f32(vmax) + u32(payload_len) + payload
V2 framing:
  zlib(comp(v2_leaf)) + u32(LE crc32(zlib_bytes))

V3 page (uncompressed):
  MAGIC="GLYPHLLM"(8) + u8(3) + u16(meta_len) + meta_json + u32(inner_len) + inner_v2_framed_bytes
V3 framing:
  zlib(comp(v3_page)) + u32(LE crc32(zlib_bytes))

Braille transport:
  map each byte b -> chr(0x2800 + b). You may add human-readable header/footer;
  decoder extracts only the 0x2800..0x28FF run.
"""
from __future__ import annotations

import argparse
import binascii
import io
import json
import os
import struct
import sys
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import List, Tuple, Optional, Dict

# ---------- Constants ----------
MAGIC = b"GLYPHLLM"
BRAILLE_BASE = 0x2800

# ---------- Little-endian pack helpers ----------
def u8(x: int) -> bytes:  return struct.pack("<B", x & 0xFF)
def u16(x: int) -> bytes: return struct.pack("<H", x & 0xFFFF)
def u32(x: int) -> bytes: return struct.pack("<I", x & 0xFFFFFFFF)
def f32(x: float) -> bytes: return struct.pack("<f", float(x))
def crc32(b: bytes) -> int: return binascii.crc32(b) & 0xFFFFFFFF

# ---------- Braille transport ----------
def bytes_to_braille(b: bytes) -> str:
    return "".join(chr(BRAILLE_BASE + (x & 0xFF)) for x in b)

def braille_to_bytes(text: str) -> bytes:
    # Extract the continuous run of braille codepoints (0x2800..0x28FF)
    return bytes((ord(ch) - BRAILLE_BASE) & 0xFF for ch in text if 0x2800 <= ord(ch) <= 0x28FF)

# ---------- Types ----------
@dataclass
class V2Blob:
    block_type: int           # 1 = BLOB
    name: str
    ndim: int
    vmin: float
    vmax: float
    payload: bytes

@dataclass
class V2Leaf:
    version: int              # 2
    meta: Dict
    blocks: List[V2Blob]

@dataclass
class V3Page:
    version: int              # 3
    meta: Dict
    inner: V2Leaf

# ---------- V2 encode/decode ----------
def encode_v2_leaf(meta: Dict, blocks: List[V2Blob]) -> bytes:
    """
    Build the uncompressed V2 bytes then zlib+CRC frame:
      return: zlib(v2_bytes) + u32(LE crc32(zlib_bytes))
    """
    # v2 header
    meta_bytes = json.dumps(meta, separators=(',', ':'), sort_keys=True, allow_nan=False).encode("utf-8")
    body = io.BytesIO()
    body.write(MAGIC)
    body.write(u8(2))
    body.write(u16(len(meta_bytes)))
    body.write(meta_bytes)

    # blocks
    for b in blocks:
        if b.block_type != 1:
            raise ValueError(f"Unsupported block_type {b.block_type}; only 1 (BLOB) is supported.")
        name_bytes = b.name.encode("ascii", "ignore")[:255]
        body.write(u8(1))                   # BLOB
        body.write(u8(len(name_bytes)))
        body.write(name_bytes)
        body.write(u16(int(b.ndim)))
        body.write(f32(float(b.vmin)))
        body.write(f32(float(b.vmax)))
        body.write(u32(len(b.payload)))
        body.write(b.payload)

    v2_bytes = body.getvalue()
    comp = zlib.compress(v2_bytes, level=9)
    return comp + u32(crc32(comp))

def _read_u8(b: bytes, off: int) -> Tuple[int, int]:  return b[off], off + 1
def _read_u16(b: bytes, off: int) -> Tuple[int, int]: return int.from_bytes(b[off:off+2], "little"), off + 2
def _read_u32(b: bytes, off: int) -> Tuple[int, int]: return int.from_bytes(b[off:off+4], "little"), off + 4
def _read_f32(b: bytes, off: int) -> Tuple[float, int]: return struct.unpack_from("<f", b, off)[0], off + 4

def _verify_and_unzip(framed: bytes, layer_name: str) -> bytes:
    if len(framed) < 5:
        raise ValueError(f"{layer_name}: framed bytes too short")
    comp, crc_le = framed[:-4], framed[-4:]
    exp = int.from_bytes(crc_le, "little")
    act = crc32(comp)
    if exp != act:
        raise ValueError(f"{layer_name}: CRC mismatch (expected 0x{exp:08x} != actual 0x{act:08x})")
    try:
        return zlib.decompress(comp)
    except zlib.error as e:
        raise ValueError(f"{layer_name}: zlib decompression failed: {e}") from e

def parse_v2(raw: bytes) -> V2Leaf:
    off = 0
    if raw[off:off+len(MAGIC)] != MAGIC:
        raise ValueError("V2: bad MAGIC")
    off += len(MAGIC)
    ver, off = _read_u8(raw, off)
    if ver != 2:
        raise ValueError(f"V2: expected version=2, got {ver}")
    meta_len, off = _read_u16(raw, off)
    if off + meta_len > len(raw):
        raise ValueError("V2: meta_len exceeds buffer")
    meta = json.loads(raw[off:off+meta_len].decode("utf-8"))
    off += meta_len

    blocks: List[V2Blob] = []
    while off < len(raw):
        btype = raw[off]
        off += 1
        if btype == 0:
            break
        if off >= len(raw):
            raise ValueError("V2: truncated after block_type")
        name_len = raw[off]
        off += 1
        if off + name_len > len(raw):
            raise ValueError("V2: name_len exceeds buffer")
        name = raw[off:off+name_len].decode("ascii", "ignore")
        off += name_len
        ndim, off = _read_u16(raw, off)
        vmin, off = _read_f32(raw, off)
        vmax, off = _read_f32(raw, off)
        pay_len, off = _read_u32(raw, off)
        if off + pay_len > len(raw):
            raise ValueError("V2: payload_len exceeds buffer")
        payload = raw[off:off+pay_len]
        off += pay_len
        blocks.append(V2Blob(btype, name, ndim, vmin, vmax, payload))

    return V2Leaf(ver, meta, blocks)

# ---------- V3 encode/decode ----------
def encode_v3_page(v3_meta: Dict, inner_v2_framed: bytes) -> bytes:
    """
    Build the uncompressed V3 bytes then zlib+CRC frame:
      return: zlib(v3_bytes) + u32(LE crc32(zlib_bytes))
    """
    meta_bytes = json.dumps(v3_meta, separators=(',', ':'), sort_keys=True, allow_nan=False).encode("utf-8")
    page = io.BytesIO()
    page.write(MAGIC)
    page.write(u8(3))
    page.write(u16(len(meta_bytes)))
    page.write(meta_bytes)
    page.write(u32(len(inner_v2_framed)))
    page.write(inner_v2_framed)
    v3_bytes = page.getvalue()
    comp = zlib.compress(v3_bytes, level=9)
    return comp + u32(crc32(comp))

def parse_v3(raw: bytes) -> Tuple[Dict, bytes]:
    off = 0
    if raw[off:off+len(MAGIC)] != MAGIC:
        raise ValueError("V3: bad MAGIC")
    off += len(MAGIC)
    ver = raw[off]
    off += 1
    if ver != 3:
        raise ValueError(f"V3: expected version=3, got {ver}")
    meta_len, off = _read_u16(raw, off)
    if off + meta_len > len(raw):
        raise ValueError("V3: meta_len exceeds buffer")
    meta = json.loads(raw[off:off+meta_len].decode("utf-8"))
    off += meta_len
    inner_len, off = _read_u32(raw, off)
    if off + inner_len > len(raw):
        raise ValueError("V3: inner_len exceeds buffer")
    inner = raw[off:off+inner_len]
    off += inner_len
    # Allow trailing padding; not used.
    return meta, inner

# ---------- High level: page encode/decode ----------
def build_single_leaf_braille_page(
    title: str,
    v2_meta: Dict,
    blocks: List[V2Blob],
    v3_extra_meta: Optional[Dict] = None,
    page_index: int = 1,
    page_count: int = 1,
    with_header_footer: bool = True
) -> str:
    # Encode v2
    v2_framed = encode_v2_leaf(v2_meta, blocks)
    # Encode v3 meta
    v3_meta = {
        "comp": "book_page",
        "title": title,
        "page_index": int(page_index),
        "page_count": int(page_count),
        "inner_version": 2,
        "scheme": "single-leaf",
    }
    if v3_extra_meta:
        v3_meta.update(v3_extra_meta)
    # Encode v3
    v3_framed = encode_v3_page(v3_meta, v2_framed)
    # Braille transport
    braille = bytes_to_braille(v3_framed)
    if not with_header_footer:
        return braille
    header = f"⧈ΩϞ⧉ BOOK:{title} PAGE:{page_index}/{page_count} •"
    footer = "• ⧉ϞΩ⧈"
    return header + braille + footer

def decode_braille_page(text: str) -> V3Page:
    # Extract braille run
    framed_v3 = braille_to_bytes(text)
    # v3 verify+unzip
    raw_v3 = _verify_and_unzip(framed_v3, "V3")
    v3_meta, inner_framed_v2 = parse_v3(raw_v3)
    # v2 verify+unzip
    raw_v2 = _verify_and_unzip(inner_framed_v2, "V2")
    v2_leaf = parse_v2(raw_v2)
    return V3Page(version=3, meta=v3_meta, inner=v2_leaf)

# ---------- Utilities ----------
def dump_info(v3: V3Page) -> Dict:
    info = {
        "v3": {"version": v3.version, "meta": v3.meta},
        "v2": {"version": v3.inner.version, "meta": v3.inner.meta, "blocks": []}
    }
    for b in v3.inner.blocks:
        info["v2"]["blocks"].append({
            "type": b.block_type,
            "name": b.name,
            "ndim": b.ndim,
            "vmin": b.vmin,
            "vmax": b.vmax,
            "payload_len": len(b.payload)
        })
    return info

def try_guess_ext(payload: bytes) -> str:
    try:
        s = payload.decode("utf-8")
        if s and s[:1] in ("{", "["):
            return ".json"
        if s and s.startswith("<"):
            return ".xml"
    except Exception:
        pass
    return ".bin"

def write_blocks(v3: V3Page, outdir: Path) -> None:
    outdir.mkdir(parents=True, exist_ok=True)
    # meta dumps
    (outdir / "v3_meta.json").write_text(json.dumps(v3.meta, indent=2), encoding="utf-8")
    (outdir / "v2_meta.json").write_text(json.dumps(v3.inner.meta, indent=2), encoding="utf-8")
    # blocks
    for i, b in enumerate(v3.inner.blocks):
        ext = try_guess_ext(b.payload)
        stem = f"{i:02d}_{b.name or 'block'}"
        (outdir / f"{stem}{ext}").write_bytes(b.payload)

# ---------- CLI subcommands ----------
def cmd_info(args: argparse.Namespace) -> None:
    text = Path(args.file).read_text(encoding="utf-8")
    v3 = decode_braille_page(text)
    print(json.dumps(dump_info(v3), indent=2))

def cmd_decode(args: argparse.Namespace) -> None:
    text = Path(args.file).read_text(encoding="utf-8")
    v3 = decode_braille_page(text)
    outdir = Path(args.outdir)
    write_blocks(v3, outdir)
    meta = dump_info(v3)
    (outdir / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"Decoded. Wrote blocks to: {outdir}")
    print(json.dumps(meta, indent=2))

def _read_json_file(path: Path) -> Dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise SystemExit(f"Invalid JSON in {path}: {e}")

def cmd_encode_json(args: argparse.Namespace) -> None:
    title: str = args.title
    name: str = args.name
    json_payload = Path(args.json).read_text(encoding="utf-8")
    payload_bytes = json_payload.encode("utf-8")

    # v2 meta (optional override)
    if args.v2_meta:
        v2_meta = _read_json_file(Path(args.v2_meta))
    else:
        v2_meta = {"comp": "note", "title": title}

    # v3 extra meta (optional)
    v3_extra = _read_json_file(Path(args.v3_meta)) if args.v3_meta else None

    block = V2Blob(block_type=1, name=name, ndim=0, vmin=0.0, vmax=0.0, payload=payload_bytes)
    line = build_single_leaf_braille_page(
        title=title, v2_meta=v2_meta, blocks=[block],
        v3_extra_meta=v3_extra, page_index=args.page_index, page_count=args.page_count, with_header_footer=not args.no_header
    )
    Path(args.out).write_text(line, encoding="utf-8")
    print(f"Wrote Braille page to {args.out}")

def cmd_encode_blob(args: argparse.Namespace) -> None:
    title: str = args.title
    name: str = args.name
    payload_bytes = Path(args.infile).read_bytes()

    # v2 meta
    if args.v2_meta:
        v2_meta = _read_json_file(Path(args.v2_meta))
    else:
        v2_meta = {"comp": "blob", "title": title}

    # v3 extra meta
    v3_extra = _read_json_file(Path(args.v3_meta)) if args.v3_meta else None

    block = V2Blob(
        block_type=1, name=name, ndim=int(args.ndim), vmin=float(args.vmin), vmax=float(args.vmax),
        payload=payload_bytes
    )
    line = build_single_leaf_braille_page(
        title=title, v2_meta=v2_meta, blocks=[block],
        v3_extra_meta=v3_extra, page_index=args.page_index, page_count=args.page_count, with_header_footer=not args.no_header
    )
    Path(args.out).write_text(line, encoding="utf-8")
    print(f"Wrote Braille page to {args.out}")

def cmd_encode_multi(args: argparse.Namespace) -> None:
    """
    Encode multiple blocks from a map JSON.

    Map format (example):
    {
      "title": "ARC-ADI2 System",
      "v2_meta": {"comp":"note","title":"ARC-ADI2 System"},
      "v3_extra": {"tag":"system"},
      "page_index": 1,
      "page_count": 1,
      "blocks": [
         {"name":"system_spec","kind":"json","path":"system.json","ndim":0,"vmin":0.0,"vmax":0.0},
         {"name":"weights_shard","kind":"bin","path":"shard.bin","ndim":0,"vmin":0.0,"vmax":0.0}
      ]
    }
    """
    spec = _read_json_file(Path(args.map))
    title = spec.get("title", "Untitled")
    v2_meta = spec.get("v2_meta", {"comp": "note", "title": title})
    v3_extra = spec.get("v3_extra")
    page_index = int(spec.get("page_index", 1))
    page_count = int(spec.get("page_count", 1))

    blocks: List[V2Blob] = []
    for blk in spec.get("blocks", []):
        name = blk["name"]
        kind = blk.get("kind", "bin")
        path = Path(blk["path"])
        ndim = int(blk.get("ndim", 0))
        vmin = float(blk.get("vmin", 0.0))
        vmax = float(blk.get("vmax", 0.0))
        if kind == "json":
            payload = path.read_text(encoding="utf-8").encode("utf-8")
        else:
            payload = path.read_bytes()
        blocks.append(V2Blob(block_type=1, name=name, ndim=ndim, vmin=vmin, vmax=vmax, payload=payload))

    line = build_single_leaf_braille_page(
        title=title, v2_meta=v2_meta, blocks=blocks,
        v3_extra_meta=v3_extra, page_index=page_index, page_count=page_count, with_header_footer=not args.no_header
    )
    Path(args.out).write_text(line, encoding="utf-8")
    print(f"Wrote Braille page with {len(blocks)} blocks to {args.out}")

# ---------- Main ----------
def build_argparser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="GLYPH-LLM v3/v2 Braille encoder/decoder (stdlib-only)")
    sub = p.add_subparsers(dest="cmd", required=True)

    # info
    i = sub.add_parser("info", help="Show structured JSON metadata about a Braille page")
    i.add_argument("file", help="Path to .txt containing the Braille line")
    i.set_defaults(func=cmd_info)

    # decode
    d = sub.add_parser("decode", help="Decode a Braille page and extract payload blocks")
    d.add_argument("file", help="Path to .txt containing the Braille line")
    d.add_argument("--outdir", default="decoded_glyph", help="Directory to write extracted blocks and meta")
    d.set_defaults(func=cmd_decode)

    # encode-json
    ej = sub.add_parser("encode-json", help="Encode a JSON file as a single BLOB block")
    ej.add_argument("--title", required=True, help="v3 page title")
    ej.add_argument("--name", required=True, help="block name (ASCII)")
    ej.add_argument("--json", required=True, help="path to JSON file to embed")
    ej.add_argument("--out", required=True, help="output .txt containing Braille line")
    ej.add_argument("--v2-meta", help="optional path to v2 meta JSON")
    ej.add_argument("--v3-meta", help="optional path to extra v3 meta JSON")
    ej.add_argument("--page-index", type=int, default=1)
    ej.add_argument("--page-count", type=int, default=1)
    ej.add_argument("--no-header", action="store_true", help="omit human header/footer, emit raw Braille only")
    ej.set_defaults(func=cmd_encode_json)

    # encode-blob
    eb = sub.add_parser("encode-blob", help="Encode a binary file as a single BLOB block")
    eb.add_argument("--title", required=True, help="v3 page title")
    eb.add_argument("--name", required=True, help="block name (ASCII)")
    eb.add_argument("--infile", required=True, help="input binary file")
    eb.add_argument("--out", required=True, help="output .txt containing Braille line")
    eb.add_argument("--ndim", type=int, default=0)
    eb.add_argument("--vmin", type=float, default=0.0)
    eb.add_argument("--vmax", type=float, default=0.0)
    eb.add_argument("--v2-meta", help="optional path to v2 meta JSON")
    eb.add_argument("--v3-meta", help="optional path to extra v3 meta JSON")
    eb.add_argument("--page-index", type=int, default=1)
    eb.add_argument("--page-count", type=int, default=1)
    eb.add_argument("--no-header", action="store_true", help="omit human header/footer, emit raw Braille only")
    eb.set_defaults(func=cmd_encode_blob)

    # encode-multi
    em = sub.add_parser("encode-multi", help="Encode multiple blocks from a mapping JSON (see docstring)")
    em.add_argument("--map", required=True, help="path to specification JSON for multi-block page")
    em.add_argument("--out", required=True, help="output .txt containing Braille line")
    em.add_argument("--no-header", action="store_true", help="omit human header/footer, emit raw Braille only")
    em.set_defaults(func=cmd_encode_multi)

    return p

def main(argv: Optional[List[str]] = None) -> None:
    p = build_argparser()
    args = p.parse_args(argv)
    args.func(args)

if __name__ == "__main__":
    main()


    
