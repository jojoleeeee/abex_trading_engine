#!/usr/bin/env python3
"""Decode Deribit Testnet and Binance Spot Demo QR credentials from PDF page 7.

Writes decoded credentials strictly to `.gitignore`d `config/credentials.local.json`
with `0600` permissions and never prints private keys to stdout.

Supported backends (auto-detected):
  1. `pypdf` + macOS Apple Vision (`swift` + `Vision` framework, zero extra pip packages)
  2. Optional Python fallbacks (`pyzbar` + `PIL`, or `cv2`) if installed
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path
from typing import Any


def _write_png_rgb(path: Path, width: int, height: int, rgb: bytes) -> None:
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    stride = width * 3
    rows = bytearray()
    for y in range(height):
        rows.append(0)
        rows.extend(rgb[y * stride : (y + 1) * stride])

    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(bytes(rows)))
        + chunk(b"IEND", b"")
    )
    path.write_bytes(png)


def _extract_pdf_page_images(pdf_path: Path, page_number: int, tmp_dir: Path) -> list[Path]:
    try:
        import pypdf  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "Python package 'pypdf' is required to extract PDF XObject images."
        ) from exc

    reader = pypdf.PdfReader(str(pdf_path))
    idx = page_number - 1
    if idx < 0 or idx >= len(reader.pages):
        raise ValueError(f"Page {page_number} out of range (PDF has {len(reader.pages)} pages)")

    page = reader.pages[idx]
    resources = page.get("/Resources")
    if not resources or "/XObject" not in resources:
        return []

    xobjs = resources["/XObject"].get_object()
    out_paths: list[Path] = []
    img_idx = 0
    for _name, ref in xobjs.items():
        obj = ref.get_object()
        if obj.get("/Subtype") != "/Image":
            continue
        w = int(obj["/Width"])
        h = int(obj["/Height"])
        raw = obj.get_data()
        expected_rgb = w * h * 3
        if len(raw) == expected_rgb:
            rgb = raw
        elif len(raw) == w * h:
            rgb = bytes(v for b in raw for v in (b, b, b))
        else:
            continue
        png_path = tmp_dir / f"qr_{img_idx}.png"
        _write_png_rgb(png_path, w, h, rgb)
        out_paths.append(png_path)
        img_idx += 1
    return out_paths


def _decode_with_macos_vision(image_paths: list[Path]) -> list[str]:
    if platform.system() != "Darwin" or not shutil.which("swift"):
        return []

    swift_code = r"""
import Foundation
import Vision

let args = Array(CommandLine.arguments.dropFirst())
var payloads: [String] = []
for path in args {
  let req = VNDetectBarcodesRequest()
  req.symbologies = [.qr]
  let handler = VNImageRequestHandler(url: URL(fileURLWithPath: path), options: [:])
  try handler.perform([req])
  for obs in req.results ?? [] {
    if let s = obs.payloadStringValue, !s.isEmpty {
      payloads.append(s)
    }
  }
}
let out = try JSONSerialization.data(withJSONObject: payloads, options: [])
FileHandle.standardOutput.write(out)
"""
    cache_dir = Path(tempfile.gettempdir()) / "abex_swift_mod_cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["swift", "-module-cache-path", str(cache_dir), "-", *[str(p) for p in image_paths]],
        input=swift_code,
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Apple Vision QR decode failed: {proc.stderr.strip()}")
    return list(json.loads(proc.stdout))


def _decode_with_python_libs(image_paths: list[Path]) -> list[str]:
    payloads: list[str] = []
    try:
        import cv2  # type: ignore

        detector = cv2.QRCodeDetector()
        for p in image_paths:
            img = cv2.imread(str(p))
            if img is None:
                continue
            val, _pts, _ = detector.detectAndDecode(img)
            if val:
                payloads.append(val)
        if payloads:
            return payloads
    except ImportError:
        pass

    try:
        from PIL import Image  # type: ignore
        from pyzbar.pyzbar import decode as zbar_decode  # type: ignore

        for p in image_paths:
            with Image.open(p) as im:
                for res in zbar_decode(im):
                    payloads.append(res.data.decode("utf-8"))
        if payloads:
            return payloads
    except ImportError:
        pass

    return payloads


def _classify_payloads(raw_payloads: list[str]) -> dict[str, Any]:
    bundle: dict[str, Any] = {}
    for raw in raw_payloads:
        obj = json.loads(raw)
        venue = str(obj.get("venue", "")).lower()
        if venue == "deribit" or "clientId" in obj:
            bundle["deribit"] = obj
        elif venue == "binance" or "apiKey" in obj:
            bundle["binance"] = obj
    return bundle


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    default_pdf = repo_root.parent / "ABEX Take-Home V5.pdf"
    default_out = repo_root / "config" / "credentials.local.json"

    parser = argparse.ArgumentParser(
        description="Decode testnet QR credentials from PDF page 7 into config/credentials.local.json"
    )
    parser.add_argument("--pdf", type=Path, default=default_pdf, help="Path to take-home PDF")
    parser.add_argument("--page", type=int, default=7, help="1-based PDF page containing QR codes")
    parser.add_argument("--out", type=Path, default=default_out, help="Output JSON path (gitignored)")
    args = parser.parse_args()

    if not args.pdf.exists():
        print(f"ERROR: PDF not found at {args.pdf}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="abex_qr_") as tmp:
        imgs = _extract_pdf_page_images(args.pdf, args.page, Path(tmp))
        if not imgs:
            print(f"ERROR: No image XObjects found on page {args.page}", file=sys.stderr)
            return 1

        payloads = _decode_with_python_libs(imgs)
        if not payloads:
            payloads = _decode_with_macos_vision(imgs)

        if not payloads:
            print(
                "ERROR: Unable to decode QR codes. Install 'opencv-python'/'pyzbar' or run on macOS with Xcode Swift.",
                file=sys.stderr,
            )
            return 1

        bundle = _classify_payloads(payloads)
        missing = [v for v in ("deribit", "binance") if v not in bundle]
        if missing:
            print(f"ERROR: Missing expected venue QR payloads: {missing}", file=sys.stderr)
            return 1

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(args.out, stat.S_IRUSR | stat.S_IWUSR)

    print(f"Wrote {args.out} (chmod 0600). Decoded venues:")
    for venue_name in ("deribit", "binance"):
        v = bundle[venue_name]
        print(
            f"  - {venue_name}: env={v.get('environment')} keyType={v.get('keyType')} "
            f"rest={v.get('rest')} ws={v.get('ws')} key_len={len(str(v.get('privateKey', '')))}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
