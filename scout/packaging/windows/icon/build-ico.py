#!/usr/bin/env python3
"""Pack pre-rendered PNGs into the multi-resolution vulna.ico.

Windows has accepted PNG-compressed icon entries since Vista, and every platform
in the support matrix is well past that, so the PNGs are embedded as-is rather
than converted to BMP. See the README beside this file for how to render them.
"""

from __future__ import annotations

import pathlib
import struct
import sys

SIZES = (16, 32, 48, 64, 128, 256)


def build(source: pathlib.Path, target: pathlib.Path) -> None:
    images = []
    for size in SIZES:
        png = source / f"icon-{size}.png"
        if not png.exists():
            sys.exit(f"missing {png}; render the sizes first (see README.md)")
        images.append((size, png.read_bytes()))

    header = struct.pack("<HHH", 0, 1, len(images))
    # Every directory entry is 16 bytes; the image data follows all of them.
    offset = len(header) + 16 * len(images)
    entries, blobs = bytearray(), bytearray()
    for size, data in images:
        # 256 does not fit in the byte-wide dimension fields and is encoded as 0.
        dimension = 0 if size == 256 else size
        entries += struct.pack(
            "<BBBBHHII", dimension, dimension, 0, 0, 1, 32, len(data), offset
        )
        blobs += data
        offset += len(data)

    target.write_bytes(header + bytes(entries) + bytes(blobs))
    print(f"wrote {target} ({len(images)} sizes, {target.stat().st_size} bytes)")


if __name__ == "__main__":
    here = pathlib.Path(__file__).resolve().parent
    build(pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp"), here.parent / "vulna.ico")
