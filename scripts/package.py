"""Puts the built app and the engine into one folder and archives it, with a list of the files.

Updates use the list to download only what has changed. It says where in the archive the compressed
content of each file is, so both kinds of archive have every file compressed on its own.

    python scripts/package.py RustGhidra-0.1.0-windows-x64
"""

import gzip
import hashlib
import io
import json
import os
import shutil
import struct
import sys
import tarfile
import zipfile
from pathlib import Path

TOP = Path(__file__).resolve().parents[1]
WINDOWS = os.name == "nt"
# How they are called here, and in the package.
PROGRAMS = (
    {"rustghidra.exe": "RustGhidra.exe", "rustghidra-mcp.exe": "rustghidra-mcp.exe"}
    if WINDOWS
    else {"rustghidra": "rustghidra", "rustghidra-mcp": "rustghidra-mcp"}
)
# Without the version, because updates put new versions into the same folder.
FOLDER = "RustGhidra"


# Where the compressed content of each file starts in the archive, and how long it is.
Places = dict[Path, tuple[int, int]]


def make_zip(folder: Path, result: Path) -> Places:
    files = [file for file in sorted(folder.rglob("*")) if file.is_file()]
    with zipfile.ZipFile(result, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as out:
        for file in files:
            out.write(file, file.relative_to(folder.parent))
        entries = out.infolist()
    places = {}
    with result.open("rb") as raw:
        for file, entry in zip(files, entries, strict=True):
            # The name and more come before the content. Only the file itself says how long they are.
            raw.seek(entry.header_offset + 26)
            before = 30 + sum(struct.unpack("<HH", raw.read(4)))
            places[file] = (entry.header_offset + before, entry.compress_size)
    return places


def make_tar(folder: Path, result: Path) -> Places:
    places = {}
    with result.open("wb") as raw, tarfile.open(fileobj=io.BytesIO(), mode="w") as tar:
        fill = b""
        for file in [folder, *sorted(folder.rglob("*"))]:
            info = tar.gettarinfo(file, file.relative_to(folder.parent).as_posix())
            info.mtime = int(info.mtime)
            # Several gzip files in a row are one gzip file.
            raw.write(gzip.compress(fill + info.tobuf(), 6, mtime=0))
            fill = b""
            if file.is_file():
                content = gzip.compress(file.read_bytes(), 6, mtime=0)
                # It has 10 bytes before the content and 8 after it.
                places[file] = (raw.tell() + 10, len(content) - 18)
                raw.write(content)
                fill = bytes(-info.size % tarfile.BLOCKSIZE)
        raw.write(gzip.compress(fill + bytes(2 * tarfile.BLOCKSIZE), 6, mtime=0))
    return places


def describe(folder: Path, places: Places) -> str:
    files = []
    for file, (offset, length) in places.items():
        about = file.stat()
        files.append(
            {
                "path": file.relative_to(folder).as_posix(),
                "sha256": hashlib.sha256(file.read_bytes()).hexdigest(),
                "size": about.st_size,
                "modified": int(about.st_mtime),
                "program": bool(about.st_mode & 0o111),
                "offset": offset,
                "length": length,
            }
        )
    return json.dumps(files, separators=(",", ":"))


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    folder = TOP / "dist" / FOLDER
    if folder.exists():
        sys.exit(f"{folder} already exists")
    shutil.copytree(TOP / "engine", folder / "engine")
    for built, packed in PROGRAMS.items():
        shutil.copy2(TOP / "target/release" / built, folder / packed)
    # The licences travel with every copy.
    for name in ["LICENSE", "NOTICE", "README.md"]:
        shutil.copy2(TOP / name, folder)
    if not WINDOWS:
        shutil.copy2(TOP / "crates/app/icon/icon.png", folder)
        menu = shutil.copy2(TOP / "packaging/add-to-menu.sh", folder)
        os.chmod(menu, 0o755)
    name = sys.argv[1]
    result = folder.with_name(name + (".zip" if WINDOWS else ".tar.gz"))
    places = (make_zip if WINDOWS else make_tar)(folder, result)
    folder.with_name(name + ".files.json").write_text(describe(folder, places), "utf-8")
    print(f"{result}: {result.stat().st_size / 1e6:.0f} MB")


if __name__ == "__main__":
    main()
