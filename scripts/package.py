"""Puts the built app and the engine into one folder and archives it.

    python scripts/package.py rustGhidra-0.1.0-windows-x64
"""

import os
import shutil
import sys
import tarfile
import zipfile
from pathlib import Path

TOP = Path(__file__).resolve().parents[1]
WINDOWS = os.name == "nt"
PROGRAMS = ["rustghidra", "rustghidra-mcp"]


def archive(folder: Path) -> Path:
    if WINDOWS:
        result = folder.with_name(folder.name + ".zip")
        with zipfile.ZipFile(result, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as out:
            for file in sorted(folder.rglob("*")):
                if file.is_file():
                    out.write(file, file.relative_to(folder.parent))
    else:
        result = folder.with_name(folder.name + ".tar.gz")
        with tarfile.open(result, "w:gz", compresslevel=6) as out:
            out.add(folder, folder.name)
    return result


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    folder = TOP / "dist" / sys.argv[1]
    if folder.exists():
        sys.exit(f"{folder} already exists")
    shutil.copytree(TOP / "engine", folder / "engine")
    for program in PROGRAMS:
        shutil.copy2(TOP / "target/release" / (program + (".exe" if WINDOWS else "")), folder)
    # The licences travel with every copy.
    for name in ["LICENSE", "NOTICE", "README.md"]:
        shutil.copy2(TOP / name, folder)
    if not WINDOWS:
        shutil.copy2(TOP / "crates/app/icon/icon.png", folder)
        menu = shutil.copy2(TOP / "packaging/add-to-menu.sh", folder)
        os.chmod(menu, 0o755)
    result = archive(folder)
    print(f"{result}: {result.stat().st_size / 1e6:.0f} MB")


if __name__ == "__main__":
    main()
