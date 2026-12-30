"""Makes the Windows installer from what scripts/package.py has put into dist/RustGhidra.

    python scripts/installer.py RustGhidra-0.1.0-windows-x64
    python scripts/installer.py RustGhidra-0.1.0-windows-x64 --test

With --test, it installs the result into a temporary folder and removes it again.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
import urllib.request
import winreg
from pathlib import Path

TOP = Path(__file__).resolve().parents[1]

# The official release of Inno Setup.
RELEASE = (
    "https://github.com/jrsoftware/issrc/releases/download/is-7_1_1/innosetup-7.1.1-x64.exe"
)
SHA256 = "8a5a6711c3766a6e5fb74f280ba0e3551e719ce94538d901fdbd1f8f9920b3f0"

QUIET = ["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"]
INSTALLED = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\RustGhidra_is1"
CLASSES = r"Software\Classes"


def compiler() -> Path:
    """Unpacks Inno Setup into the cache. Nothing is installed."""
    setup = TOP / ".cache" / RELEASE.rsplit("/", 1)[1]
    folder = setup.with_suffix("")
    program = folder / "ISCC.exe"
    if not program.is_file():
        setup.parent.mkdir(exist_ok=True)
        with urllib.request.urlopen(RELEASE, timeout=60) as source:
            content = source.read()
        if hashlib.sha256(content).hexdigest() != SHA256:
            raise SystemExit(f"{RELEASE} is not the expected file")
        setup.write_bytes(content)
        subprocess.run([setup, "/PORTABLE=1", "/CURRENTUSER", *QUIET, f"/DIR={folder}"], check=True)
    return program


def make(name: str) -> Path:
    version = name.split("-")[1]
    subprocess.run(
        [
            compiler(), "/Qp",
            f"/DVersion={version}",
            f"/F{name}-setup",
            TOP / "packaging/installer.iss",
        ],
        check=True,
    )  # fmt: skip
    return TOP / "dist" / f"{name}-setup.exe"


def value(path: str, name: str = "") -> str | None:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
            return winreg.QueryValueEx(key, name)[0]
    except FileNotFoundError:
        return None


def check(right: bool, what: str) -> None:
    if not right:
        raise SystemExit(f"FAILED: {what}")
    print(f"ok: {what}", flush=True)


def test(setup: Path, files: list[dict]) -> None:
    if value(INSTALLED, "InstallLocation"):
        raise SystemExit("RustGhidra is installed here. The test would remove it.")
    room = Path(tempfile.mkdtemp(prefix="rustghidra setup é "))
    app = room / "my apps" / "RustGhidra"
    menu = Path(os.environ["APPDATA"], r"Microsoft\Windows\Start Menu\Programs\RustGhidra.lnk")
    verb = rf"{CLASSES}\SystemFileAssociations\.exe\shell\RustGhidra\command"

    def install() -> int:
        done = subprocess.run([setup, *QUIET, "/TASKS=openwith", f"/DIR={app}", "/LOG"])
        return done.returncode

    def is_whole() -> bool:
        def digest(file: Path) -> str:
            return hashlib.sha256(file.read_bytes()).hexdigest()

        wrong = [f["path"] for f in files if digest(app / f["path"]) != f["sha256"]]
        there = {f.relative_to(app).as_posix() for f in app.rglob("*") if f.is_file()}
        more = there - {f["path"] for f in files} - {"unins000.exe", "unins000.dat"}
        print(*wrong[:5], *sorted(more)[:5], end="")
        return not wrong and not more

    def uninstall() -> None:
        subprocess.run([app / "unins000.exe", *QUIET])
        # A copy of it does the work, and goes on for a moment.
        for _ in range(100):
            if not (app / "unins000.exe").exists():
                break
            time.sleep(0.1)

    try:
        check(install() == 0 and is_whole(), "it installs everything")
        check(menu.is_file(), "it is in the start menu")
        command = f'"{app}\\RustGhidra.exe" "%1"'
        check(value(verb) == command, "programs can be opened with a right click")
        java = subprocess.run([app / "engine/jre/bin/java.exe", "-version"], capture_output=True)
        check(java.returncode == 0, "the engine's Java runs")

        (app / "engine/from an old version").write_text("old")
        (app / "update/0.0.1").mkdir(parents=True)
        check(install() == 0 and is_whole(), "it replaces another version, without its leftovers")

        with open(app / "engine/LICENSE", "rb"):
            check(install() != 0, "it does nothing while the app is in use")
            subprocess.run([app / "unins000.exe", *QUIET])
            time.sleep(6)
            check(is_whole(), "and neither does the uninstaller")

        (app / "engine/from an update").write_text("new")
        (app / "my notes.txt").write_text("mine")
        uninstall()
        left = [f.name for f in app.rglob("*")]
        check(left == ["my notes.txt"], f"it removes all but what is not ours: {left}")
        check(not menu.exists() and not value(verb), "the menus are as they were")
        check(not value(INSTALLED, "DisplayName"), "Windows has forgotten it")
    finally:
        if (app / "unins000.exe").exists():
            uninstall()
        shutil.rmtree(room, ignore_errors=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("name", help="what the package is called")
    parser.add_argument("--test", action="store_true", help="also install it and remove it again")
    options = parser.parse_args()
    setup = make(options.name)
    print(f"{setup}: {setup.stat().st_size / 1e6:.0f} MB", flush=True)
    if options.test:
        list_of_files = TOP / "dist" / f"{options.name}.files.json"
        test(setup, json.loads(list_of_files.read_text("utf-8")))


if __name__ == "__main__":
    main()
