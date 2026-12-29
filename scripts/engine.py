"""Prepares the analysis engine in the "engine" folder.

Downloads the official Ghidra release, checks it, leaves out what the app does not use, builds our
version of the decompiler, adds our bridge and makes a small Java runtime. Needs a JDK 25 in JAVA_HOME
and a C++ compiler.

    python scripts/engine.py
"""

import argparse
import hashlib
import os
import platform
import shutil
import stat
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

import decompiler

RELEASE = (
    "https://github.com/NationalSecurityAgency/ghidra/releases/download/"
    "Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip"
)
SHA256 = "2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67"

TOP = Path(__file__).resolve().parents[1]
WINDOWS = os.name == "nt"
PLATFORM = {"Windows": "win_x86_64", "Linux": "linux_x86_64"}.get(platform.system())

KEPT = [
    "Ghidra",
    "GPL",
    "LICENSE",
    "licenses",
    "support/launch.properties",
]

# Modules that neither the app nor the analyzers use. Check the dependencies again when moving to
# another Ghidra version: SARIF is why two of the debugger modules stay.
UNUSED = [
    "Ghidra/Debug",
    "Ghidra/Features/BSim",
    "Ghidra/Features/BSimFeatureVisualizer",
    "Ghidra/Features/Decompiler/src",
    "Ghidra/Features/GhidraServer",
    "Ghidra/Features/PyGhidra",
    "Ghidra/Features/SystemEmulation",
    "Ghidra/Features/VersionTrackingBSim",
]
NEEDED = ["Ghidra/Debug/Debugger-isf", "Ghidra/Debug/ProposedUtils"]

# java.se covers the engine. The rest is reached by reflection or needed to compile user scripts.
JAVA_MODULES = [
    "java.se",
    "jdk.charsets",
    "jdk.compiler",
    "jdk.crypto.ec",
    "jdk.localedata",
    "jdk.management",
    "jdk.net",
    "jdk.unsupported",
    "jdk.zipfs",
]


def digest(file: Path) -> str:
    with open(file, "rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def download() -> Path:
    file = TOP / ".cache" / RELEASE.rsplit("/", 1)[1]
    if not file.is_file():
        file.parent.mkdir(exist_ok=True)
        partial = file.with_suffix(".part")
        print(f"Downloading {file.name} (570 MB)", flush=True)
        with urllib.request.urlopen(RELEASE, timeout=60) as source, open(partial, "wb") as out:
            shutil.copyfileobj(source, out, 1 << 20)
        partial.replace(file)
    return file


def is_under(path: PurePosixPath, folders: list[str]) -> bool:
    return any(path.is_relative_to(folder) for folder in folders)


def is_wanted(path: PurePosixPath) -> bool:
    if not is_under(path, KEPT) or path.name.endswith("-src.zip"):
        return False
    if is_under(path, UNUSED) and not is_under(path, NEEDED):
        return False
    # Native helpers live in os/<platform>; the ones for other systems are of no use here.
    folders = path.parts[:-1]
    if "os" in folders[:-1]:
        return folders[folders.index("os") + 1] == PLATFORM
    return True


def unpack(archive: Path, target: Path) -> None:
    with zipfile.ZipFile(archive) as release:
        for entry in release.infolist():
            path = PurePosixPath(*PurePosixPath(entry.filename).parts[1:])
            if entry.is_dir() or not path.parts or not is_wanted(path):
                continue
            if path.is_absolute() or ".." in path.parts:
                sys.exit(f"Refusing to unpack {entry.filename}")
            file = target / path
            file.parent.mkdir(parents=True, exist_ok=True)
            with release.open(entry) as source, open(file, "wb") as out:
                shutil.copyfileobj(source, out)
            if (mode := entry.external_attr >> 16) and not WINDOWS:
                file.chmod(stat.S_IMODE(mode))


def unpack_decompiler(archive: Path) -> None:
    """Puts the source of the decompiler where scripts/decompiler.py looks for it."""
    shutil.rmtree(decompiler.ORIGINAL, ignore_errors=True)
    start = PurePosixPath(decompiler.SOURCE)
    with zipfile.ZipFile(archive) as release:
        for entry in release.infolist():
            path = PurePosixPath(*PurePosixPath(entry.filename).parts[1:])
            if entry.is_dir() or not path.is_relative_to(start) or ".." in path.parts:
                continue
            file = decompiler.ORIGINAL / path.relative_to(start)
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(release.read(entry))


def java_tool(name: str) -> Path:
    home = os.environ.get("JAVA_HOME") or sys.exit("Set JAVA_HOME to a JDK 25")
    return Path(home, "bin", name + (".exe" if WINDOWS else ""))


def correct_x86(engine: Path) -> None:
    """Changes the description of the x86 instructions and compiles it again."""
    for name in ["windows-fastfail", "sse-instructions"]:
        decompiler.apply_patch(name, engine)
    languages = engine / "Ghidra/Processors/x86/data/languages"

    def compile_one(name: str) -> None:
        done = subprocess.run(
            [
                java_tool("java"),
                "-Djava.system.class.loader=ghidra.GhidraClassLoader",
                "-Xmx2g",
                "-cp", engine / "Ghidra/Framework/Utility/lib/Utility.jar",
                "ghidra.Ghidra",
                "ghidra.pcodeCPort.slgh_compile.SleighCompileLauncher",
                languages / f"{name}.slaspec",
                languages / f"{name}.sla",
            ],
            capture_output=True, text=True, errors="replace",
        )  # fmt: skip
        if done.returncode != 0:
            sys.exit(f"{done.stdout[-3000:]}{done.stderr[-3000:]}\nCould not compile {name}")

    for name in ["x86", "x86-64"]:
        (languages / f"{name}.sla").unlink()
        compile_one(name)
        if not (languages / f"{name}.sla").is_file():
            sys.exit(f"{name}.sla was not made")


def build_bridge(engine: Path) -> None:
    """Compiles our Java code against the engine and installs it as one more Ghidra module."""
    module = engine / "Ghidra/Features/RustBridge"
    classes = TOP / "target" / "bridge"
    shutil.rmtree(classes, ignore_errors=True)
    classes.mkdir(parents=True)
    (module / "lib").mkdir(parents=True, exist_ok=True)
    (module / "Module.manifest").touch()
    libraries = sorted({str(jar.parent / "*") for jar in engine.glob("Ghidra/*/*/lib/*.jar")})
    subprocess.run(
        [
            java_tool("javac"),
            "-encoding", "UTF-8",
            "-Xlint:all,-processing,-classfile,-path",
            "-proc:none",
            "-cp", os.pathsep.join(libraries),
            "-d", classes,
            *sorted((TOP / "bridge/src/main/java").rglob("*.java")),
        ],
        check=True,
    )
    jar = module / "lib/RustBridge.jar"
    subprocess.run([java_tool("jar"), "--create", "--file", jar, "-C", classes, "."], check=True)


def make_runtime(target: Path) -> None:
    subprocess.run(
        [
            java_tool("jlink"),
            "--add-modules", ",".join(JAVA_MODULES),
            "--include-locales=en",
            "--strip-debug",
            "--no-header-files",
            "--no-man-pages",
            "--compress=zip-6",
            "--output", target,
        ],
        check=True,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--archive", type=Path, help="use this copy of the Ghidra release")
    parser.add_argument("--bridge", action="store_true", help="only rebuild the bridge")
    options = parser.parse_args()
    if PLATFORM is None:
        sys.exit("Only Windows and Linux are supported so far")

    engine = TOP / "engine"
    if options.bridge:
        build_bridge(engine)
        return

    archive = options.archive or download()
    if digest(archive) != SHA256:
        sys.exit(f"{archive} is not the expected Ghidra release. Delete it and try again.")

    # Prepared beside the old engine and swapped in, so a failure leaves the old one working.
    new = TOP / "engine.new"
    shutil.rmtree(new, ignore_errors=True)
    print("Unpacking the engine", flush=True)
    unpack(archive, new)
    unpack_decompiler(archive)
    print("Building the decompiler", flush=True)
    decompiler.build(new)
    correct_x86(new)
    print("Building the bridge", flush=True)
    build_bridge(new)
    print("Making the Java runtime", flush=True)
    make_runtime(new / "jre")
    if engine.exists():
        shutil.rmtree(engine)
    new.rename(engine)
    print(f"Ready: {engine}")


if __name__ == "__main__":
    main()
