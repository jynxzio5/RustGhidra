"""Builds our version of the decompiler, a C++ program that the engine starts.

It is Ghidra's source with the patches and files in the "decompiler" folder. scripts/engine.py does
this as well, so it is only needed after changing something there.

    python scripts/decompiler.py           rebuild it and put it into "engine"
    python scripts/decompiler.py --test    compare it with the original in Ghidra's own tests
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

TOP = Path(__file__).resolve().parents[1]
WINDOWS = os.name == "nt"
OURS = TOP / "decompiler"
WORK = TOP / "target" / "decompiler"
ORIGINAL = WORK / "original"
PATCHED = WORK / "patched"

# Where the source is in the Ghidra release, and the program in the engine.
SOURCE = "Ghidra/Features/Decompiler/src/decompile"
PROGRAM = "Ghidra/Features/Decompiler/os/" + (
    "win_x86_64/decompile.exe" if WINDOWS else "linux_x86_64/decompile"
)

# In this order. Together with our own files, they make up the difference to the original.
PATCHES = [
    "large-functions", "same-result", "vector-lanes", "jump-tables-only", "unused-parameters",
    "memory-loops", "whole-values", "switch-limits", "broken-code",
]  # fmt: skip

ZLIB = ["adler32", "deflate", "inffast", "inflate", "inftrees", "trees", "zutil"]
TEST_PROGRAM = [
    "callgraph", "ifacedecomp", "ifaceterm", "inject_sleigh", "interface", "libdecomp",
    "loadimage_xml", "raw_arch", "sleigh_arch", "test", "testfunction", "xml_arch",
]  # fmt: skip

DEFINES = ["LOCAL_ZLIB", "NO_GZIP", "NDEBUG"]


def apply_patch(name: str, root: Path, prefix: str = "") -> None:
    """Applies a patch from the "decompiler" folder. Every line has to match, since the files that
    it was made for are known exactly. The paths in it start with the given prefix."""
    lines = (OURS / f"{name}.patch").read_text(encoding="utf-8").splitlines(keepends=True)
    starts = [i for i, line in enumerate(lines) if line.startswith("--- a/")]
    for start, end in zip(starts, starts[1:] + [len(lines)]):
        file = root / lines[start][6:].strip().removeprefix(prefix)
        old = file.read_text(encoding="utf-8").splitlines(keepends=True)
        new, position = [], 0
        for line in lines[start + 2 : end]:
            if line.startswith("@@"):
                first = int(re.match(r"@@ -(\d+)", line)[1]) - 1
                new += old[position:first]
                position = first
                continue
            if line[0] in " -":
                if position >= len(old) or old[position] != line[1:]:
                    sys.exit(f"{name}.patch does not fit line {position + 1} of {file}")
                position += 1
            if line[0] in " +":
                new.append(line[1:])
        file.write_text("".join(new + old[position:]), encoding="utf-8", newline="\n")


def update(source: Path, target: Path) -> None:
    """Makes the target the same as the source, but does not touch files that already are."""
    for file in source.rglob("*"):
        copy = target / file.relative_to(source)
        if file.is_file() and not (copy.is_file() and copy.read_bytes() == file.read_bytes()):
            copy.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(file, copy)
    for copy in list(target.rglob("*")):
        if copy.is_file() and not (source / copy.relative_to(target)).is_file():
            copy.unlink()


def prepare() -> None:
    if not ORIGINAL.is_dir():
        sys.exit("The source is missing. Run scripts/engine.py first.")
    new = WORK / "new"
    shutil.rmtree(new, ignore_errors=True)
    shutil.copytree(ORIGINAL, new)
    for name in PATCHES:
        apply_patch(name, new, SOURCE + "/")
    for file in OURS.glob("*.[ch][ch]"):
        shutil.copy(file, new / "cpp")
    update(new, PATCHED)
    shutil.rmtree(new)


def listed(source: Path, *names: str) -> list[str]:
    """The files that Ghidra's own makefile lists under the given names."""
    makefile = (source / "cpp/Makefile").read_text(encoding="utf-8").replace("\\\n", " ")
    found = [re.search(rf"^{name}=(.*)$", makefile, re.M)[1].split() for name in names]
    return [word for words in found for word in words if not word.startswith("$")]


def visual_studio() -> dict[str, str]:
    """The environment that the Visual C++ compiler needs."""
    if shutil.which("cl") and "INCLUDE" in os.environ:
        return dict(os.environ)
    programs = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
    finder = programs / "Microsoft Visual Studio/Installer/vswhere.exe"
    needed = "Microsoft.VisualStudio.Component.VC.Tools.x86.x64"
    found = ""
    if finder.is_file():
        command = [finder, "-latest", "-products", "*", "-requires", needed]
        command += ["-property", "installationPath"]
        found = subprocess.run(command, capture_output=True, text=True, check=True).stdout.strip()
    if not found:
        sys.exit("Install the C++ tools of Visual Studio first")
    setup = Path(found, "VC/Auxiliary/Build/vcvars64.bat")
    shown = subprocess.run(
        f'cmd /s /c ""{setup}" >nul 2>&1 && set"', capture_output=True, text=True, check=True
    ).stdout
    pairs = (line.split("=", 1) for line in shown.splitlines() if "=" in line[1:])
    return {name.upper(): value for name, value in pairs}


class Compiler:
    def __init__(self) -> None:
        self.environment = visual_studio() if WINDOWS else dict(os.environ)

    def run(self, command: list, folder: Path) -> None:
        if WINDOWS:  # Without its environment, a program is looked up in the one of Python
            command[0] = shutil.which(command[0], path=self.environment["PATH"]) or command[0]
        done = subprocess.run(
            command, cwd=folder, env=self.environment, capture_output=True, text=True
        )
        if done.returncode != 0:
            sys.exit(f"{done.stdout[-4000:]}{done.stderr[-4000:]}\n{command[0]} failed")

    def compile(self, files: list[Path], folder: Path, include: Path) -> list[Path]:
        """Compiles what has changed since the last time."""
        folder.mkdir(parents=True, exist_ok=True)
        results = {file: folder / f"{file.stem}{'.obj' if WINDOWS else '.o'}" for file in files}
        headers = [h.stat().st_mtime for h in include.parent.rglob("*.h*")]
        old = [
            file
            for file, result in results.items()
            if not result.is_file()
            or result.stat().st_mtime < max(file.stat().st_mtime, *headers)
        ]
        if old and WINDOWS:
            options = ["/nologo", "/c", "/MP", "/O2", "/EHsc", "/std:c++14", "/w", "/D_WINDOWS"]
            options += [f"/D{name}" for name in DEFINES] + [f'/I"{include}"', "/Fo.\\"]
            listing = folder / "files.txt"
            listing.write_text("\n".join(options + [f'"{file}"' for file in old]))
            self.run(["cl", f"@{listing.name}"], folder)
        elif old:
            options = ["-O2", "-w", "-DLINUX", "-D_LINUX", *(f"-D{name}" for name in DEFINES)]

            def one(file: Path) -> None:
                start = ["cc"] if file.suffix == ".c" else ["c++", "-std=c++14"]
                where = ["-I", include, "-c", file, "-o", results[file]]
                self.run([*start, *options, *where], folder)

            with ThreadPoolExecutor(os.cpu_count()) as pool:
                list(pool.map(one, old))
        return list(results.values())

    def link(self, objects: list[Path], program: Path) -> None:
        program.parent.mkdir(parents=True, exist_ok=True)
        if WINDOWS:
            listing = program.with_suffix(".txt")
            options = ["/nologo", "/OPT:REF", "/OPT:ICF", "/STACK:8000000", f'/OUT:"{program}"']
            listing.write_text("\n".join(options + [f'"{file}"' for file in objects]))
            self.run(["link", f"@{listing}"], program.parent)
        else:
            # Not every system has the C++ library that this was built with.
            library = ["-static-libstdc++", "-static-libgcc"]
            self.run(["c++", "-s", *library, "-o", program, *objects], program.parent)


def sources(source: Path, *lists: str) -> list[Path]:
    names = listed(source, "CORE", "DECCORE", *lists)
    names += [file.stem for file in OURS.glob("*.cc") if (source / "cpp" / file.name).is_file()]
    return [source / f"cpp/{name}.cc" for name in names] + [source / f"zlib/{z}.c" for z in ZLIB]


def build(engine: Path) -> None:
    prepare()
    compiler = Compiler()
    objects = compiler.compile(sources(PATCHED, "GHIDRA"), WORK / "objects", PATCHED / "cpp")
    program = WORK / "bin" / Path(PROGRAM).name
    compiler.link(objects, program)
    shutil.copy(program, engine / PROGRAM)


def failures(program: Path, engine: Path) -> set[str]:
    done = subprocess.run(
        [program, "-sleighpath", engine, "-path", ORIGINAL / "datatests"],
        capture_output=True, text=True, errors="replace",
    )  # fmt: skip
    totals = re.findall(r"^(\d+)/\d+ tests passed|^Total passing tests = (\d+)",
                        done.stderr + done.stdout, re.M)  # fmt: skip
    if len(totals) != 2 or any(int(unit or data) == 0 for unit, data in totals):
        sys.exit(f"{(done.stdout + done.stderr)[-3000:]}\n{program.name} did not run all tests")
    found, name = set(), ""
    for line in done.stderr.splitlines():
        if line.startswith("testing : "):
            name = line[10:].removesuffix(" ...")
        elif line.startswith("  fail"):
            found.add(name)
    for line in done.stdout.splitlines():
        if line.startswith(("FAIL -- ", "Error")):
            found.add(re.sub(r"\S*[/\\]", "", line.removeprefix("FAIL -- ")))
    passed = " + ".join(unit or data for unit, data in totals)
    print(f"{program.stem}: {passed} passed, {len(found)} failed", flush=True)
    return found


def own_tests(program: Path, engine: Path) -> bool:
    """Runs the tests in "decompiler/tests", for what the original does not do."""
    done = subprocess.run(
        [program, "-sleighpath", engine, "-path", OURS / "tests", "datatests"],
        capture_output=True, text=True, errors="replace",
    )  # fmt: skip
    total = re.search(r"^Total passing tests = (\d+)", done.stdout, re.M)
    passed = done.returncode == 0 and total is not None and int(total[1]) > 0
    print(f"{program.stem}: {total[1] if total else 0} of our own passed", flush=True)
    if not passed:
        print(f"{done.stdout[-6000:]}{done.stderr[-2000:]}")
    return passed


def test(engine: Path) -> None:
    """Ghidra's tests need parts that the release does not have, so not all of them can pass. What
    counts is that the same ones do as with the original."""
    prepare()
    compiler = Compiler()

    def compile_all(source: Path, folder: str) -> list[Path]:
        files = sources(source, "SLEIGH") + [source / f"cpp/{part}.cc" for part in TEST_PROGRAM]
        files += sorted((source / "unittests").glob("*.cc"))
        return compiler.compile(files, WORK / folder, source / "cpp")

    objects = {
        "original": compile_all(ORIGINAL, "objects-original"),
        "ours": compile_all(PATCHED, "objects"),
    }
    # The tests are small functions. This version takes the shortcuts for large ones in all of them.
    always = WORK / "always"
    always.mkdir(exist_ok=True)
    changed = []
    for file in (PATCHED / "cpp").glob("*.cc"):
        text = file.read_text(encoding="utf-8")
        new = re.sub(r"((?:GuardSelector::threshold|::large_function) = )\d+;", r"\g<1>0;", text)
        if new != text:
            changed.append(always / file.name)
            changed[-1].write_text(new, encoding="utf-8", newline="\n")
    if len(changed) != 3:
        sys.exit(f"Expected limits in 3 files, not in {len(changed)}")
    replaced = compiler.compile(changed, always, PATCHED / "cpp")
    names = {file.name for file in replaced}
    objects["always"] = [file for file in objects["ours"] if file.name not in names] + replaced

    programs = []
    for name, files in objects.items():
        programs.append(WORK / "bin" / (f"test-{name}" + (".exe" if WINDOWS else "")))
        compiler.link(files, programs[-1])
    with ThreadPoolExecutor() as pool:
        own = pool.map(lambda program: own_tests(program, engine), programs[1:])
        original, *others = pool.map(lambda program: failures(program, engine), programs)
    for program, found in zip(programs[1:], others):
        for name in sorted(found ^ original):
            print(f"{program.stem}: {name} {'fails' if name in found else 'passes'}, unlike before")
    if any(found != original for found in others) or not all(list(own)):
        sys.exit(1)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--test", action="store_true", help="run Ghidra's tests")
    options = parser.parse_args()
    (test if options.test else build)(TOP / "engine")


if __name__ == "__main__":
    main()
