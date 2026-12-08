"""Install (or update) the toolkit into a project.

Always replaced - toolkit code, never edited per project:
  <project>/fuzz, <project>/fuzzer/lib/, <project>/fuzzer/README.md,
  <project>/fuzzer/project.toml.example
Added only when missing - the project's own from then on:
  <project>/fuzzer/plans/*.plan   (--plans overwrites the toolkit's names; a
                                   project's extra plans are never touched)
  <project>/fuzzer/project.toml   (converted from a v1 project.conf when there
                                   is one, else project.toml.example)
  <project>/fuzzer/.gitignore, <project>/fuzzer/seeds/
  <project>/$HARNESS_DIR/         (the harness template: CMakeLists.txt, main.c)

A v1 install is upgraded in place: fuzzer/lib/*.sh goes with the rest of
fuzzer/lib, project.conf.example is removed, project.conf is converted and
then left where it is (v2 does not read it).
"""

import shutil
import tempfile
from pathlib import Path

from .. import config, log
from ..log import Die
from ..util import version_key

NAME = "install"
HELP = "install or update the toolkit in a project: install [--plans] DIR"
DESCRIPTION = __doc__

PKG = Path(__file__).resolve().parent.parent
DATA = PKG / "data"
_IGNORE = shutil.ignore_patterns("__pycache__", "*.pyc")


def configure(p) -> None:
    p.add_argument("project", type=Path, metavar="DIR")
    p.add_argument("--plans", action="store_true", help="also overwrite the stock plans")


def _say(dst: Path, what: str, path: Path) -> None:
    try:
        shown = path.relative_to(dst)
    except ValueError:
        shown = path
    print(f"  {what:<8} {shown}{'/' if path.is_dir() else ''}")


def install(dst: Path, plans: bool = False, out=print) -> bool:
    """Install into dst; True for a fresh install (a harness was added)."""
    dst = dst.resolve()
    if not dst.is_dir():
        raise Die(f"no such directory: {dst}")
    if PKG.parent.parent == dst or (dst / "src" / "afl_toolkit") == PKG:
        raise Die("refusing to install the toolkit into its own source tree")
    fuzzer = dst / "fuzzer"
    (fuzzer / "plans").mkdir(parents=True, exist_ok=True)
    (fuzzer / "seeds").mkdir(parents=True, exist_ok=True)

    wrapper = dst / "fuzz"
    shutil.copyfile(DATA / "fuzz", wrapper)
    wrapper.chmod(0o755)
    _say(dst, "updated", wrapper)

    # Staged first: an update run from the very copy it replaces
    # (./fuzz install .) must not delete its own sources halfway.
    with tempfile.TemporaryDirectory(prefix="afl-toolkit-", dir=fuzzer) as tmp:
        stage = Path(tmp) / "lib"
        stage.mkdir()
        shutil.copytree(PKG, stage / "afl_toolkit", ignore=_IGNORE)
        lib = fuzzer / "lib"
        if lib.exists():
            shutil.rmtree(lib)
        stage.rename(lib)
    _say(dst, "updated", fuzzer / "lib")

    shutil.copyfile(DATA / "README.md", fuzzer / "README.md")
    _say(dst, "updated", fuzzer / "README.md")
    shutil.copyfile(DATA / "project.toml.example", fuzzer / "project.toml.example")
    _say(dst, "updated", fuzzer / "project.toml.example")
    old_example = fuzzer / "project.conf.example"
    if old_example.exists():
        old_example.unlink()
        _say(dst, "removed", old_example)

    for plan in sorted((DATA / "plans").glob("*.plan"), key=lambda p: version_key(p.name)):
        target = fuzzer / "plans" / plan.name
        if not target.exists():
            shutil.copyfile(plan, target)
            _say(dst, "added", target)
        elif plans:
            shutil.copyfile(plan, target)
            _say(dst, "updated", target)
        else:
            _say(dst, "kept", target)

    gitignore = fuzzer / ".gitignore"
    if not gitignore.exists():
        shutil.copyfile(DATA / "gitignore", gitignore)
        _say(dst, "added", gitignore)
    else:
        have = gitignore.read_text().splitlines()
        missing = [ln for ln in (DATA / "gitignore").read_text().splitlines() if ln not in have]
        if missing:
            text = gitignore.read_text()
            gitignore.write_text(text + ("" if text.endswith("\n") or not text else "\n")
                                 + "\n".join(missing) + "\n")  # fmt: skip
            _say(dst, "updated", gitignore)
        else:
            _say(dst, "kept", gitignore)

    toml = fuzzer / "project.toml"
    conf = fuzzer / "project.conf"
    if toml.exists():
        _say(dst, "kept", toml)
    elif conf.exists():
        settings, leftovers = config.convert_project_conf(conf.read_text())
        header = (
            "# fuzzer/project.toml - converted from the v1 project.conf.\n"
            "# Every key: project.toml.example. project.conf is no longer read.\n"
        )
        toml.write_text(config.render_toml(settings, header, leftovers))
        _say(dst, "added", toml)
        log.info(f"converted {conf.name} -> {toml.name}: {', '.join(settings) or 'nothing set'}")
        for line in leftovers:
            log.warn(f"not converted, redo by hand in project.toml: {line}")
    else:
        shutil.copyfile(DATA / "project.toml.example", toml)
        _say(dst, "added", toml)

    harness_dir = config.read_toml(toml).get("HARNESS_DIR", "src/fuzz")
    harness = dst / harness_dir
    fresh = False
    if (harness / "CMakeLists.txt").exists():
        _say(dst, "kept", harness)
    else:
        harness.mkdir(parents=True, exist_ok=True)
        for f in sorted((DATA / "harness").iterdir()):
            if not (harness / f.name).exists():
                shutil.copyfile(f, harness / f.name)
        _say(dst, "added", harness)
        fresh = True

    if not fresh:
        out("\nUpdated. Rebuild: ./fuzz build")
    else:
        out(
            f"\nNext, in {dst}:\n"
            "  1. fuzzer/project.toml   - project name, variants, flag prefix, job cap\n"
            f"  2. {harness_dir}/         - point CMakeLists.txt at the target, fill the TODOs\n"
            "  3. fuzzer/seeds/<group>/ - a few inputs, each with the flag prefix\n"
            "  4. ./fuzz deps && ./fuzz build && FUZZ_GROUP=<group> ./fuzz run"
        )
    return fresh


def run(args, ctx) -> int:
    install(args.project, args.plans)
    return 0


def main(argv: list[str] | None = None) -> int:
    """`afl-toolkit` - the installer's own entry point, from the source tree:
    afl-toolkit install [--plans] DIR (or any ./fuzz command, with FUZZ_ROOT)."""
    from ..cli import main as cli_main

    return cli_main(argv)
