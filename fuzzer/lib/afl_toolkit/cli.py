"""./fuzz <command> [options] - the dispatcher.

Every command answers -h before the configuration is read or a backend is
resolved, so help never pulls a docker image or builds anything.
"""

import argparse
import contextlib
import os
import sys
from collections.abc import Sequence
from functools import cached_property
from types import ModuleType

from . import __version__, backend, log
from .backend import Backend
from .config import Config
from .log import Die


class Ctx:
    """What a command runs against: the configuration and the backend, both
    created on first use."""

    def __init__(self, prog: str = "./fuzz", env: dict[str, str] | None = None, fuzz_root=None):
        self.prog = prog
        self._env = env
        self._fuzz_root = fuzz_root

    @cached_property
    def cfg(self) -> Config:
        cfg = Config.load(self._fuzz_root, self._env)
        cfg.report_warnings()
        return cfg

    @cached_property
    def backend(self) -> Backend:
        return backend.create(self.cfg)


def _modules() -> list[ModuleType]:
    from .commands import (
        build,
        clean,
        cmin,
        coverage,
        deps,
        grab,
        install,
        run,
        seeds,
        status,
        stop,
        triage,
        triage_all,
    )  # fmt: skip

    return [
        deps, build, seeds, run, status, stop, triage, triage_all, grab, cmin,
        coverage, clean, install,
    ]  # fmt: skip


EPILOG = """\
FUZZ_BACKEND=auto (the default) uses a local AFL++ when there is one and the
docker image otherwise, pulling it on first use; force one with
FUZZ_BACKEND=docker or FUZZ_BACKEND=host.

FUZZ_GROUP=<group> starts a campaign from fuzzer/seeds/<group> and names its
state, so groups run side by side; unset, it starts from one empty seed.
TC=<group function or test case> restricts the harness; unset, every test case
runs. The two are independent.

Common environment: FUZZ_BACKEND, FUZZ_GROUP, TC, JOBS, FUZZ_DIR.
Project settings: fuzzer/project.toml. Layout and plans: fuzzer/README.md."""


def build_parser(prog: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="AFL++ campaign toolkit - one entry point for the whole campaign.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"afl-toolkit {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>", title="commands")
    for mod in _modules():
        p = sub.add_parser(
            mod.NAME,
            help=mod.HELP,
            description=mod.DESCRIPTION,
            formatter_class=argparse.RawDescriptionHelpFormatter,
            prog=f"{prog} {mod.NAME}",
        )
        mod.configure(p)
        p.set_defaults(_module=mod)
    sub.add_parser("help", help="this text")
    return parser


def main(argv: Sequence[str] | None = None, env: dict[str, str] | None = None) -> int:
    prog = os.environ.get("FUZZ_PROG", "./fuzz")
    # Line by line even into a pipe or a tee, so stdout and stderr interleave
    # in the order they were written.
    with contextlib.suppress(AttributeError, ValueError):
        sys.stdout.reconfigure(line_buffering=True)
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser(prog)
    if not argv or argv[0] in ("help", "-h", "--help"):
        parser.print_help()
        return 0
    args = parser.parse_args(argv)
    mod = getattr(args, "_module", None)
    if mod is None:
        parser.print_help()
        return 0
    ctx = Ctx(prog, env)
    try:
        return int(mod.run(args, ctx) or 0)
    except Die as exc:
        log.err(str(exc))
        return 1
    except KeyboardInterrupt:
        print(file=sys.stderr)
        log.warn("interrupted")
        return 130
    except BrokenPipeError:
        # `./fuzz status | head`: the reader left; not an error worth a trace.
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        return 0
