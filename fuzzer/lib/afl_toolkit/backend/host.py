"""AFL++ from a system (or $AFL_PATH) install, with the host's own paths and
taskset for core pinning."""

import contextlib
import os
import shutil
import signal
from collections.abc import Iterable, Sequence
from pathlib import Path

from .. import log
from ..collector import afl_processes, matches_out_dir
from .base import Backend, HostTool


def host_has_afl(env: dict[str, str] | os._Environ) -> bool:
    """Is there an afl-fuzz in $AFL_PATH or on PATH?"""
    afl_path = env.get("AFL_PATH")
    if afl_path and os.access(Path(afl_path) / "afl-fuzz", os.X_OK):
        return True
    return shutil.which("afl-fuzz", path=env.get("PATH")) is not None


class HostBackend(Backend):
    kind = "host"

    def __init__(self, cfg):
        super().__init__(cfg)
        self.path = cfg.env.get("PATH", os.defpath)
        afl_path = cfg.env.get("AFL_PATH")
        if afl_path:
            self.path = f"{afl_path}:{self.path}"

    def cpath(self, path: Path | str) -> str:
        return str(Path(path))

    def tool(self, name: str) -> str:
        return shutil.which(name, path=self.path) or name

    def command(
        self,
        argv: Sequence[str],
        *,
        name: str | None = None,
        cpuset: str | None = None,
        env: Iterable[str] = (),
        tty: bool = False,
        nice: bool = False,
    ) -> list[str]:
        """env(1) with TC and VERBOSE removed - the harness reads both, and a
        TC= left over from a triage session silently restricts every exec to
        one test case (measured: 159 edges instead of 3199) - then the
        assignments, then taskset for the core."""
        envs = [self._lane_tmpdir(e, name) for e in env] if name else list(env)
        if self.cfg.env.get("AFL_PATH"):
            envs.insert(0, f"PATH={self.path}")
        out = ["nice", "-n", "19"] if nice else []
        out += ["env", "-u", "TC", "-u", "VERBOSE", *envs]
        if cpuset:
            out += ["taskset", "-c", cpuset]
        return out + list(argv)

    def prepare(self, cmd: Sequence[str]) -> None:
        self.make_tmpdirs(cmd)

    @staticmethod
    def _lane_tmpdir(assignment: str, name: str) -> str:
        """AFL_TMPDIR per named instance: the host's /dev/shm is shared, and
        afl-fuzz refuses to start when $AFL_TMPDIR/.cur_input already exists -
        8 of 32 lanes of one campaign died of it at startup."""
        if not assignment.startswith("AFL_TMPDIR="):
            return assignment
        return f"AFL_TMPDIR={Path(assignment.removeprefix('AFL_TMPDIR=')) / name}"

    @staticmethod
    def make_tmpdirs(cmd: Sequence[str]) -> None:
        """Create the AFL_TMPDIR a command names - afl-fuzz does not."""
        for arg in cmd:
            if arg.startswith("AFL_TMPDIR="):
                path = Path(arg.removeprefix("AFL_TMPDIR="))
                try:
                    path.mkdir(parents=True, exist_ok=True)
                except OSError as exc:
                    log.warn(f"cannot create {path}: {exc}")

    # ── preparing it ──
    def describe(self) -> str:
        where = f"$AFL_PATH ({self.cfg.env['AFL_PATH']}), then PATH" if (
            self.cfg.env.get("AFL_PATH")) else "PATH"  # fmt: skip
        return f"host - AFL++ and the toolchain on {where}"

    def host_tools(self) -> list[HostTool]:
        return [
            HostTool("taskset", "FUZZ_BACKEND=host: core pinning"),
            HostTool("nice", "triage-all"),
            HostTool("env", "FUZZ_BACKEND=host"),
            HostTool("docker", "clean containers", optional=True),
        ]

    @property
    def symbolizer_override(self) -> str | None:
        return self.cfg.env.get("ASAN_SYMBOLIZER_PATH")

    # ── campaign lifecycle ──
    def _pids(self, every: bool = False) -> list[int]:
        dirs = [self.cfg.out_dir]
        if every:
            dirs += [p for p in self.cfg.state_root.glob("*") if p.is_dir()]
        return [pid for pid, argv in afl_processes() if any(matches_out_dir(argv, d) for d in dirs)]

    def running_instances(self, every: bool = False) -> int:
        return len(self._pids(every))

    def stop(self, force: bool, grace: int) -> None:
        out_dir = self.cfg.out_dir
        pids = self._pids()
        if not pids:
            log.warn(f"no afl-fuzz instances on {out_dir}")
            return
        log.info(f"stopping {len(pids)} instance(s)")
        self._signal(pids, signal.SIGINT)
        if self.wait_gone(self._pids, grace):
            return
        left = self._pids()
        if force:
            self._signal(left, signal.SIGKILL)
            log.warn(f"killed {len(left)} instance(s) that ignored SIGINT")
        else:
            log.warn(f"{len(left)} instance(s) still running after {grace} s - --force")

    @staticmethod
    def _signal(pids: Iterable[int], sig: signal.Signals) -> None:
        for pid in pids:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, sig)
