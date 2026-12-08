"""The backend interface: everything a command needs from "where AFL++ runs".

Commands talk to a `Backend` only. They never ask which one it is - each
difference between running on the host and running in docker (path mapping,
process vs container liveness, how a campaign is stopped, what a fresh
machine is missing) is a method here, implemented by `HostBackend` and
`DockerBackend`.

Every command is an argv list, never a shell string: an AFL file name such as
id:000003,op:(null) is just an argument, not shell syntax to quote around.
"""

import subprocess
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import ClassVar, NamedTuple

from ..config import Config
from ..log import Die

# cov-analysis's own lookup of a versioned llvm tool - the clang major version
# first, then the bare name, then any version. Debian and Ubuntu ship them
# versioned (llvm-cov-20, no llvm-cov), and the tool that reads a profile has
# to match the clang that wrote it. Shell, because it runs inside the backend.
LLVM_TOOL_FN = r"""find_llvm_tool() {
  local t="$1" v
  v="$(clang --version 2>/dev/null | grep -oE "clang version [0-9]+" | grep -oE "[0-9]+" | head -n 1)"
  if [ -n "$v" ] && command -v "$t-$v" >/dev/null 2>&1; then command -v "$t-$v"; return 0; fi
  if command -v "$t" >/dev/null 2>&1; then command -v "$t"; return 0; fi
  for v in $(seq 30 -1 11); do
    if command -v "$t-$v" >/dev/null 2>&1; then command -v "$t-$v"; return 0; fi
  done
  return 1
}"""  # noqa: E501


class HostTool(NamedTuple):
    """A tool the backend needs on the host itself (checked by ./fuzz deps)."""

    name: str
    needed_by: str
    optional: bool = False


class Check(NamedTuple):
    """One line of a readiness report: state is "ok" or "missing"."""

    state: str
    name: str
    detail: str
    needed_by: str


class Backend(ABC):
    """Where AFL++ and the toolchain run. Create one with `backend.create`."""

    kind: ClassVar[str]

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self._lto: bool | None = None

    # ── paths ──
    @abstractmethod
    def cpath(self, path: Path | str) -> str:
        """A host path as the backend's processes see it."""

    def bin(self, variant: str) -> str:
        """The harness binary of `variant`, as the backend sees it."""
        return self.cpath(self.cfg.bin_of(variant))

    @abstractmethod
    def tool(self, name: str) -> str:
        """argv[0] for a backend tool such as afl-fuzz."""

    # ── commands ──
    @abstractmethod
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
        """The full host argv that runs `argv` in this backend.

        name    a stable name for the process (a lane, a build step)
        cpuset  the core(s) to pin it to
        env     NAME=value assignments for it
        tty     it is interactive
        nice    run it at the lowest priority, where the backend can
        """

    def prepare(self, cmd: Sequence[str]) -> None:  # noqa: B027 - optional hook
        """Called with a `command()` result just before it is started."""

    @property
    def proc_env(self) -> dict[str, str]:
        """The environment of every process the backend starts: the
        configuration's, so a PATH or AFL_PATH it was given is the one used."""
        return dict(self.cfg.env)

    def run(
        self,
        argv: Sequence[str],
        *,
        name: str | None = None,
        cpuset: str | None = None,
        env: Iterable[str] = (),
        tty: bool = False,
        nice: bool = False,
        **kwargs,
    ) -> subprocess.CompletedProcess:
        """Run `argv` in the backend; kwargs go to subprocess.run."""
        cmd = self.command(argv, name=name, cpuset=cpuset, env=env, tty=tty, nice=nice)
        self.prepare(cmd)
        kwargs.setdefault("env", self.proc_env)
        try:
            return subprocess.run(cmd, **kwargs)
        except FileNotFoundError as exc:
            raise Die(f"{exc.filename}: not found ({self.kind} backend)") from None

    def shell(self, script: str, *args: str, **kwargs) -> subprocess.CompletedProcess:
        """Run a bash script in the backend, with `args` as $1..."""
        return self.run(["bash", "-c", script, "afl-toolkit", *args], **kwargs)

    def output(self, argv: Sequence[str], **kwargs) -> str:
        """stdout+stderr of a backend command, whatever it exits with."""
        res = self.run(
            argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            stdin=subprocess.DEVNULL, **kwargs,
        )  # fmt: skip
        return res.stdout

    # ── preparing it ──
    def require(self) -> None:  # noqa: B027 - optional hook
        """Make the backend usable (e.g. pull an image). Nothing else is
        validated: a missing tool reports itself when it is run."""

    @abstractmethod
    def describe(self) -> str:
        """One line: what this backend is and where its tools come from."""

    @abstractmethod
    def host_tools(self) -> list[HostTool]:
        """The host tools this backend itself needs."""

    def readiness(self) -> tuple[bool, list[Check]]:
        """Can tools inside the backend be probed yet, and why (not)."""
        return True, []

    @property
    def symbolizer_override(self) -> str | None:
        """An ASAN_SYMBOLIZER_PATH the backend's processes will use, if any."""
        return None

    def lto_available(self) -> bool:
        """Does this AFL++ have a working LTO mode? Ask afl-cc, not PATH: the
        lld it uses is compiled into it."""
        if self._lto is None:
            text = self.output(["afl-cc", "-h"])
            self._lto = any("[LTO]" in ln and "AVAILABLE" in ln for ln in text.splitlines())
        return self._lto

    def llvm_tool(self, name: str) -> str | None:
        """Absolute path of a (versioned) llvm tool in the backend, or None."""
        out = self.output(["bash", "-c", f"{LLVM_TOOL_FN}\nfind_llvm_tool {name}"]).strip()
        line = out.splitlines()[-1] if out else ""
        return line if line.startswith("/") else None

    # ── campaign lifecycle ──
    @abstractmethod
    def running_instances(self, every: bool = False) -> int:
        """Fuzzer instances alive: of the current campaign, or with `every`
        of every campaign of the project."""

    def clear_leftovers(self) -> None:  # noqa: B027 - optional hook
        """Remove what a killed campaign left that would block a new one."""

    @abstractmethod
    def stop(self, force: bool, grace: int) -> None:
        """SIGINT the campaign's instances, wait up to `grace` s, and with
        `force` kill what is still alive."""

    @staticmethod
    def wait_gone(alive: Callable[[], Sequence], grace: int) -> bool:
        """Poll `alive` until it is empty or `grace` s have passed."""
        for _ in range(grace * 4):
            if not alive():
                return True
            time.sleep(0.25)
        return not alive()
