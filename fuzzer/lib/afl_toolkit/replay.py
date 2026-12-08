"""Replaying artifacts through the sanitizer builds - shared by triage and
triage-all, so the log a sweep looks for is the log a hand-run triage writes.

One replay is one artifact under one variant, logged to

    $TRIAGE_LOG_DIR/[<lane>__]<artifact>__<variant>.log

headed by the artifact path, the variant and the sanitizer options, ended by
"### exit: <status>" (and "### TIMED OUT after <n>s" for status 124). A log is
written to .tmp and renamed when the replay finishes, and a replay whose log
is already there is skipped, so a sweep over thousands of artifacts resumes
exactly. The logs are the product: no verdict is reached here.
"""

import os
import re
import signal
import subprocess
import threading
from pathlib import Path

from .config import Config
from .log import Die

# Per-replay wall clock, seconds, and stack limit, KiB: a stack-overflow
# finding depends on the stack, so every replay gets the same one on every
# machine. Only ever lowered, which is always allowed.
DEFAULT_TIMEOUT = 15
STACK_KB = 2048

# ulimit -c 0: a replay is meant to abort, and with a systemd-coredump
# core_pattern every abort spawns a compressor - a sweep of hundreds of
# crashing replays saturated the disk. ulimit -Sn: before it starts the
# symbolizer the sanitizer runtime closes every fd below the limit, and with
# docker's default (2^30) a report took minutes and every crash under docker
# came back as a timeout. timeout --foreground: the target stays in the
# replay's process group, which is what an interrupted sweep kills.
_WRAPPER = (
    'ulimit -c 0 && ulimit -s "$1" && shift'
    ' && { [ "$(ulimit -Sn)" = unlimited ] || [ "$(ulimit -Sn)" -gt 65536 ]; } && ulimit -Sn 65536;'
    ' exec timeout --foreground "$@"'
)


def triage_env_for(variant: str) -> str:
    """Reporting-mode sanitizer options: symbolized frames, stack traces, the
    signal handlers owned by the sanitizer rather than by AFL."""
    if variant.endswith("msan"):
        return "MSAN_OPTIONS=abort_on_error=1:symbolize=1:halt_on_error=1:print_stats=0"
    if variant == "lsan":
        return "LSAN_OPTIONS=detect_leaks=1:symbolize=1:malloc_context_size=30"
    # detect_leaks=1: a replay is one input in a process that exits right after
    # it, so the at-exit leak check is exact here, unlike in persistent lanes.
    return (
        "ASAN_OPTIONS=abort_on_error=1:symbolize=1:print_stacktrace=1:detect_leaks=1"
        ":allocator_may_return_null=1"
    )


UBSAN_REPORT = "UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1:symbolize=1"

_UNSAFE = re.compile(rb"[^A-Za-z0-9_.:,+]")


def _safe(name: str) -> str:
    return _UNSAFE.sub(b"_", os.fsencode(name)).decode("ascii")


def log_prefix(log_dir: Path, artifact: Path | str) -> Path:
    """The artifact's log path without its __<variant>.log suffix.

    A campaign artifact is <lane>/{crashes,hangs,queue}/<name>, and the name is
    unique only inside its lane - a synced entry carries no time: or execs:
    field, so two lanes can save the same one - so the lane goes into the log
    name. An artifact outside that layout (a flat ./fuzz grab directory) keeps
    its plain name. Byte-wise like v1's, so logs v1 wrote still match.
    """
    a = str(artifact)
    name = a.rsplit("/", 1)[-1]
    parent = a.rsplit("/", 1)[0] if "/" in a else ""
    kind = parent.rsplit("/", 1)[-1] if parent else ""
    lane = ""
    if kind in ("crashes", "hangs", "queue") and "/" in parent:
        lane = parent.rsplit("/", 1)[0].rsplit("/", 1)[-1]
    lane = _safe(lane)
    return log_dir / f"{lane}__{_safe(name)}" if lane else log_dir / _safe(name)


def log_path(log_dir: Path, artifact: Path | str, variant: str) -> Path:
    prefix = log_prefix(log_dir, artifact)
    return prefix.with_name(f"{prefix.name}__{variant}.log")


def is_logged(path: Path) -> bool:
    try:
        return path.stat().st_size > 0
    except OSError:
        return False


def select_variants(cfg: Config, only: str = "") -> list[str]:
    """The variants to replay: the requested ones, or every built default one.

    The default list skips what is not built - it means "every sanitizer I
    have". A --with name is a question, so it is answered or refused, and
    every bad name is reported at once.
    """
    if not only:
        chosen = [v for v in cfg.triage_variants if cfg.built(v)]
        if not chosen:
            raise Die("no runnable build - run ./fuzz build")
        return chosen
    requested = [v for v in only.split(",") if v]
    unknown = [v for v in requested if v not in cfg.variants]
    missing = [v for v in requested if v in cfg.variants and not cfg.built(v)]
    if unknown:
        raise Die(f"unknown variant(s): {' '.join(unknown)}  (known: {' '.join(cfg.variants)})")
    if missing:
        raise Die(f"not built: {' '.join(missing)} - run ./fuzz build {' '.join(missing)}")
    if not requested:
        raise Die("--with named no variant")
    return list(dict.fromkeys(requested))


class Replayer:
    """Runs replays and can stop all of them at once (Ctrl-C in a sweep)."""

    def __init__(self, ctx, timeout: int = DEFAULT_TIMEOUT, nice: bool = False,
                 stack_kb: int = STACK_KB):  # fmt: skip
        self.cfg: Config = ctx.cfg
        self.backend = ctx.backend
        self.timeout = timeout
        self.nice = nice
        self.stack_kb = stack_kb
        self._live: set[subprocess.Popen] = set()
        self._lock = threading.Lock()
        self.stopping = False

    def command(self, variant: str, artifact: Path) -> tuple[list[str], str]:
        cfg = self.cfg
        san = triage_env_for(variant)
        env = [san, UBSAN_REPORT, f"TC={cfg.tc}"]
        # VERBOSE only when set: the harness treats even an empty one as on.
        if "VERBOSE" in cfg.env:
            env.append(f"VERBOSE={cfg.env['VERBOSE']}")
        argv = [
            "bash", "-c", _WRAPPER, "replay", str(self.stack_kb), str(self.timeout),
            self.backend.bin(variant), self.backend.cpath(artifact),
        ]  # fmt: skip
        return self.backend.command(argv, env=env, nice=self.nice), san

    def replay(self, variant: str, artifact: Path, log_file: Path) -> int:
        """One replay -> its log; returns the exit status, shell-style."""
        cmd, san = self.command(variant, artifact)
        tmp = log_file.with_name(log_file.name + ".tmp")
        with tmp.open("wb") as fh:
            fh.write(
                f"### artifact : {artifact}\n"
                f"### variant  : {variant} ({self.cfg.bin_of(variant)})\n"
                f"### options  : {san}\n"
                "###\n".encode()
            )
            fh.flush()
            if self.stopping:
                raise KeyboardInterrupt
            try:
                proc = subprocess.Popen(
                    cmd, stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT,
                    start_new_session=True, env=self.backend.proc_env,
                )  # fmt: skip
            except FileNotFoundError as exc:
                fh.write(f"{exc.filename}: not found\n".encode())
                rc = 127
            else:
                with self._lock:
                    self._live.add(proc)
                try:
                    # timeout(1) in the command is the clock; this is the
                    # backstop for a replay that ignores even that.
                    rc = proc.wait(timeout=self.timeout + 60)
                except subprocess.TimeoutExpired:
                    self._kill(proc)
                    rc = 124
                finally:
                    with self._lock:
                        self._live.discard(proc)
                if self.stopping:
                    raise KeyboardInterrupt
                # A signal death as a shell reports it: SIGABRT is 134.
                if rc < 0:
                    rc = 128 - rc
            fh.flush()
            if rc == 124:
                fh.write(f"### TIMED OUT after {self.timeout}s\n".encode())
            fh.write(f"### exit: {rc}\n".encode())
        # Only a finished replay gets the final name: a killed one leaves .tmp
        # behind, and "the log is there, skip it" never trusts half a report.
        tmp.replace(log_file)
        return rc

    @staticmethod
    def _kill(proc: subprocess.Popen) -> None:
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(proc.pid, sig)
            except ProcessLookupError, PermissionError:
                return
            try:
                proc.wait(timeout=1)
                return
            except subprocess.TimeoutExpired:
                continue

    def stop_all(self) -> None:
        """End every replay in flight: SIGTERM to its process group, SIGKILL a
        second later. Under docker the replay is a container the client's death
        does not stop - lower -j there."""
        self.stopping = True
        with self._lock:
            live = list(self._live)
        for proc in live:
            self._kill(proc)
