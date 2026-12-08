"""Campaign dashboard and health check - window 0 of the tmux session.

COVERAGE is what a lane has reached now, PREV-COV what it had reached at the
previous run of this command: the pair is the progress made in between, which
a single number never shows. With --loop that is one refresh, ten minutes by
default - over a shorter step the two columns are the same number, since a
campaign past its first hour moves the edge map slowly.

Every lane row comes from its fuzzer_stats, read directly (collector.py), so it
still works when a lane is wedged; remote hosts get the same collector over
ssh. The single-campaign view ends with afl-whatsup -d -s verbatim.
"""

import contextlib
import json
import os
import select
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from .. import collector
from ..log import palette
from ..util import human_age, human_size

NAME = "status"
HELP = "campaign dashboard and health checks (--loop, --all, IP...)"
DESCRIPTION = """\
Campaign dashboard.

  (no options)  this campaign (FUZZ_GROUP picks it)
  --all         every running campaign group under $FUZZ_DIR/state
  IP...         every running campaign here, plus every running campaign on
                each host, reached as root@IP over ssh under
                $REMOTE_CAMPAIGN_DIR/state (the host needs python3)
  --stopped     with --all or IP...: also show the campaigns no afl-fuzz
                process runs for (by default only their names are listed)
  --loop        refresh every $REFRESH seconds (default 600); space refreshes now

PREV-COV is each lane's COVERAGE as of the previous run of this command, so the
pair shows how far the edge map moved since. Health thresholds: MIN_STABILITY
(%), STALE_INSTANCE (s without a stats update = dead), STALE_FIND (s without a
new path = plateau)."""


def configure(p) -> None:
    p.add_argument("--loop", action="store_true", help="refresh until Ctrl-C")
    p.add_argument("--all", action="store_true", help="every campaign on this machine")
    p.add_argument(
        "--stopped", action="store_true", help="also show campaigns with no running lane"
    )
    p.add_argument("hosts", nargs="*", metavar="IP", help="remote hosts, as root@IP")


# ── PREV-COV ──────────────────────────────────────────────────────────────────
def load_prev(path: Path) -> dict[str, str]:
    prev: dict[str, str] = {}
    try:
        for line in path.read_text().splitlines():
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) == 2:
                prev[parts[0]] = parts[1]
    except OSError:
        pass
    return prev


def save_prev(path: Path, prev: dict[str, str], snapshot: dict[str, str]) -> None:
    """This run's coverage, for the next one. Lanes this run did not reach (a
    host that did not answer) keep their old value. Written to .tmp and
    renamed, so a dashboard killed mid-write leaves the last full snapshot."""
    if not snapshot or not path.parent.is_dir():
        return
    merged = {**prev, **snapshot}
    body = f"# {int(time.time())}\n" + "".join(f"{k} {v}\n" for k, v in sorted(merged.items()))
    try:
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(body)
        tmp.replace(path)
    except OSError:
        pass


def fmt_cov(value: float) -> str:
    return f"{value:.2f}"


# ── rendering ─────────────────────────────────────────────────────────────────
@dataclass
class Totals:
    lanes: int = 0
    alive: int = 0
    execs: int = 0
    cov: float = 0.0
    crashes: int = 0
    hangs: int = 0
    warnings: list[str] = field(default_factory=list)


@dataclass
class Thresholds:
    min_stability: int = 85
    stale_instance: int = 120
    stale_find: int = 7200


HEADER = (
    f"{'LANE':<10} {'EXEC/S':>9} {'COVERAGE':>8} {'PREV-COV':>9} {'CORPUS':>8} {'CRASHES':>8}"
    f" {'HANGS':>7} {'STABILITY':>9} {'CYCLES':>7} {'PENDING':>9} {'LAST-FIND':>11}"
)


def render_lanes(
    lanes: list[dict], key: str, prev: dict[str, str], snapshot: dict[str, str],
    th: Thresholds, p,
) -> tuple[list[str], Totals]:  # fmt: skip
    t = Totals()
    rows = [f"{p.dim}{HEADER}{p.off}"]
    for ln in sorted(lanes, key=lambda r: r["name"]):
        name = ln["name"]
        t.lanes += 1
        t.crashes += ln["crashes"]
        t.hangs += ln["hangs"]
        t.cov = max(t.cov, ln["coverage"])
        mark = colour = ""
        if ln["last_update"] > th.stale_instance:
            colour, mark = p.red, " DEAD"
            t.warnings.append(
                f"{name}: no fuzzer_stats update in {human_age(ln['last_update'])}"
                " - lane is dead or wedged"
            )
        else:
            t.alive += 1
            t.execs += max(ln["execs"], 0)
            if ln["stability"] < th.min_stability:
                colour = p.yel  # flagged yellow; no health line for it
            elif ln["last_find"] > th.stale_find and ln["cycles"] > 0:
                colour = p.dim
                t.warnings.append(
                    f"{name}: no new path in {human_age(ln['last_find'])}"
                    " - plateau, consider new seeds or a dictionary pass"
                )
        if ln["crashes"] > 0 and not colour:
            colour = p.grn
        cov = fmt_cov(ln["coverage"])
        pcov = f"{prev[key + name]}%" if key + name in prev else "-"
        snapshot[key + name] = cov
        execs = str(ln["execs"]) if ln["execs"] >= 0 else "warmup"
        rows.append(
            f"{colour}{name:<10} {execs:>9} {cov:>7}% {pcov:>9} {ln['corpus']:>8}"
            f" {ln['crashes']:>8} {ln['hangs']:>7} {ln['stability']:>8}% {ln['cycles']:>7}"
            f" {ln['pending']:>9} {human_age(ln['last_find']):>11}{mark}{p.off}"
        )
    return rows, t


def machine_ip() -> str:
    """The source address of the default route - what a remote campaign is
    reached on. Never fails: '?' when there is no network."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("1.1.1.1", 53))  # UDP: nothing is sent
            return s.getsockname()[0]
    except OSError:
        return "?"


def warn_lines(warnings: list[str], p) -> list[str]:
    return [f"  {p.yel}- {w}{p.off}" for w in warnings]


# ── collecting ────────────────────────────────────────────────────────────────
class Remote:
    """ssh to the remote hosts: one master connection per host, kept open
    between refreshes of --loop; a dead host fails in seconds."""

    def __init__(self, persist: int):
        self.ctl = tempfile.mkdtemp(prefix="afl-status-")
        self.ssh = [
            "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5",
            "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2",
            "-o", "ControlMaster=auto", "-o", f"ControlPath={self.ctl}/%C",
            "-o", f"ControlPersist={persist}",
        ]  # fmt: skip
        self.source = Path(collector.__file__).read_text()

    def collect(self, host: str, root: str, group: str = "") -> tuple[dict | None, str]:
        cmd = f"python3 - {shlex.quote(root)} {shlex.quote(group)}"
        try:
            res = subprocess.run(
                [*self.ssh, f"root@{host}", cmd],
                input=self.source, capture_output=True, text=True, timeout=60,
            )  # fmt: skip
        except (OSError, subprocess.TimeoutExpired) as exc:
            return None, str(exc)
        if res.returncode:
            tail = (res.stderr.strip().splitlines() or ["?"])[-1]
            return None, f"exit {res.returncode}: {tail}"
        try:
            return json.loads(res.stdout), ""
        except json.JSONDecodeError:
            return None, "collector printed no JSON (no python3 on the host?)"

    def close(self) -> None:
        for s in Path(self.ctl).glob("*"):
            subprocess.run(
                ["ssh", "-o", f"ControlPath={s}", "-O", "exit", "x"], capture_output=True
            )
        shutil.rmtree(self.ctl, ignore_errors=True)


def thresholds(cfg) -> Thresholds:
    return Thresholds(cfg["MIN_STABILITY"], cfg["STALE_INSTANCE"], cfg["STALE_FIND"])


def single_report(ctx, p) -> list[str]:
    cfg, backend = ctx.cfg, ctx.backend
    out_dir = cfg.out_dir
    prev_file = out_dir / ".status_prev"
    prev = load_prev(prev_file)
    data = collector.collect(str(out_dir.parent), out_dir.name)
    lanes = data["campaigns"][0]["lanes"] if data["campaigns"] else []
    snapshot: dict[str, str] = {}
    lines = [
        f"{p.dim}{time.strftime('%Y-%m-%d %H:%M:%S')}{p.off}  ip {machine_ip()}  campaign"
        f" {cfg.tmux_session}   state: {out_dir}   TC: {cfg.tc or '<all test cases>'}",
        "",
    ]
    rows, t = render_lanes(lanes, "", prev, snapshot, thresholds(cfg), p)
    lines += rows
    # After the table: a run that dies while collecting keeps the old baseline.
    save_prev(prev_file, prev, snapshot)
    lines.append("")
    if t.lanes == 0:
        lines += ["", f"{p.yel}no lanes yet - run ./fuzz run{p.off}"]
    # Processes are the other half of "is it alive": fuzzer_stats keeps its
    # last values after the lane behind it died.
    running = backend.running_instances()
    lines.append(f"backend {backend.kind}: {running} lane(s) running")
    if t.lanes and running < t.alive:
        t.warnings.append(
            f"{t.alive - running} lane(s) have live stats but no process"
            " - a window exited, check its tmux window"
        )
    host = data["host"]
    lines += [
        "",
        f"{p.yel}health:{p.off}",
        f"  - load {host['load']} (jobs {cfg.jobs})   /dev/shm free"
        f" {human_size(host['shm_free'])}   state fs free {human_size(host['state_free'])}",
        *warn_lines(t.warnings, p),
    ]
    if t.lanes:
        lines += ["", f"{p.dim}--- afl-whatsup -d -s ---{p.off}"]
        # -d (include dead fuzzers) is not optional: afl-whatsup decides
        # liveness with kill -0 on fuzzer_pid, and under docker every lane is
        # its own container whose PIDs a whatsup container cannot see.
        try:
            text = backend.output(["afl-whatsup", "-d", "-s", backend.cpath(out_dir)])
        except Exception:  # noqa: BLE001 - the dashboard must not die of it
            text = ""
        idx = text.find("Summary stats")
        if idx >= 0:
            lines += text[idx:].rstrip().splitlines()
        else:
            lines.append(
                f"{p.yel}afl-whatsup printed no summary - not installed in the backend?{p.off}"
            )
    return lines


def machine_block(label: str, data: dict | None, error: str, root: str, key: str, ctx, prev,
                  snapshot, p, show_stopped: bool = False) -> list[str]:  # fmt: skip
    if data is None:
        return [f"{p.bld}== {label}{p.off}", f"  {p.red}unreachable ({error}){p.off}", ""]
    h = data["host"]
    lines = [
        f"{p.bld}== {label}{p.off}   {p.dim}load {h['load']} / {h['cores']} cores   /dev/shm free"
        f" {human_size(h['shm_free'])}   state fs free {human_size(h['state_free'])}"
        f"   {root}{p.off}"
    ]
    if data["nostate"] or not data["campaigns"]:
        return [*lines, f"  {p.dim}no campaigns{p.off}", ""]
    # A campaign is running while any afl-fuzz process writes to its state dir;
    # the state of a stopped one stays on disk but is history, not status.
    campaigns = data["campaigns"]
    if not show_stopped:
        stopped = [c["group"] for c in campaigns if not c["running"]]
        campaigns = [c for c in campaigns if c["running"]]
        if not campaigns:
            lines.append(f"  {p.dim}no running campaigns{p.off}")
        if stopped:
            lines.append(
                f"  {p.dim}stopped (--stopped shows them): {', '.join(stopped)}{p.off}"
            )
    for c in campaigns:
        rows, t = render_lanes(
            c["lanes"], f"{key}/{c['group']}/", prev, snapshot, thresholds(ctx.cfg), p
        )
        lines += ["", f"{p.bld}campaign {c['group']}{p.off}", *rows]
        run = c["running"]
        if t.alive and run < t.alive:
            t.warnings.append(
                f"{t.alive - run} lane(s) have live stats but no afl-fuzz process"
                " - a window exited, check its tmux window"
            )
        colour = p.red if t.alive == 0 else (p.yel if t.alive < t.lanes else p.grn)
        lines.append(
            f"  {colour}{t.alive}/{t.lanes} lanes alive, {run} running{p.off}   {t.execs} exec/s"
            f"   max cov {fmt_cov(t.cov)}%   crashes {t.crashes}   hangs {t.hangs}"
        )
        lines += warn_lines(t.warnings, p)
    return [*lines, ""]


def multi_report(ctx, hosts: list[str], remote: Remote | None, p,
                 show_stopped: bool = False) -> list[str]:  # fmt: skip
    cfg = ctx.cfg
    prev_file = cfg.fuzz_dir / ".status_prev_multi"
    prev = load_prev(prev_file)
    snapshot: dict[str, str] = {}
    lines = [f"{p.dim}{time.strftime('%Y-%m-%d %H:%M:%S')}{p.off}  {len(hosts) + 1} machine(s)", ""]
    root = str(cfg.state_root)
    lines += machine_block(
        f"local ({machine_ip()})", collector.collect(root), "", root, "local", ctx, prev,
        snapshot, p, show_stopped,
    )  # fmt: skip
    rroot = f"{cfg.remote_campaign_dir}/state"
    for host in hosts:
        assert remote is not None
        data, error = remote.collect(host, rroot)
        lines += machine_block(
            host, data, error, rroot, host, ctx, prev, snapshot, p, show_stopped
        )
    with contextlib.suppress(OSError):
        cfg.fuzz_dir.mkdir(parents=True, exist_ok=True)
    save_prev(prev_file, prev, snapshot)
    return lines


# ── the loop ──────────────────────────────────────────────────────────────────
def paint(frame: str) -> None:
    """Overwrite in place rather than clear(1): clearing first would blank the
    screen while the next frame is collected. Every line ends in erase-to-EOL,
    and \\033[J clears below a frame that got shorter."""
    body = frame.replace("\n", "\033[K\n")
    sys.stdout.write(f"\033[H{body}\033[K\n\033[J")
    sys.stdout.flush()


def wait_refresh(seconds: int, tty: bool) -> None:
    """Sleep until the next refresh, or until space is pressed."""
    if not tty:
        time.sleep(seconds)
        return
    deadline = time.monotonic() + seconds
    while (left := deadline - time.monotonic()) > 0:
        ready, _, _ = select.select([sys.stdin], [], [], left)
        if ready and os.read(sys.stdin.fileno(), 1) == b" ":
            return


def drain_keys() -> None:
    """Keys pressed while a frame was collected must not trigger a refresh."""
    while select.select([sys.stdin], [], [], 0)[0]:
        if not os.read(sys.stdin.fileno(), 64):
            return


def run(args, ctx) -> int:
    cfg = ctx.cfg
    refresh = max(cfg["REFRESH"], 1)
    multi = bool(args.hosts) or args.all
    remote = Remote(refresh + 60) if args.hosts else None
    p = palette()

    def report() -> list[str]:
        if multi:
            return multi_report(ctx, args.hosts, remote, p, args.stopped)
        return single_report(ctx, p)

    try:
        if not args.loop:
            print("\n".join(report()))
            return 0
        tty = sys.stdin.isatty()
        saved = None
        if tty:
            import termios
            import tty as ttymod

            saved = termios.tcgetattr(sys.stdin)
            ttymod.setcbreak(sys.stdin)  # keys arrive one by one, unechoed
        sys.stdout.write("\033[?25l\033[2J")  # hide the cursor, clear once
        try:
            while True:
                frame = "\n".join(report())
                frame += (
                    f"\n\n{p.dim}refreshed {time.strftime('%H:%M:%S')}, every"
                    f" {human_age(refresh)}, space refreshes now - this window is a dashboard,"
                    f" Ctrl-C here kills no fuzzer{p.off}"
                )
                paint(frame)
                if tty:
                    drain_keys()
                wait_refresh(refresh, tty)
        except KeyboardInterrupt:
            return 0
        finally:
            sys.stdout.write("\033[?25h")
            sys.stdout.flush()
            if saved is not None:
                import termios

                termios.tcsetattr(sys.stdin, termios.TCSADRAIN, saved)
    finally:
        if remote:
            remote.close()
