"""Start the multi-core AFL++ campaign in tmux, one instance per window.

Window 0 is the dashboard (`./fuzz status --loop`); windows 1..N are the lanes
of the plan, named after them. Each lane is pinned to one physical core (docker
--cpuset-cpus, or taskset on the host), so lanes never fight over a core -
AFL's own affinity logic cannot see across containers, which is why
AFL_NO_AFFINITY is set. All lanes share one -o directory and sync through it.

A lane window runs its afl-fuzz command line as it is shown here - no shell
script sourced in the window, so what `tmux capture-pane` or `ps` shows is
exactly what runs.
"""

import os
import shlex
import subprocess
import time

from .. import log
from ..config import AFL_ENV, lsan_lane_env, san_env
from ..log import Die
from ..plans import expand_args, parse_plan, resolve, role_args, select_plan
from ..util import has_entries, physical_cores

NAME = "run"
HELP = "start the multi-core campaign in tmux"
DESCRIPTION = """\
Start the campaign: one afl-fuzz per physical core, in tmux, then attach.

  JOBS=<n>              instances; default one per physical core, capped at
                        FUZZ_MAX_JOBS and at the size of the plan
  FUZZ_PLAN=...         auto (default: the smallest numbered plan with at least
                        JOBS lanes), a plan name (2, 8, 16, 32), or a path
  FUZZ_GROUP=<g>        start from fuzzer/seeds/<g> and name the campaign after
                        it; unset: one empty seed, campaign 'all'
  FUZZ_CORE_OFFSET=<n>  pin lane i to physical core n+i (a second campaign on
                        the same host)
  TC=<name>             restrict every instance to one group or test case;
                        unset: every test case runs on every input

Window 0 is the dashboard, 1..N the lanes. Detach with C-b d and the campaign
keeps running; ./fuzz stop ends it."""


def configure(p) -> None:
    p.add_argument(
        "-d", "--detach", action="store_true", help="start the session but do not attach"
    )
    p.add_argument(
        "-n", "--dry-run", action="store_true", help="print each lane's command and exit"
    )


def lane_plan(ctx):
    """The lanes this run starts, with their full command lines."""
    cfg, backend = ctx.cfg, ctx.backend
    jobs = cfg.jobs
    plan_file = select_plan(cfg, jobs)
    dict_path = cfg.dict_path
    res = resolve(parse_plan(plan_file), cfg.built, dict_path is not None)
    if res.skipped:
        log.warn(f"skipping {', '.join(res.skipped)}")
    # An oracle the project left out of FUZZ_VARIANTS (sand-msan in a C++
    # project) is a decision, not something to nag about.
    buildable = [v for v in res.dropped_oracles if v in cfg.variants]
    if buildable:
        log.warn(
            f"running without SAND oracle(s) {' '.join(buildable)} -"
            f" ./fuzz build {' '.join(buildable)}"
        )
    if not res.lanes:
        raise Die(f"{plan_file}: no runnable lane - run ./fuzz build")
    if not res.lanes[0].is_main:
        raise Die(
            f"{plan_file}: lane 'main' missing, not first, or not runnable - run ./fuzz build"
        )
    if jobs > len(res.lanes):
        log.warn(f"capping JOBS at {len(res.lanes)} lanes in {plan_file}")
        jobs = len(res.lanes)
    lanes = res.lanes[:jobs]

    cores = physical_cores()
    offset = cfg["FUZZ_CORE_OFFSET"]
    if not 0 <= offset < len(cores):
        raise Die(
            f"FUZZ_CORE_OFFSET={offset}: only {len(cores)} physical cores (0..{len(cores) - 1})"
        )
    cores = cores[offset:]
    if jobs > len(cores):
        log.warn(
            f"JOBS={jobs} on {len(cores)} physical cores (from offset {offset})"
            " - instances will share cores"
        )

    mem = cfg["FUZZ_MEM_MB"]
    tokens = {
        "DICT": backend.cpath(dict_path) if dict_path else "",
        "CMPLOG": backend.bin("cmplog"),
        "FMT": cfg.group_format(cfg.group),
        "ASAN_ORACLE": backend.bin("sand-asan"),
        "MSAN_ORACLE": backend.bin("sand-msan"),
        "TIMEOUT_FAST": str(cfg["TIMEOUT_FAST"]),
        "TIMEOUT_SAN": str(cfg["TIMEOUT_SAN"]),
        "TIMEOUT_MSAN": str(cfg["TIMEOUT_MSAN"]),
    }
    out = []
    for i, lane in enumerate(lanes):
        # AFL_FORCE_UI keeps the self-refreshing status screen even if afl-fuzz
        # decides stdout is not a tty - otherwise one line per queue entry.
        env = [*AFL_ENV, *san_env(mem), "AFL_FORCE_UI=1"]
        # TC reaches the lanes explicitly: the backends do not inherit it.
        if cfg.tc:
            env.append(f"TC={cfg.tc}")
        # The lsan lane is the one place leak detection is wanted.
        if lane.variant == "lsan":
            env += lsan_lane_env(mem)
        env += lane.env
        afl = [
            backend.tool("afl-fuzz"),
            "-i", backend.cpath(cfg.seed_dir),
            "-o", backend.cpath(cfg.out_dir),
            "-G", str(cfg["FUZZ_MAX_LEN"]),
            "-m", "none",
            *role_args(lane),
            *expand_args(lane, tokens, cfg["TIMEOUT_FAST"]),
            "--", backend.bin(lane.variant),
        ]  # fmt: skip
        core = str(cores[i % len(cores)])
        cmd = backend.command(afl, name=f"{cfg.container_prefix}-{lane.name}", cpuset=core, env=env)
        out.append((lane, core, cmd))
    return plan_file, out


def ensure_seeds(cfg) -> None:
    if cfg.seed_dir == cfg.empty_seed_dir:
        cfg.seed_dir.mkdir(parents=True, exist_ok=True)
        # FLAG_PREFIX_BYTES zero bytes and a newline: the shortest input the
        # harness does not return early on.
        empty = cfg.seed_dir / "empty"
        if not empty.is_file() or empty.stat().st_size == 0:
            empty.write_bytes(b"\0" * cfg.flag_prefix_bytes + b"\n")
    elif cfg.group and not cfg.seed_dir.is_dir():
        groups = sorted(p.name for p in cfg.seed_root.glob("*") if p.is_dir())
        raise Die(f"no seed group '{cfg.group}' in {cfg.seed_root} ({' '.join(groups)})")
    if not has_entries(cfg.seed_dir):
        raise Die(f"no seeds in {cfg.seed_dir}")


def tmux(*args: str, check: bool = True, capture: bool = False) -> subprocess.CompletedProcess:
    try:
        res = subprocess.run(["tmux", *args], capture_output=capture, text=True)
    except FileNotFoundError:
        raise Die("tmux not found - ./fuzz run needs it") from None
    if check and res.returncode:
        raise Die(f"tmux {' '.join(args[:2])} failed (exit {res.returncode})")
    return res


def session_exists(name: str) -> bool:
    try:
        res = subprocess.run(["tmux", "has-session", "-t", f"={name}"], capture_output=True)
    except FileNotFoundError:
        return False
    return res.returncode == 0


def attach(session: str) -> None:
    # Inside tmux already: switch this client over rather than nest a client.
    if os.environ.get("TMUX"):
        os.execvp("tmux", ["tmux", "switch-client", "-t", f"={session}"])
    os.execvp("tmux", ["tmux", "attach", "-t", f"={session}"])


def run(args, ctx) -> int:
    cfg, backend = ctx.cfg, ctx.backend
    backend.require()
    plan_file, lanes = lane_plan(ctx)
    if args.dry_run:
        for lane, core, cmd in lanes:
            print(f"# {lane.name} ({lane.variant}) on core {core}")
            print(shlex.join(cmd))
        return 0

    ensure_seeds(cfg)
    tcs = cfg.tc or "all (TC unset)"
    log.info(f"seeds: {cfg.seed_dir}   test cases: {tcs}   state: {cfg.out_dir}")
    cfg.out_dir.mkdir(parents=True, exist_ok=True)

    session = cfg.tmux_session
    if session_exists(session):
        log.warn(f"session '{session}' is already running - attaching")
        if not args.detach:
            attach(session)
        return 0

    backend.clear_leftovers()

    # Window 0: the dashboard. Never a fuzzer, so Ctrl-C in it kills nothing.
    # The environment goes on the command line: a window gets the tmux
    # server's environment, not this one.
    passthrough = [f"{k}={v}" for k, v in sorted(cfg.passthrough_env().items())]
    dash = shlex.join(["env", *passthrough, str(cfg.fuzz_script), "status", "--loop"])
    # Targets are tmux's own ids ($3, @12) from here on: unambiguous, and
    # accepted by every command, which "=name" is not.
    sid = tmux(
        "new-session", "-d", "-P", "-F", "#{session_id}", "-s", session, "-n", "health",
        "-x", "250", "-y", "50", dash, capture=True,
    ).stdout.strip()  # fmt: skip
    tmux("set-option", "-t", sid, "history-limit", "20000", check=False)

    for lane, _core, cmd in lanes:
        # The window starts on a placeholder and gets remain-on-exit before the
        # lane replaces it: a lane that dies at startup keeps its last words on
        # screen, and the option stays on this session's windows, not -g.
        wid = tmux(
            "new-window", "-d", "-P", "-F", "#{window_id}", "-t", f"{sid}:", "-n",
            lane.name, "sleep 86400", capture=True,
        ).stdout.strip()  # fmt: skip
        tmux("set-option", "-w", "-t", wid, "remain-on-exit", "on", check=False)
        backend.prepare(cmd)
        tmux("respawn-pane", "-k", "-t", wid, shlex.join(cmd))
        time.sleep(0.5)  # stagger startup so the lanes calibrate one at a time

    used = sorted({core for _l, core, _c in lanes}, key=int)
    log.ok(
        f"campaign '{session}' started: {len(lanes)} lanes of {plan_file.name}"
        f" on cores {' '.join(used)}"
    )
    log.info("detach with C-b d; ./fuzz status from anywhere; ./fuzz stop to end it")
    if not args.detach:
        attach(session)
    return 0
