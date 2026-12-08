"""Replay one artifact through the sanitizer builds, one log per build.

An artifact is replayed under every sanitizer, not just the one that found it:
the lane that saved it is whichever lane hit the input first, and the same
input often reports differently (or not at all) under another sanitizer.
"""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .. import log
from ..log import Die
from ..replay import DEFAULT_TIMEOUT, Replayer, is_logged, log_path, select_variants

NAME = "triage"
HELP = "replay one artifact through the sanitizer builds"
DESCRIPTION = f"""\
Replay one artifact (a crash, a hang, any input) through every built variant of
TRIAGE_VARIANTS (default asan, msan, lsan, fast, sand-msan) at once, one log per
variant. No verdict is reached here - the logs are the product.

Each replay runs with a {DEFAULT_TIMEOUT} s wall clock (--timeout) and a 2 MiB
stack (ulimit -s 2048), so a deep-recursion input crashes the same way on every
machine.

Logs: <logs>/[<lane>__]<artifact>__<variant>.log - <logs> is $LOG_DIR, or
${{LOG_DIR}}_<TC> when TC is set; the <lane>__ prefix only for an artifact inside a
campaign's <lane>/{{crashes,hangs,queue}}/. A variant whose log already exists is
skipped. With VERBOSE set the log also names each test case as it runs - the
way to tell which test case a hang is stuck in."""


def configure(p) -> None:
    p.add_argument("artifact", type=Path, help="the file to replay")
    p.add_argument("--with", dest="only", default="", metavar="a,b",
                   help="only these variants, each already built")  # fmt: skip
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, metavar="S",
                   help=f"per-replay wall clock (default {DEFAULT_TIMEOUT})")  # fmt: skip


def run(args, ctx) -> int:
    artifact: Path = args.artifact
    if not artifact.is_file():
        raise Die(f"no such file: {artifact}")
    if args.timeout < 1:
        raise Die("--timeout must be at least 1")
    artifact = artifact.resolve()
    cfg = ctx.cfg
    ctx.backend.require()
    variants = select_variants(cfg, args.only)
    log_dir = cfg.triage_log_dir
    log_dir.mkdir(parents=True, exist_ok=True)

    todo = []
    for v in variants:
        path = log_path(log_dir, artifact, v)
        if is_logged(path):
            log.info(f"{artifact.name}: {v} already logged")
        else:
            todo.append((v, path))
    if not todo:
        return 0
    log.info(f"replaying {artifact.name} through: {' '.join(v for v, _ in todo)}")
    replayer = Replayer(ctx, args.timeout)
    try:
        with ThreadPoolExecutor(max_workers=len(todo)) as pool:
            futures = {v: pool.submit(replayer.replay, v, artifact, p) for v, p in todo}
            for v, fut in futures.items():
                rc = fut.result()
                log.info(f"{v:<10} exit {rc:<4} {log_path(log_dir, artifact, v)}")
    except KeyboardInterrupt:
        replayer.stop_all()
        raise
    return 0
