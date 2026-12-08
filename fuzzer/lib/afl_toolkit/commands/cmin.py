"""Minimize the campaign's combined queue into $CMIN_DIR, the seed corpus of
the next run.

Only the queue is minimized. Crash inputs never are: a minimizer only
preserves "some crash" and can silently drift onto a different bug, and the
bug reports keep the original bytes.
"""

import shutil
import subprocess

from .. import log
from ..config import AFL_ENV
from ..log import Die
from ..util import count_files, flat_name

NAME = "cmin"
HELP = "minimize the campaign queue for the next run"
DESCRIPTION = """\
  (no options)  afl-cmin over every instance queue into $CMIN_DIR
  --tmin        also afl-tmin each survivor (slow, rarely worth it)

TC, when set, keeps the minimization on the test cases the campaign fuzzed.
Next campaign: SEED_DIR=$CMIN_DIR ./fuzz run"""


def configure(p) -> None:
    p.add_argument("--tmin", action="store_true", help="also afl-tmin each survivor")


def run(args, ctx) -> int:
    cfg, backend = ctx.cfg, ctx.backend
    backend.require()
    if not cfg.built("fast"):
        raise Die(f"{cfg.bin_of('fast')} missing - run ./fuzz build fast")
    if not cfg.out_dir.is_dir():
        raise Die(f"no campaign state for '{cfg.campaign}': {cfg.out_dir}")

    pool = cfg.fuzz_dir / "queue.all"
    shutil.rmtree(pool, ignore_errors=True)
    shutil.rmtree(cfg.cmin_dir, ignore_errors=True)
    pool.mkdir(parents=True)
    n = 0
    for inst in sorted(p for p in cfg.out_dir.iterdir() if p.is_dir()):
        queue = inst / "queue"
        if not queue.is_dir():
            continue
        for f in sorted(queue.glob("id:*")):
            if f.is_file():
                shutil.copyfile(f, pool / f"{inst.name}_{flat_name(f.name)}")
                n += 1
    log.info(f"{n} queue entries collected")
    if not n:
        shutil.rmtree(pool, ignore_errors=True)
        raise Die(f"no queue entries under {cfg.out_dir}")

    env = [*AFL_ENV, *([f"TC={cfg.tc}"] if cfg.tc else [])]
    fast = backend.bin("fast")
    timeout = str(cfg["TIMEOUT_FAST"])
    try:
        res = backend.run(
            [
                "afl-cmin", "-T", cfg["FUZZ_CMIN_THREADS"], "-i", backend.cpath(pool),
                "-o", backend.cpath(cfg.cmin_dir), "-m", "none", "-t", timeout, "--", fast, "@@",
            ],
            name=f"{cfg.container_prefix}-cmin", env=env,
        )  # fmt: skip
        if res.returncode:
            raise Die(f"afl-cmin failed (exit {res.returncode})")
        if args.tmin:
            log.info("afl-tmin pass")
            script = (
                'out="$1"; shift; for f in "$out"/*; do afl-tmin -i "$f" -o "$f.tmin" "$@"'
                ' >/dev/null 2>&1 && mv "$f.tmin" "$f"; rm -f "$f.tmin"; done'
            )
            backend.run(
                ["bash", "-c", script, "tmin", backend.cpath(cfg.cmin_dir),
                 "-m", "none", "-t", timeout, "--", fast, "@@"],
                name=f"{cfg.container_prefix}-tmin", env=env, stdout=subprocess.DEVNULL,
            )  # fmt: skip
    finally:
        shutil.rmtree(pool, ignore_errors=True)
    log.ok(f"{count_files(cfg.cmin_dir)} files in {cfg.cmin_dir}")
    log.info(f"next campaign: SEED_DIR={cfg.cmin_dir} ./fuzz run")
    return 0
