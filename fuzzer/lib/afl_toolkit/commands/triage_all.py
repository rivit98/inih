"""Replay every crash and hang of a campaign, through the same replays as triage.

One work item is one artifact under one variant, not one artifact: replaying
an artifact's variants together and waiting for all of them would cost every
artifact its slowest variant (an MSAN run, a hang holding its core for the full
timeout) while the other slots sat idle.

Written for the machine that is fuzzing: on the host backend every replay runs
under nice -n 19, which leaves the lanes their CPU. Under docker the nice level
stays with the docker client - lower -j there.

Resumable: each log is written atomically, and a replay whose log exists is
dropped before anything starts, so an interrupted sweep continues where it
stopped, and a sweep repeated after new crashes replays only the new ones.
"""

import sys
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path

from .. import log
from ..log import Die
from ..replay import Replayer, is_logged, log_path, select_variants
from ..util import sorted_files

NAME = "triage-all"
HELP = "replay every crash and hang of a campaign through triage"
DESCRIPTION = """\
Replay every crash of $OUT_DIR/<instance>/crashes, then a sample of every
$OUT_DIR/<instance>/hangs - one artifact under one variant per replay, -j
replays at a time, each at nice -n 19 so a running campaign keeps its cores.
FUZZ_GROUP picks the campaign, as everywhere else.

  DIR...  triage every file in these directories instead - a flat directory
          from ./fuzz grab, say. Taken in full: --hang-limit applies only to a
          campaign's hangs/.

Prints one status line - replays done, total, rate - rewritten in place on a
terminal and once a minute otherwise. Every replay leaves its log, the clean
ones (exit 0) included; ./fuzz clean logs empties the directory. A sample of
the hangs, not all of them: a campaign saves far more hangs than crashes, and
each replay of one costs the full timeout."""


def configure(p) -> None:
    p.add_argument("dirs", nargs="*", type=Path, metavar="DIR")
    p.add_argument(
        "-j",
        dest="jobs",
        type=int,
        default=None,
        metavar="N",
        help="replays at a time (default: $JOBS, one per physical core)",
    )
    p.add_argument("--with", dest="only", default="", metavar="a,b", help="variants to replay")
    p.add_argument("--timeout", type=int, default=None, metavar="S", help="per-replay wall clock")
    p.add_argument("--hang-limit", type=int, default=5, metavar="N",
                   help="hangs per instance, evenly spaced (default 5; 0 = all)")  # fmt: skip


def sample(files: list[Path], limit: int) -> list[Path]:
    """At most `limit` entries, evenly spaced through the sorted list, first one
    included. A function of the list alone, so a second sweep picks the same
    hangs - and skips the ones already logged for free."""
    c = len(files)
    k = c if limit <= 0 or c <= limit else limit
    return [files[j * c // k] for j in range(k)]


def campaign_artifacts(out_dir: Path, hang_limit: int) -> tuple[list[Path], list[Path]]:
    try:
        instances = sorted(p for p in out_dir.iterdir() if p.is_dir())
    except OSError:
        instances = []
    crashes: list[Path] = []
    hangs: list[Path] = []
    for inst in instances:
        crashes += sorted_files(inst / "crashes")
        hangs += sample(sorted_files(inst / "hangs"), hang_limit)
    return crashes, hangs


class Progress:
    def __init__(self, total: int):
        self.total = total
        self.done = 0
        self.start = time.monotonic()
        self.tty = sys.stdout.isatty()
        self.last_print = self.start
        self.shown = False

    def line(self) -> str:
        el = max(time.monotonic() - self.start, 1)
        pct = self.done * 100 // self.total
        return f"replayed {self.done}/{self.total} ({pct}%), {self.done / el:.1f}/s"

    def tick(self) -> None:
        now = time.monotonic()
        if self.tty:
            sys.stdout.write(f"\r\033[K{self.line()}")
            sys.stdout.flush()
            self.shown = True
        elif now - self.last_print >= 60:
            log.info(self.line())
            self.last_print = now

    def end(self) -> None:
        if self.shown:
            sys.stdout.write("\r\033[K")
            sys.stdout.flush()
            self.shown = False


def run(args, ctx) -> int:
    cfg = ctx.cfg
    par = args.jobs if args.jobs is not None else cfg.jobs
    if par < 1:
        raise Die("-j must be at least 1")
    if args.hang_limit < 0:
        raise Die("--hang-limit must be 0 or more")
    ctx.backend.require()
    variants = select_variants(cfg, args.only)

    if args.dirs:
        artifacts: list[Path] = []
        for d in args.dirs:
            if not d.is_dir():
                raise Die(f"no such directory: {d}")
            files = sorted_files(d)
            if not files:
                log.warn(f"no files in {d}")
            artifacts += files
    else:
        if not cfg.out_dir.is_dir():
            raise Die(f"no campaign state for '{cfg.campaign}': {cfg.out_dir}")
        crashes, hangs = campaign_artifacts(cfg.out_dir, args.hang_limit)
        log.info(
            f"{len(crashes)} crash(es), {len(hangs)} hang(s) - at most {args.hang_limit}"
            " per instance (--hang-limit, 0 = all)"
        )
        # Crashes first: a sweep interrupted halfway should have spent its
        # time on what a campaign is for.
        artifacts = crashes + hangs
    if not artifacts:
        raise Die("nothing to triage")

    log_dir = cfg.triage_log_dir
    log_dir.mkdir(parents=True, exist_ok=True)
    pairs: list[tuple[str, Path, Path]] = []
    logged = same_name = 0
    queued: set[Path] = set()
    for a in artifacts:
        a = a.resolve()
        for v in variants:
            lp = log_path(log_dir, a, v)
            if is_logged(lp):
                logged += 1
            elif lp in queued:
                # Two artifacts, one log name (the same file name in a lane's
                # crashes/ and hangs/): the first - the crash - is replayed,
                # and the two must never write one .tmp at once.
                same_name += 1
            else:
                queued.add(lp)
                pairs.append((v, a, lp))
    if same_name:
        log.warn(f"{same_name} replay(s) skipped: their log name is taken by an earlier artifact")
    total = len(pairs)
    log.info(
        f"{len(artifacts)} artifact(s) x {len(variants)} variant(s) ({' '.join(variants)}):"
        f" {total} to replay, {logged} already logged -> {log_dir}"
    )
    if not total:
        log.ok("nothing left to replay")
        return 0
    log.info(f"{par} replay(s) at a time")

    kwargs = {"nice": True}
    if args.timeout is not None:
        if args.timeout < 1:
            raise Die("--timeout must be at least 1")
        kwargs["timeout"] = args.timeout
    replayer = Replayer(ctx, **kwargs)
    progress = Progress(total)
    failures = 0
    pool = ThreadPoolExecutor(max_workers=par)
    try:
        it = iter(pairs)
        pending = set()
        # Bounded submission: a sweep of 100,000 replays should not queue
        # 100,000 futures before the first one finishes.
        for item in it:
            pending.add(pool.submit(replayer.replay, *item))
            if len(pending) >= par * 2:
                break
        while pending:
            done, pending = wait(pending, timeout=1, return_when=FIRST_COMPLETED)
            for fut in done:
                try:
                    fut.result()
                except OSError as exc:
                    failures += 1
                    progress.end()
                    log.err(f"replay failed: {exc}")
                progress.done += 1
                nxt = next(it, None)
                if nxt is not None:
                    pending.add(pool.submit(replayer.replay, *nxt))
            progress.tick()
    except KeyboardInterrupt:
        replayer.stop_all()
        pool.shutdown(wait=True, cancel_futures=True)
        progress.end()
        if progress.tty:
            print(progress.line())
        log.warn("interrupted - run again to resume")
        return 130
    pool.shutdown()
    progress.end()
    log.info(progress.line())
    if failures:
        raise Die(f"{failures} replay(s) failed to run - see above; re-running resumes")
    log.ok(f"{total} replay(s) done - the logs are in {log_dir}")
    return 0
