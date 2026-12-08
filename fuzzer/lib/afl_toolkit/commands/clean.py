"""Remove what a campaign leaves behind. Nothing here is irreplaceable except
`crashes` - everything else is rebuilt or re-derived by another command.

A target named on its own is the current campaign's (FUZZ_GROUP picks it).
--all is every campaign's - all of $FUZZ_DIR/state, every group's crashes and
containers, the logs of every TC.
"""

import shutil
from pathlib import Path

from .. import log
from ..backend.docker import remove_containers
from ..log import Die

NAME = "clean"
HELP = "remove the named builds, logs, state, crashes or containers"
# crashes before state: under --all, state takes every crash with it, and the
# crashes - the one target that is findings - should be what the log reports.
TARGETS = ("builds", "logs", "crashes", "state", "containers")
DESCRIPTION = """\
  <target>...    exactly these, of the current campaign
  --all          every target of every campaign, crashes included

Targets:
  builds      fuzzer/build/*    every variant, rebuilt by 'build'
  logs        $LOG_DIR          triage replays - ${LOG_DIR}_<TC> with TC set
  state       $OUT_DIR          the AFL queues - ends any resume
  crashes     the crashes/ and hangs/ dirs inside $OUT_DIR - FINDINGS
  containers  leftover afl-<project>-<campaign>-* docker containers

Without a target nothing is removed. state and crashes are refused while a
campaign is running - with --all, while any campaign is. Seeds and coverage
output are not targets."""


def configure(p) -> None:
    p.add_argument("targets", nargs="*", metavar="target")
    p.add_argument("--all", action="store_true")


def target_paths(cfg, target: str, every: bool) -> list[Path]:
    if target == "builds":
        return [cfg.build_root]
    if target == "logs":
        paths = [cfg.triage_log_dir]
        if every:
            paths += [cfg.log_dir, *sorted(cfg.log_dir.parent.glob(f"{cfg.log_dir.name}_*"))]
        return [p for p in dict.fromkeys(paths) if p.is_dir() or p == cfg.triage_log_dir]
    if target == "state":
        return [cfg.out_dir, *([cfg.state_root] if every else [])]
    if target == "crashes":
        found = [*cfg.out_dir.glob("*/crashes"), *cfg.out_dir.glob("*/hangs")]
        if every:
            found += [*cfg.state_root.glob("*/*/crashes"), *cfg.state_root.glob("*/*/hangs")]
        return sorted({p for p in found if p.is_dir()})
    return []


def run(args, ctx) -> int:
    if args.all:
        if args.targets:
            raise Die("--all takes no targets: it is every one of them")
        targets = list(TARGETS)
    elif not args.targets:
        raise Die(f"name a target ({' '.join(TARGETS)}) or --all - nothing removed")
    else:
        unknown = [t for t in args.targets if t not in TARGETS]
        if unknown:
            raise Die(f"unknown target(s) {' '.join(unknown)} ({' '.join(TARGETS)})")
        targets = list(dict.fromkeys(args.targets))
    cfg = ctx.cfg
    if {"state", "crashes"} & set(targets) and ctx.backend.running_instances(every=args.all):
        raise Die("a campaign is still running - ./fuzz stop first (or clean something else)")

    log.info(f"cleaning: {' '.join(targets)}")
    for t in targets:
        if t == "containers":
            prefix = f"afl-{cfg.project_name}" if args.all else cfg.container_prefix
            removed = remove_containers(prefix)
            if removed:
                log.ok(f"removed {removed} container(s)")
            continue
        freed = False
        for p in target_paths(cfg, t, args.all):
            if not p.exists():
                continue
            # Never let a bad setting turn this into rm -rf / or ~.
            if p.resolve() in (Path("/"), Path.home().resolve(), cfg.repo_dir.resolve()):
                raise Die(f"refusing to remove '{p}'")
            shutil.rmtree(p)
            freed = True
        if freed:
            log.ok(f"cleaned {t}")
        else:
            log.info(f"{t}: nothing to remove")

    if not args.all and "state" in targets:
        others = sorted(p.name for p in cfg.state_root.glob("*") if p.is_dir())
        if others:
            log.info(
                f"state of other campaigns left: {' '.join(others)} - FUZZ_GROUP=<name>"
                " ./fuzz clean state, or ./fuzz clean --all"
            )
    return 0
