"""Stop the campaign: SIGINT every instance, so each one flushes its stats and
the primary does its AFL_FINAL_SYNC import, then drop the tmux session."""

import subprocess

from .. import log
from .run import session_exists

NAME = "stop"
HELP = "stop the campaign"
DESCRIPTION = """\
SIGINT every instance of the campaign (FUZZ_GROUP picks it), wait up to 30 s,
then drop the tmux session.

SIGINT first so the primary flushes its AFL_FINAL_SYNC import and every
instance writes its final stats."""

GRACE = 30


def configure(p) -> None:
    p.add_argument("--keep-tmux", action="store_true", help="leave the session for reading")
    p.add_argument("--force", action="store_true", help=f"SIGKILL what is alive after {GRACE} s")


def run(args, ctx) -> int:
    cfg = ctx.cfg
    ctx.backend.stop(args.force, GRACE)

    session = cfg.tmux_session
    if not args.keep_tmux and session_exists(session):
        subprocess.run(["tmux", "kill-session", "-t", f"={session}"])
        log.ok(f"tmux session '{session}' killed")

    from ..log import palette
    from . import status

    try:
        print("\n".join(status.single_report(ctx, palette())))
    except Exception as exc:  # noqa: BLE001 - the stop itself is done
        log.warn(f"status failed: {exc}")
    return 0
