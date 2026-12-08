"""Move every crash and hang of remote campaigns here, one flat directory per
campaign group: DIR/artifacts_<group>/.

Moved, not copied (rsync --remove-source-files): the next grab brings only what
is new. One rsync per source directory, never one per group: given two files
of the same name in one transfer, rsync keeps one and still removes both
sources. A name already in DIR is kept, renamed <name>,dup<ns>, by --backup.
All transfers to a host share one ssh connection (ControlMaster).
"""

import shlex
import subprocess
import tempfile
import time
from pathlib import Path

from .. import log
from ..log import Die
from ..util import count_files

NAME = "grab"
HELP = "move the crashes and hangs of remote hosts here: -o DIR IP..."
DESCRIPTION = """\
Every crash and hang under $REMOTE_CAMPAIGN_DIR/state (default
/root/fuzz/<project>/state), of every group and instance - the crashes.<date>/
AFL leaves on a restart included - is moved into DIR/artifacts_<group>/, flat
and under its own name. A host that fails is reported and the rest still run;
the exit status is non-zero if any failed."""


def configure(p) -> None:
    p.add_argument("-o", dest="out", required=True, type=Path, metavar="DIR")
    p.add_argument("hosts", nargs="+", metavar="IP")


def remote_dirs(ssh: list[str], host: str, state: str) -> list[str]:
    find = (
        f"cd {shlex.quote(state)} && find . -mindepth 3 -maxdepth 3 -type d"
        " \\( -name 'crashes*' -o -name 'hangs*' \\) | sort"
    )
    res = subprocess.run([*ssh, f"root@{host}", find], capture_output=True, text=True)
    if res.returncode:
        raise OSError(res.stderr.strip() or f"ssh exit {res.returncode}")
    return [d.removeprefix("./") for d in res.stdout.splitlines() if d.strip()]


def run(args, ctx) -> int:
    cfg = ctx.cfg
    out: Path = args.out
    out.mkdir(parents=True, exist_ok=True)
    state = f"{cfg.remote_campaign_dir}/state"
    failed = []
    with tempfile.TemporaryDirectory(prefix="afl-grab-") as ctl:
        ssh = ["ssh", "-o", "ControlMaster=auto", "-o", f"ControlPath={ctl}/%C",
               "-o", "ControlPersist=60"]  # fmt: skip
        for host in args.hosts:
            log.step(host)
            rc = 0
            try:
                for d in remote_dirs(ssh, host, state):
                    group = d.split("/", 1)[0]
                    dest = out / f"artifacts_{group}"
                    dest.mkdir(parents=True, exist_ok=True)
                    # -c: a same-named file is compared by content, not mtime.
                    res = subprocess.run([
                        "rsync", "-az", "-h", "-c", "-e", shlex.join(ssh),
                        "--info=name1,stats0", "--remove-source-files",
                        "--include=id*", "--exclude=*", "--backup",
                        f"--suffix=,dup{time.time_ns()}",
                        f"root@{host}:{state}/{d}/", f"{dest}/",
                    ])  # fmt: skip
                    rc = rc or res.returncode
            except OSError as exc:
                log.err(f"{host}: {exc}")
                rc = 1
            subprocess.run([*ssh, "-O", "exit", f"root@{host}"], capture_output=True)
            if rc:
                log.err(f"{host}: failed (exit {rc})")
                failed.append(host)
            else:
                log.ok(f"{host}: done")
    for d in sorted(out.glob("artifacts_*")):
        if d.is_dir():
            log.ok(f"{count_files(d)} files in {d}")
    if failed:
        raise Die(f"failed: {' '.join(failed)}")
    return 0
