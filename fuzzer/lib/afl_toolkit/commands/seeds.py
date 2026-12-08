"""The seed corpora, one directory per group: fuzzer/seeds/<group>/.

Seeds are checked in: they are an input to a campaign, not an artifact of it.
Nothing writes to them except --import and --cmin; afl-fuzz only reads -i.

Every seed carries the harness's FLAG_PREFIX_BYTES-byte flag prefix, which
LLVMFuzzerTestOneInput() reads as its flag seed. --import adds it, three times
per file: all-zero, a mixed pattern, all-ones.
"""

import os
import shutil
import subprocess

from .. import log
from ..config import AFL_ENV
from ..log import Die
from ..util import count_files, flat_name, has_entries

NAME = "seeds"
HELP = "build the seed corpus, minimized with afl-cmin"
DESCRIPTION = """\
  (no options)  list what each group holds
  --import DIR  add DIR's files (under 64 KiB, recursively) to a group - needs
                --group; a new group name creates the group
  --cmin        re-minimize the checked-in seeds in place
  --group <g>   restrict either action to one group

--import adds the flag prefix (three variants per file) and then runs
afl-cmin, so an import only grows the corpus by what adds coverage.
Minimization runs under TC when it is set, so a seed is kept only if it adds
coverage in those test cases."""

PATTERNS = ("00", "2a137f01", "ff")
MAX_IMPORT = 64 * 1024


def configure(p) -> None:
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--import", dest="import_dir", metavar="DIR")
    mode.add_argument("--cmin", action="store_true")
    p.add_argument("--group", default="", metavar="g")


def flag_prefixes(n: int) -> list[bytes]:
    """The three prefixes, each cut (or repeated) to n bytes; one empty prefix
    when the harness takes none."""
    if n <= 0:
        return [b""]
    out = []
    for pat in PATTERNS:
        raw = bytes.fromhex(pat)
        out.append(bytes(raw[i % len(raw)] for i in range(n)))
    return out


def import_files(src, dest, prefixes: list[bytes], min_bytes: int) -> int:
    """Copy every small file under src into dest once per prefix; returns how
    many seeds were written. Never overwrites: a name already taken by
    different bytes moves the counter on."""
    files = sorted(
        os.path.join(root, f)
        for root, _dirs, names in os.walk(src)
        for f in names
        if os.path.isfile(os.path.join(root, f))
    )
    dest.mkdir(parents=True, exist_ok=True)
    n = added = 0
    for f in files:
        try:
            if os.path.getsize(f) >= MAX_IMPORT:
                continue
            with open(f, "rb") as fh:
                body = fh.read()
        except OSError:
            continue
        base = flat_name(os.path.basename(f))
        for prefix in prefixes:
            data = prefix + body
            n += 1
            # Anything not past the prefix exercises nothing.
            if len(data) < min_bytes:
                continue
            while True:
                out = dest / f"imported_{n - 1:05d}_{base}"
                if not out.exists():
                    out.write_bytes(data)
                    added += 1
                    break
                if out.read_bytes() == data:
                    break
                n += 1
    return added


def cmin_into(ctx, group: str, directory) -> bool:
    """afl-cmin over directory, in place. @@ matters: without it the input
    goes through AFL's shared-memory path, which the AFLDriver target honours
    only under afl-fuzz - under showmap it runs on an empty buffer and the
    corpus collapses to a single file."""
    cfg, backend = ctx.cfg, ctx.backend
    tmp = directory.with_name(f"{directory.name}.cmin.{os.getpid()}")
    before = count_files(directory)
    backend.require()
    log.info(f"{group}: afl-cmin over {before} seeds, test cases: {cfg.tc or 'all (TC unset)'}")
    shutil.rmtree(tmp, ignore_errors=True)
    env = [*AFL_ENV, *([f"TC={cfg.tc}"] if cfg.tc else [])]
    backend.run(
        [
            "afl-cmin", "-T", cfg["FUZZ_CMIN_THREADS"], "-i", backend.cpath(directory),
            "-o", backend.cpath(tmp), "-m", "none", "-t", str(cfg["TIMEOUT_FAST"]),
            "--", backend.bin("fast"), "@@",
        ],
        name=f"{cfg.container_prefix}-cmin-{group}", env=env, stdout=subprocess.DEVNULL,
    )  # fmt: skip
    if has_entries(tmp):
        shutil.rmtree(directory)
        tmp.rename(directory)
        log.ok(f"{group}: {before} -> {count_files(directory)} seeds")
        return True
    shutil.rmtree(tmp, ignore_errors=True)
    log.err(f"{group}: afl-cmin produced nothing, keeping the {before} seeds it had")
    return False


def run(args, ctx) -> int:
    cfg = ctx.cfg
    root = cfg.seed_root
    groups = sorted(p.name for p in root.iterdir() if p.is_dir()) if root.is_dir() else []
    if args.group:
        if "/" in args.group or args.group in (".", ".."):
            raise Die(f"bad group name {args.group!r}")
        if not args.import_dir and args.group not in groups:
            raise Die(f"no group '{args.group}' in {root} ({' '.join(groups)})")
        groups = [args.group]

    if args.import_dir:
        src = args.import_dir
        if not os.path.isdir(src):
            raise Die(f"no such directory: {src}")
        if not args.group:
            raise Die(f"--import needs --group (existing: {' '.join(groups)})")
        dest = root / args.group
        added = import_files(src, dest, flag_prefixes(cfg.flag_prefix_bytes), cfg.min_seed_bytes)
        if not added:
            raise Die(f"{args.group}: nothing usable in {src}")
        log.ok(f"{args.group}: imported {added} seeds from {src}")
        if cfg.built("fast"):
            cmin_into(ctx, args.group, dest)
        else:
            log.warn(
                f"no {cfg.bin_of('fast')} - skipping afl-cmin (./fuzz build fast, then"
                f" ./fuzz seeds --cmin --group {args.group})"
            )
        return 0

    if args.cmin:
        if not cfg.built("fast"):
            raise Die(f"{cfg.bin_of('fast')} missing - run ./fuzz build fast")
        failed = 0
        for g in groups:
            if not has_entries(root / g):
                log.warn(f"{g}: no seeds")
                continue
            failed += not cmin_into(ctx, g, root / g)
        return 1 if failed else 0

    if not groups:
        log.info(f"no seed groups in {root} - ./fuzz seeds --import DIR --group <name>")
    for g in groups:
        print(f"{g:<6} {count_files(root / g):>4} seeds  {root / g}")
    return 0
