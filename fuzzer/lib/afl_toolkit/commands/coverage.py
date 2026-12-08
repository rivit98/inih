"""Coverage, through AFL++'s own cov-analysis.

AFL's instrumentation is an edge bitmap: it can tell how much of the map is
covered, never which source line was missed. Source coverage needs the
clang-instrumented `cov` build (-fprofile-instr-generate), and cov-analysis
shells out to llvm-profdata/llvm-cov for it. --edges is the part that needs no
coverage build: afl-showmap -C over a corpus with the campaign's fast binary.
"""

import contextlib
from pathlib import Path

from .. import log
from ..backend import LLVM_TOOL_FN
from ..config import AFL_ENV, san_env
from ..log import Die
from ..util import has_entries

NAME = "coverage"
HELP = "coverage report (cov-analysis), or --edges for the AFL-only metric"
DESCRIPTION = """\
  (no options)         cov-analysis report over the campaign queue (else the seeds)
  --corpus DIR         measure some other corpus
  --ignore REGEX       drop matching files from the report
  --edges              afl-showmap -C: AFL-only edge coverage, no cov build
  --stability          per-line non-deterministic hit counts (needs gawk)
  --search FILE:LINE   which corpus entries reach that line

The report is summary.txt, gaps.txt (uncovered regions by size), HTML, text,
JSON and the merged profdata under $FUZZ_DIR/cov, plus lcov.info at the repo
root. To leave the harness itself out: --ignore '<HARNESS_DIR>/'"""


def configure(p) -> None:
    p.add_argument("--corpus", metavar="DIR")
    p.add_argument("--ignore", default="", metavar="REGEX")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--edges", action="store_const", dest="mode", const="edges")
    mode.add_argument("--stability", action="store_const", dest="mode", const="stability")
    mode.add_argument("--search", metavar="FILE:LINE")


def run(args, ctx) -> int:
    cfg, backend = ctx.cfg, ctx.backend
    backend.require()
    if args.corpus:
        corpus = Path(args.corpus).resolve()
    else:
        corpus = cfg.out_dir if has_entries(cfg.out_dir) else cfg.seed_dir
    if not corpus.is_dir():
        raise Die(f"no corpus: {corpus}")
    b_corpus = backend.cpath(corpus)
    jobs = str(cfg.jobs)
    mode = "search" if args.search else (args.mode or "report")

    if mode == "edges":
        if not cfg.built("fast"):
            raise Die(f"{cfg.bin_of('fast')} missing - run ./fuzz build fast")
        n = sum(1 for p in corpus.rglob("*") if p.is_file())
        log.info(f"afl-showmap -C over {corpus} ({n} files)")
        text = backend.output(
            ["afl-showmap", "-C", "-i", b_corpus, "-o", "/dev/null", "-m", "none",
             "-t", str(cfg["TIMEOUT_FAST"]), "--", backend.bin("fast"), "@@"],
            name=f"{cfg.container_prefix}-edges", env=[*AFL_ENV, *san_env(cfg["FUZZ_MEM_MB"])],
        )  # fmt: skip
        print("\n".join(text.rstrip().splitlines()[-12:]))
        return 0

    if not cfg.built("cov"):
        raise Die(f"{cfg.bin_of('cov')} missing - run ./fuzz build cov")
    exe = f"{backend.bin('cov')} @@"
    env = ["TC="]
    if mode == "stability":
        cmd = ["cov-analysis", "stability", "-d", b_corpus, "-e", exe, "-t", jobs]
        return backend.run(cmd, name=f"{cfg.container_prefix}-cov-stability", env=env).returncode
    if mode == "search":
        cmd = ["cov-analysis", "search", args.search, "-d", b_corpus, "-e", exe, "-t", jobs]
        return backend.run(cmd, name=f"{cfg.container_prefix}-cov-search", env=env).returncode

    out = cfg.cov_dir
    # cov-analysis owns its report directory and refuses one it did not create.
    # Clear the leftovers of v1's old hand-rolled llvm-cov pipeline only.
    if out.is_dir() and not (out / ".cov-analysis-report").exists():
        for p in [*out.glob("*.profraw"), out / "merged.profdata"]:
            p.unlink(missing_ok=True)
        with contextlib.suppress(OSError):
            out.rmdir()
    out.parent.mkdir(parents=True, exist_ok=True)
    log.info(f"{corpus} -> {out}")
    cmd = ["cov-analysis", "report", "-d", b_corpus, "-e", exe, "-o", backend.cpath(out),
           "-t", jobs]  # fmt: skip
    if args.ignore:
        cmd += ["--ignore-regex", args.ignore]
    rc = backend.run(cmd, name=f"{cfg.container_prefix}-cov", env=env).returncode
    if rc == 127:
        raise Die(f"cov-analysis not found in the {backend.kind} backend - see ./fuzz deps")
    if rc:
        raise Die(f"cov-analysis failed (exit {rc})")
    profdata = out / "coverage.profdata"
    if profdata.exists():
        # lcov.info keeps working for anything that consumes it (CI, editors);
        # llvm-cov is resolved in the backend, as cov-analysis resolves it.
        script = (
            f"{LLVM_TOOL_FN}\n"
            'cov=$(find_llvm_tool llvm-cov) || { echo "no llvm-cov in the backend" >&2; exit 1; }\n'
            'out="$1"; shift; "$cov" export "$@" > "$out"'
        )
        extra = [f"-ignore-filename-regex={args.ignore}"] if args.ignore else []
        res = backend.run(
            ["bash", "-c", script, "lcov", backend.cpath(cfg.repo_dir / "lcov.info"),
             backend.bin("cov"), f"-instr-profile={backend.cpath(profdata)}", "-format=lcov",
             *extra],
        )  # fmt: skip
        if res.returncode == 0:
            log.ok(f"lcov.info written: {cfg.repo_dir / 'lcov.info'}")
    return 0
