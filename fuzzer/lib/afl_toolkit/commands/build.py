"""Build the harness variants, through whichever backend FUZZ_BACKEND resolves to.

$HARNESS_DIR is a CMake project with an LLVMFuzzerTestOneInput harness; afl-cc
links its own libAFLDriver.a for it (-fsanitize=fuzzer on the link line of an
AFL build). Its CMakeLists.txt leaves every instrumentation flag to the
AFL_USE_* environment variables, and gets -DFUZZ_VARIANT=<variant>,
-DFUZZ_REPRO_SANITIZER=memory (repro-msan) and $FUZZ_CMAKE_ARGS from here.

The build type is RelWithDebInfo with its flags reset to -O2 -g: CMake's
default adds -DNDEBUG, and the target's assert()s are oracles.
"""

import os
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

from .. import log
from ..log import Die
from ..util import human_age, human_size

NAME = "build"
HELP = "build the harness variants (all, or the ones named)"
DESCRIPTION = """\
Build the harness variants.

  ./fuzz build                  every variant in FUZZ_VARIANTS
  ./fuzz build msan lsan        only these
  ./fuzz build --clean [...]    wipe fuzzer/build first - also how you switch backends

Variant names are checked before anything builds, so a typo in the last one
does not cost the builds in front of it. A variant that fails does not stop the
rest; the summary gives each one's time, size and binary, or its exit status
and log, and the command exits non-zero if any failed. Every build writes its
full output to fuzzer/build/<variant>/build.log.

  fast        no sanitizer (LTO when available)  throughput lanes, cmin, showmap
  asan        ASAN + UBSAN                       full-check lanes, triage
  cmplog      CMPLOG                             -c of the cmplog lanes
  msan        MSAN (afl-clang-fast)              triage
  lsan        LSAN + __AFL_LEAK_CHECK            the lsan lane, triage
  laf         laf-intel                          laf lanes
  sand-asan   ASAN+UBSAN, fork server, no edges  -w oracle on native lanes
  sand-msan   MSAN, fork server, no edges        -w oracle on native lanes
  cov         clang coverage, no engine          ./fuzz coverage
  repro       ASAN+UBSAN, -O0, no engine         debugging a finding
  repro-msan  MSAN, no engine                    debugging an MSAN-only finding"""


@dataclass(frozen=True)
class Variant:
    target: str  # the CMake target: fuzz, fuzz2 or fuzz_cov
    env: tuple[str, ...] = ()
    cmake: tuple[str, ...] = ()
    # None: FUZZ_CC_MODE decides. "fast": pinned to afl-clang-fast.
    cc_mode: str | None = None
    plain_clang: bool = False  # engine-free: plain clang, no afl-cc


VARIANTS: dict[str, Variant] = {
    "fast": Variant("fuzz"),
    "asan": Variant("fuzz", ("AFL_USE_ASAN=1", "AFL_USE_UBSAN=1")),
    "cmplog": Variant("fuzz", ("AFL_LLVM_CMPLOG=1",)),
    # MSAN is pinned to afl-clang-fast: built in LTO mode the binary links, but
    # its fork server dies with SIGSEGV on the first exec.
    "msan": Variant("fuzz", ("AFL_USE_MSAN=1",), cc_mode="fast"),
    "lsan": Variant("fuzz", ("AFL_USE_LSAN=1",)),
    # laf-intel: multi-byte compares split into byte compares, so the edge map
    # sees partial progress on keywords and magic values CMPLOG does not solve.
    "laf": Variant("fuzz", ("AFL_LLVM_LAF_ALL=1",)),
    # SAND oracles: sanitizer builds with a fork server but no edge map, handed
    # to a native lane with -w (AFL_SAN_ABSTRACTION in config.AFL_ENV).
    "sand-asan": Variant("fuzz", ("AFL_USE_ASAN=1", "AFL_USE_UBSAN=1", "AFL_LLVM_ONLY_FSRV=1")),
    "sand-msan": Variant("fuzz", ("AFL_USE_MSAN=1", "AFL_LLVM_ONLY_FSRV=1"), cc_mode="fast"),
    # Deliberately NOT afl-cc: no engine and no instrumentation, so llvm-cov
    # measures the library, not AFL's edge counters.
    "cov": Variant("fuzz_cov", plain_clang=True),
    "repro": Variant("fuzz2", plain_clang=True),
    "repro-msan": Variant("fuzz2", cmake=("-DFUZZ_REPRO_SANITIZER=memory",), plain_clang=True),
}


def configure(p) -> None:
    p.add_argument("variants", nargs="*", metavar="variant", help="build only these")
    p.add_argument("--clean", action="store_true", help="wipe fuzzer/build/ first")


@dataclass
class Toolchain:
    """What the backend compiles with, decided once per ./fuzz build."""

    lto: bool
    ar: str | None = None
    ranlib: str | None = None
    notes: list[str] = field(default_factory=list)


def detect_toolchain(backend, cc_mode: str) -> Toolchain:
    # afl-clang-fast and afl-clang-lto are the same binary as afl-cc - the name
    # selects the mode, and a plain afl-cc means PCGUARD. LTO is the one worth
    # having: collision-free edge IDs, so two edges never share a map slot.
    if cc_mode == "lto":
        lto = True
    elif cc_mode == "fast":
        lto = False
    else:
        lto = backend.lto_available()
    tc = Toolchain(lto)
    if lto:
        # LTO puts bitcode in the .o files, so the archiver must be LLVM's;
        # versioned names (llvm-ar-22) count.
        tc.ar = backend.llvm_tool("llvm-ar")
        tc.ranlib = backend.llvm_tool("llvm-ranlib")
        if not (tc.ar and tc.ranlib):
            tc.notes.append("LTO without llvm-ar/llvm-ranlib: static libraries may not link")
    return tc


def compile_env(variant: Variant, tc: Toolchain) -> tuple[list[str], list[str], str]:
    """(env, extra cmake args, compiler) for one variant."""
    if variant.plain_clang:
        return ["CC=clang", "CXX=clang++"], [], "clang"
    lto = tc.lto and variant.cc_mode != "fast"
    cc = "afl-clang-lto" if lto else "afl-clang-fast"
    env = [f"CC={cc}", f"CXX={cc}++"]
    cmake: list[str] = []
    if lto and tc.ar and tc.ranlib:
        env += [f"AR={tc.ar}", f"RANLIB={tc.ranlib}"]
        cmake += [f"-DCMAKE_AR={tc.ar}", f"-DCMAKE_RANLIB={tc.ranlib}"]
    return env, cmake, cc


def _tee(cmd: list[str], logfh, quiet: bool, env: dict[str, str]) -> int:
    """Run cmd, its output to the log and (unless quiet) the terminal."""
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            env=env,
        )
    except FileNotFoundError as exc:
        msg = f"{exc.filename}: not found\n"
        logfh.write(msg.encode())
        print(msg, end="")
        return 127
    assert proc.stdout is not None
    for chunk in iter(lambda: proc.stdout.read1(65536), b""):
        logfh.write(chunk)
        logfh.flush()
        if not quiet:
            os.write(1, chunk)
    return proc.wait()


def build_variant(ctx, name: str, tc: Toolchain) -> int:
    cfg, backend = ctx.cfg, ctx.backend
    variant = VARIANTS[name]
    hdir = cfg.build_root / name
    hdir.mkdir(parents=True, exist_ok=True)
    env, ar_args, cc = compile_env(variant, tc)
    env += list(variant.env)
    log.step(f"building '{name}' ({variant.target}) -> {hdir}")
    configure_cmd = [
        "cmake",
        "-S", backend.cpath(cfg.harness_path),
        "-B", backend.cpath(hdir),
        "-DCMAKE_BUILD_TYPE=RelWithDebInfo",
        "-DCMAKE_C_FLAGS_RELWITHDEBINFO=-O2 -g",
        "-DCMAKE_CXX_FLAGS_RELWITHDEBINFO=-O2 -g",
        *cfg["FUZZ_CMAKE_ARGS"],
        f"-DFUZZ_VARIANT={name}",
        *ar_args,
        *variant.cmake,
    ]  # fmt: skip
    build_cmd = [
        "cmake", "--build", backend.cpath(hdir), "--target", variant.target,
        "-j", str(os.cpu_count() or 1),
    ]  # fmt: skip
    cname = f"{cfg.container_prefix}-build-{name}"
    logpath = hdir / "build.log"
    with logpath.open("wb") as fh:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        fh.write(
            f"=== {stamp}  variant={name}  target={variant.target}  backend={backend.kind}\n"
            f"=== env: {' '.join(env)}\n".encode()
        )
        print(f"    compiler: {cc}", flush=True)
        fh.write(f"=== configure: {' '.join(configure_cmd)}\n".encode())
        # The configure step is noise when it works: log only, tail on failure.
        start = fh.tell()
        rc = _tee(
            backend.command(configure_cmd, name=cname, env=env),
            fh,
            quiet=True,
            env=backend.proc_env,
        )
        if rc:
            fh.flush()
            text = logpath.read_bytes()[start:].decode(errors="replace").splitlines()
            print("\n".join(text[-25:]))
        else:
            fh.write(f"=== build: {' '.join(build_cmd)}\n".encode())
            rc = _tee(
                backend.command(build_cmd, name=cname, env=env),
                fh,
                quiet=False,
                env=backend.proc_env,
            )
    if rc:
        log.err(f"'{name}' build failed (exit {rc}) - full log: {logpath}")
    else:
        log.ok(f"{name} built - log: {logpath}")
    return rc


def run(args, ctx) -> int:
    cfg = ctx.cfg
    unknown = [v for v in args.variants if v not in cfg.variants]
    if unknown:
        raise Die(f"unknown variant(s) {' '.join(unknown)} ({' '.join(cfg.variants)})")
    variants = list(dict.fromkeys(args.variants)) or list(cfg.variants)
    backend = ctx.backend
    backend.require()
    if args.clean and cfg.build_root.exists():
        import shutil

        shutil.rmtree(cfg.build_root)

    needs_afl = any(not VARIANTS[v].plain_clang for v in variants)
    tc = detect_toolchain(backend, cfg["FUZZ_CC_MODE"]) if needs_afl else Toolchain(False)
    for note in tc.notes:
        log.warn(note)

    results: dict[str, tuple[int, float]] = {}
    for v in variants:
        t0 = time.monotonic()
        rc = build_variant(ctx, v, tc)
        results[v] = (rc, time.monotonic() - t0)

    log.step("build summary")
    failed = 0
    for v in variants:
        rc, took = results[v]
        b: Path = cfg.bin_of(v)
        age = human_age(int(took))
        if rc == 0 and cfg.built(v):
            log.ok(f"{v:<10} built   {age:>6}  {human_size(b.stat().st_size):>5}  {b}")
        else:
            failed += 1
            reason = "no binary" if rc == 0 else f"exit {rc}"
            log.err(f"{v:<10} FAILED  {age:>6}  {reason:<9} {cfg.build_root / v / 'build.log'}")
    if failed:
        raise Die(f"{failed} of {len(variants)} variant(s) failed")
    return 0
