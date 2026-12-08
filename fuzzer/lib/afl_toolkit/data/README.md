# AFL++ campaign toolkit (v2)

One entry point, `./fuzz`, for building, running, watching and triaging a
multi-core AFL++ campaign. The toolkit is project-agnostic Python (3.14+,
standard library only); everything project-specific lives in
`fuzzer/project.toml`, the plans and the harness directory.

Source of truth: `fuzzing-tools/src/afl_toolkit/`. Install or update a project
from the fuzzing-tools checkout with

    uv run afl-toolkit install <project-dir>            # or:
    PYTHONPATH=src python3.14 -m afl_toolkit install <project-dir>
    ./fuzz install <other-project-dir>                  # from any installed project

`fuzz`, `fuzzer/lib/`, this README and `project.toml.example` are replaced on
every install. The plans, `project.toml`, the seeds and the harness belong to
the project and are only added when they are missing (`--plans` overwrites the
stock plans). A v1 install is upgraded in place: its `project.conf` is
converted to `project.toml`.

## Layout

    fuzz                     wrapper: finds Python 3.14+, runs fuzzer/lib/afl_toolkit
    fuzzer/
      project.toml           this project's settings (project.toml.example lists them all)
      lib/afl_toolkit/       the toolkit
      plans/<n>.plan         lane mixes, one per core count
      seeds/<group>/         checked-in seed corpora, one dir per group
      build/<variant>/       build trees (git-ignored)
    $HARNESS_DIR/            CMake harness project: fuzz, fuzz2, fuzz_cov targets

Campaign state lives outside the repo, in `../fuzz/$PROJECT_NAME/`
(`state/<group>/`, `logs/`, `cov/`, `corpus.cmin/`), so `git clean` never
removes a running campaign.

## Workflow

    ./fuzz deps                            # what is missing
    ./fuzz build                           # every variant in FUZZ_VARIANTS
    ./fuzz seeds --import DIR --group g    # add files (prefix added, cmin'd)
    FUZZ_GROUP=g ./fuzz run                # tmux: window 0 dashboard, 1..N lanes
    ./fuzz run --dry-run                   # ... or just print each lane's command
    ./fuzz status [--loop]                 # dashboard
    ./fuzz triage-all                      # replay every crash/hang into logs/
    ./fuzz stop
    ./fuzz cmin                            # minimized queue for the next run
    ./fuzz coverage                        # cov-analysis report (or --edges)

Every command answers `-h`. `FUZZ_BACKEND=auto` uses a local AFL++ when
`afl-fuzz` is on PATH and the `aflplusplus/aflplusplus:stable` docker image
otherwise. Switching backends needs `./fuzz build --clean`.

## Configuration

`fuzzer/project.toml` holds the project's settings; `project.toml.example`
documents every key. The environment overrides any key for one run
(`JOBS=8 ./fuzz run`, `TIMEOUT_SAN=8000 ./fuzz run`). Unknown keys are
reported. Relative paths in the file are relative to the repository root.

Per-run choices are environment only:

| variable          | effect                                                         |
|-------------------|----------------------------------------------------------------|
| `FUZZ_GROUP`      | seeds from `fuzzer/seeds/<group>`, and the campaign's name      |
| `TC`              | the test case or group the harness runs (independent of the group) |
| `JOBS`            | lanes; default one per physical core, capped by `FUZZ_MAX_JOBS` |
| `FUZZ_PLAN`       | `auto`, a plan name (`2`, `8`, ...) or a path                   |
| `FUZZ_CORE_OFFSET`| pin lane i to physical core n+i                                 |
| `VERBOSE`         | reaches the harness on triage replays                           |
| `FUZZ_PYTHON`     | the interpreter `./fuzz` runs                                   |

## The harness contract

`$HARNESS_DIR/CMakeLists.txt` builds three targets:

| target     | built by          | what it is                                               |
|------------|-------------------|----------------------------------------------------------|
| `fuzz`     | afl-cc            | `LLVMFuzzerTestOneInput`, linked with `-fsanitize=fuzzer` (libAFLDriver) |
| `fuzz2`    | clang, `-DREPRODUCER` | engine-free file replay with ASAN+UBSAN (MSAN for repro-msan) |
| `fuzz_cov` | clang, `-DREPRODUCER` | engine-free file replay with `-fprofile-instr-generate` |

`./fuzz build` passes `-DFUZZ_VARIANT=<variant>` (and
`-DFUZZ_REPRO_SANITIZER=memory` for repro-msan) plus `FUZZ_CMAKE_ARGS`. A
target library built with `add_subdirectory()` must take the repro/cov flags
from `FUZZ_VARIANT` itself; the template's `TARGET_FLAGS` does that. The build
type is RelWithDebInfo with `-O2 -g` and no `-DNDEBUG`: asserts are oracles.

The harness reads:

- the first `FLAG_PREFIX_BYTES` bytes as a flag seed for its PRNG, the rest
  as target input. Seeds and the empty default seed carry the prefix.
- `TC` - one group or test case to run (unset: all). An unknown name exits 1.
- `VERBOSE` - print `=== Running <test> ===` per test case (triage uses it).
- `__AFL_LEAK_CHECK()` after each input, for the lsan lane.

## Build variants

| variant      | instrumentation                     | used for                                  |
|--------------|-------------------------------------|-------------------------------------------|
| `fast`       | none (LTO when available)           | throughput lanes, cmin, showmap           |
| `asan`       | ASAN + UBSAN                        | full-check lanes, triage                  |
| `cmplog`     | CMPLOG                              | `-c` of the cmplog lanes                  |
| `msan`       | MSAN (afl-clang-fast)               | triage                                    |
| `lsan`       | LSAN + `__AFL_LEAK_CHECK`           | the lsan lane, triage                     |
| `laf`        | laf-intel                           | laf lanes                                 |
| `sand-asan`  | ASAN+UBSAN, fork server, no edges   | `-w` oracle on native lanes               |
| `sand-msan`  | MSAN, fork server, no edges         | `-w` oracle on native lanes               |
| `cov`        | clang coverage, no engine           | `./fuzz coverage`                         |
| `repro`      | ASAN+UBSAN, -O0, no engine          | debugging a finding                       |
| `repro-msan` | MSAN, no engine                     | debugging an MSAN-only finding            |

`FUZZ_VARIANTS` picks the subset a project has. For C++ targets drop `msan`,
`sand-msan` and `repro-msan`: without an MSAN-built libc++ they report false
positives. `FUZZ_CC_MODE=lto|fast` overrides the LTO detection.

## Plans

A plan is one lane per line:

    name | variant | afl-fuzz args | env

- `name` is the tmux window, container and `-S` name. The lane called `main`
  is the `-M` hub and must come first; every other lane gets `-S <name> -z`.
- `variant` is the build that lane runs. A lane whose build is missing is
  dropped with a warning.
- `env` is space-separated `K=V` pairs added to the lane.

Tokens in the args (whole words only):

| token           | expands to                                                    |
|-----------------|---------------------------------------------------------------|
| `DICT`          | the dictionary; `-x DICT` is dropped when the project has none |
| `CMPLOG`        | the cmplog binary; the lane is dropped when it is not built   |
| `FMT`           | text or binary for the seed group (`-a FMT`)                  |
| `ASAN_ORACLE`   | the sand-asan binary; `-w` is dropped when it is not built    |
| `MSAN_ORACLE`   | the sand-msan binary; `-w` is dropped when it is not built    |
| `TIMEOUT_FAST`, `TIMEOUT_SAN`, `TIMEOUT_MSAN` | the `-t` values; lanes without `-t` get `TIMEOUT_FAST` |

`FUZZ_PLAN=auto` (the default) takes the smallest numbered plan with at least
`JOBS` lanes and runs its first `JOBS` lanes. That is why every plan is
ordered by what to keep when cores are short. A malformed line is reported
with its file and line number before anything starts.

### Plan parameters

| flag / env                  | effect                                                      |
|-----------------------------|-------------------------------------------------------------|
| `-p <schedule>`             | power schedule: explore, fast, exploit, coe, rare, lin, quad, seek, mmopt |
| `-P explore` / `-P exploit` | mutation strategy: favour new paths or depth in found ones  |
| `-Z`                        | sequential queue walk instead of weighted picks             |
| `-L <n>`                    | MOpt operator scheduling                                    |
| `-c <bin> -l 2AT`           | CMPLOG/RedQueen; `A` arithmetic, `T` transform solving      |
| `-a text\|binary`           | input format hint for the mutators                          |
| `-w <bin>`                  | SAND oracle: re-run selected inputs under a sanitizer build |
| `-x <dict>`                 | dictionary                                                  |
| `AFL_DISABLE_TRIM=1`        | skip trimming new entries                                   |
| `AFL_CMPLOG_ONLY_NEW=1`     | CMPLOG only on new entries, not on the seeds                |
| `AFL_FINAL_SYNC=1`          | main pulls every lane's queue on exit (for `./fuzz cmin`)   |

The environment every lane shares (`AFL_ENV`, `san_env`) is in
`lib/afl_toolkit/config.py`, with a comment on each entry.

### The instance mix

| plan      | lanes                                                                             |
|-----------|-----------------------------------------------------------------------------------|
| `2.plan`  | main (SAND oracles) + cmplogat                                                    |
| `8.plan`  | main, asan, cmplogat, laf, then four native lanes, each with a different schedule/strategy |
| `16.plan` | 8.plan + lsan, asan2, cmplog2 and five more native lanes (every schedule once)    |
| `32.plan` | 16.plan + more ASAN, laf and CMPLOG lanes, and schedule × strategy duplicates     |

A few lanes find what no other lane can: the hub, full ASAN, CMPLOG, laf and
lsan. Every other core goes to search diversity: native lanes that differ in
power schedule, strategy, trimming and dictionary, carrying SAND oracles so
they keep native speed and still report memory errors. Each plan's header
explains its own trade-offs. Project-specific plans go next to these; install
never touches them.

### Two campaigns on one host

Each `FUZZ_GROUP` has its own state, tmux session and containers. Pin the
second campaign to other cores:

    FUZZ_GROUP=a JOBS=8 ./fuzz run
    FUZZ_GROUP=b JOBS=8 FUZZ_CORE_OFFSET=8 ./fuzz run

## Triage

`./fuzz triage <artifact>` replays one input under every built variant of
`TRIAGE_VARIANTS`; `./fuzz triage-all` does it for every crash and a sample of
the hangs of a campaign, one artifact × variant per work item, resumable. Logs:

    $LOG_DIR/[<lane>__]<artifact>__<variant>.log       (${LOG_DIR}_<TC> with TC set)

each headed by `### artifact :`, `### variant  :`, `### options  :` and ended by
`### exit: <status>` (`### TIMED OUT after <n>s` for 124).

## Requirements

`./fuzz deps` checks all of them.

- Python 3.14+ on the host (nothing else from PyPI)
- AFL++ (host, or the docker image): afl-fuzz, afl-cc, afl-clang-fast,
  afl-clang-lto (optional), afl-showmap, afl-cmin, afl-tmin, afl-whatsup
- cmake, make, clang, bash, timeout; llvm-ar/llvm-ranlib (versioned names count) for LTO
- tmux (run, stop), taskset (host backend), ssh + rsync (grab, remote status;
  remote hosts need python3 for status)
- llvm-profdata, llvm-cov, cov-analysis (`./fuzz coverage`), gawk (`--stability`)
- llvm-symbolizer (symbolized triage stacks)
