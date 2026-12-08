---
name: triage-crash
description: Use when given an inih fuzzer artifact (AFL crash or hang file), the sanitizer log from replaying one, or a logs/ directory of such logs, or when asked to triage crashes, add an RA()/RF() reproducer to main.cpp, or write a report/reportN.md for upstream.
argument-hint: <artifact | logs dir> [sanitizer log]
---

# Crash triage

Input: $ARGUMENTS

You get a fuzzer **artifact** and the **sanitizer log** from replaying it
(`./fuzz triage <artifact>` writes one log per build into `../fuzz/inih/logs/`,
`logs_<TC>/` with `TC` set), or a whole logs directory of them. For every new
root cause you produce:

1. an `RA()` entry in `src/fuzz/main.cpp`, to find the test case that fails
2. an `RF()` entry in `main.cpp`, a self-contained reproducer inside the harness
3. `report/reportN.md`, a report ready to submit upstream - see
   [report-template.md](report-template.md)

Triage establishes whether the problem is real, new and the library's, and
then produces the entries without deeper analysis. Everything runs on this
checkout's `repro` build: no clean upstream tree (§3).

**Batch the work, rebuild once per phase.** Every edit of `main.cpp`
recompiles the harness, so never go root by root: cluster all the roots first
(§1), add *all* their `RA()` entries in one edit and rebuild once (§5), run
`vc<n>` for all of them, then paste *all* the `RF()` blocks in one edit and
rebuild once (§6). The same goes for `RR()` (identical to `RA()`) and for the
temporary `RF(99)` copies. Number the roots 1..N up front.

**Do not dig into the library.** The cause is not needed to file a report. The
sanitizer stack, the failing `test_*` function and the variant are enough;
reading `ini.c` is for duplicate checks only (§7), never for explaining the bug.

## 1. Many logs: group, then dedup by replay

```
uv run --directory ~/workspace/fuzzing/fuzzing-tools libfuzzer-parse <logs dir> > parse.txt
```

The parser groups by top frames. Its groups are not root causes:

- Its counts mix builds. `fast` logs have no stack, so its
  `SIGSEGV unknown` / `SIGABRT unknown` groups pool unrelated roots under one
  representative. Never size a root by them.
- One root shows up as many groups: ASAN, LSAN and `fast` each report it
  differently, and the same `ini.c` line appears once per entry point
  (`ini_parse_string`, `_stream`, `_file`, `INIReader`) and once per variant
  copy (`<variant>_ini_parse_stream`).

Replay each group's `input:` through the reproducer and compare the
**replay**, not the parser's site:

```
( ulimit -s 8192; VERBOSE=1 timeout 30 fuzzer/build/repro/fuzz2 <artifact> )
```

Script it over all groups in parallel (`xargs -P`), keep the `SUMMARY:` line,
the UBSAN `runtime error:` line, the first `ini.c` frames and the `variant`
line VERBOSE prints, and cluster on those. The variant is part of the root:
the same `ini.c` line under two variants with different `INI_*` settings can
be two bugs - or one, when the settings it needs are shared (compare the two
`variants.def` lines).

If `./fuzz build` is running (`pgrep -af 'fuzz build'`), it rebuilds `repro`
last and will replace `fuzz2` under you: copy `fuzz2` to the scratchpad and
replay that. Never run `cmake --build` in a build directory that
`./fuzz build` is working on.

## 2. Is it new, and is it the library?

- Compare with the `RA()`/`RF()` groups under `harvested cases` at the bottom
  of `main.cpp`, each tagged with its `reportN.md`, and the reports in
  `report/` (`report/README.md` lists them). The same root cause reached from
  a different entry point or variant is a duplicate, not a new report.
- An allocation frame in `main.cpp` (`heap_copy`, `mem_reader`, `fmemopen`)
  means suspect the harness first. Before blaming the library, read the
  contract in `ini.h`: a reader handed to `ini_parse_stream` must behave like
  `fgets` with a NUL inside `num`; a handler must not keep the pointers it is
  given.
- A crash inside `test_inireader` / `test_inireader_alt` with no `ini.c` / `INIReader.cpp` frame
  between the harness and libstdc++ is a harness bug.
- The harness is deterministic: the flag seed picks the variant, the reader,
  the failing handler call and the failing allocation. A replay that does not
  reproduce is a sanitizer or environment difference (stack size, `fast` vs
  ASAN), not flakiness. A replay that hits the 30 s timeout is a hang, not
  "does not reproduce".

## 3. Why no clean upstream tree

The library sources here are upstream's, unpatched. Check that this prints
nothing (the working tree included):

```
git diff $(git merge-base HEAD origin/master) -- ini.c ini.h cpp
```

Then the repro build is upstream at the merge base, and that commit is the
report's code version. If the diff is not empty, stop and ask: a library
patch makes every finding suspect. Build a clean tree under `./scratch` only
when `git fetch origin && git log --oneline HEAD..origin/master -- ini.c ini.h cpp`
shows upstream changed the code since the merge base.

## 4. The reproducer build

`fuzz2` is the harness without a fuzzing engine (`-DREPRODUCER`, everything
at `-O0`, `-fsanitize=address,undefined -fno-sanitize-recover=all`), in
`fuzzer/build/repro`. Every variant copy of `ini.c` and `INIReader.cpp` are
compiled into it with the same flags.

After editing `main.cpp`, rebuild incrementally:

```
cmake --build fuzzer/build/repro --target fuzz2
```

Only when the directory is missing or its `CMakeCache.txt` does not match
`fuzzer/lib/afl_toolkit/commands/build.py`, configure it with
`./fuzz build repro`. Never create a build directory outside `fuzzer/build/`.
There is no MSAN reproducer (C++ harness); an uninitialized read shows up only
through its effects under ASAN/UBSAN.

## 5. RA: find the failing test case

Under `/* ── harvested cases ── */` near the bottom of `main.cpp` (inside
`#if defined REPRODUCER`, before the replay `main()`), add the next free
numbers (`RR` is identical to `RA`). Add **every** root's entry in this one
edit, then rebuild **once**:

```c
/* reportN.md */
RA(n, "/absolute/path/to/artifact")
```

Then run all of them from the one binary:

```
for n in 1 2 3; do VERBOSE=1 stdbuf -o0 fuzzer/build/repro/fuzz2 vc$n > vc$n.out 2> vc$n.err; done
```

- stdout gets a ready-to-paste `RF(n, test_func, ...)` block per test case,
  printed just before it runs. Without `stdbuf -o0` the crash eats the
  buffered block. The last block printed is the failing one.
- stderr gets `=== Running <test> ===` before each test case and the
  `variant <name>` it picked. The first round of `Running` lines is the
  warm-up in `LLVMFuzzerInitialize()`, not the artifact. In the second round,
  the last `Running` line before the sanitizer report is the failing test
  case, and the `test_*` frame in the stack trace should agree. Note its
  `variant` line: that is the configuration the report is about.
- `TC=<test case or test_main>` runs only that. A `TC` left in the environment
  restricts every later run.

## 6. RF: the reproducer

Paste the printed blocks under their `RA()`s - all roots in one edit, then one
rebuild (script the paste from the `vc<n>.out` files: the failing block is the
last one, ending at the first `\n)\n`). Above it put the sanitizer that
caught the bug and the variant in a few words, then the `gh` command that
files the issue (written once the report and its title exist - see
[report-template.md](report-template.md)):

```c
/* ASAN, variant heap_realloc */
// gh issue create --repo benhoyt/inih --body-file report/reportN.md --title "<area>: <what breaks> <when>"
RF(n,
test_parse_stream,
((struct flags_t){
  .seed = 0x...,
  .rng = 0x...ULL,
  .alloc_fail_nth = 0,
}),
"\x5b\x61\x5d...",
25
)
```

`.rng` is the PRNG state as the test case got it: it replays the same variant,
reader and handler choices. Rebuild. `fuzz2 tc<n>` has to fail with the same
`SUMMARY` as the log, under the same sanitizer
(`tc<n>` skips `T()`, so VERBOSE prints no variant line: the
`<variant>_ini_*` frames name it, and `rf_data.py <n> --choices` decodes it
from `.rng` - report-template §7).

**`alloc_fail_nth` is not 0:** the `allocation N failed (injected)` line
prints only after the test case returns, so a crash hides it. Add a
temporary `RF(99)` copy with `.alloc_fail_nth = 0` and run `tc99`. If it
passes, the bug needs the failed allocation and the standalone must simulate
it ([report-template.md](report-template.md)); say so in the comment above
the `RF()`. Delete `RF(99)` afterwards. Only `ini.c`'s line buffer is counted
(the `INI_USE_STACK=0` variants), so this matters for `heap*` variants only.

## 7. Root cause

The report does not explain the bug. You need just enough of the cause to
catch duplicates; the standalone is the `test_*` function trimmed down, so it
needs no understanding of the library (§8).

- Name the condition ("a line longer than `INI_INITIAL_ALLOC` read in 1-byte
  chunks", "a 1-byte line buffer") from the sanitizer stack, the variant's
  `variants.def` line and the input, not from reading `ini.c`.
- Which `INI_*` settings matter: rerun the input under the other variants by
  hand in the standalone (§8) - drop one define at a time back to its default
  and keep the ones the `SUMMARY` needs. The report lists the minimal set.
- A timeout is a bug only with a stack: sample it
  (`ASAN_OPTIONS=handle_segv=1:fast_unwind_on_fatal=0 timeout -s SEGV 8 fuzz2 <artifact>`)
  and bucket by the top `ini.c` frames. An infinite read loop
  (`fgets` with `num == 1`) is the known shape: a 1-byte line buffer, an
  invalid configuration, not a bug.
- An ASAN `allocation-size-too-big` is the sanitizer's limit, not a bug, if the
  library handles the NULL (`ASAN_OPTIONS=allocator_may_return_null=1`).
- A leak (LSAN) on an `alloc_fail_nth` path is real only if `ini.c` owns the
  leaked block; a leak in `INIReader`'s maps after an exception is libstdc++'s.

## 8. Standalone program and report

Follow [report-template.md](report-template.md). The reproducer in the report
is the failing `test_*` function from `main.cpp` with the harness removed,
compiled with the variant's defines - not a program written from an
understanding of the library. Filing happens only when the user asks; then
replace the `gh` comment above the `RF()` with the issue URL.

## Common mistakes

| Mistake | Instead |
|---|---|
| Sizing a root by the parser's biggest group | Replay; `fast`'s `unknown` groups mix roots |
| One root per `<variant>_ini_*` frame | Same `ini.c` line + overlapping settings = one root |
| Reporting with all of the variant's defines | Drop each back to its default; keep only the ones the crash needs |
| Trusting "no `injected` line" when `alloc_fail_nth != 0` | Rerun a copy with `alloc_fail_nth = 0` |
| Rebuilding `repro` while `./fuzz build` runs | Replay a snapshot copy, wait for it to finish |
| Writing the standalone from scratch | Copy the failing test case (report-template §7) |
| Reading `ini.c` to explain the bug | Not needed; stack + test case + variant suffice (duplicate checks only) |
| One `RA()` / `RF()` edit + rebuild per root | Add all of them in one edit, rebuild once per phase |
| Matching a log by `id:000000` | Match the full file name (`<lane>__<artifact>__<variant>.log`); the dir holds stale logs from older runs |
