# inih fuzzing checkout

This is inih with an AFL++ campaign on top: `./fuzz` drives builds, the
campaign and triage (see `fuzzer/README.md`), and the harness is
`src/fuzz/main.cpp`. It compiles `ini.c` once per line of
`src/fuzz/variants.def` (`variant.c`), each copy with its own `INI_*` defines,
plus the plain `ini.c` behind `cpp/INIReader.cpp`. The library sources are
upstream's, unpatched: keep
`git diff $(git merge-base HEAD origin/master) -- ini.c ini.h cpp` empty.
Bugs are confirmed on the `repro` build and reported against the merge base -
no clean upstream tree. Build one only when upstream changed the code since
the merge base; it goes under `./scratch`, not the scratchpad.

`libfyaml/` is a reference checkout (the campaign this setup was adapted
from), not part of inih: never build, sync or edit it.

## Crash triage

Turning an artifact, a sanitizer log or a whole `logs/` directory into
`RA()`/`RF()` pairs and `report/reportN.md` files: use the `triage-crash`
skill (`/triage-crash <artifact | logs dir> [log]`).

Triage workflow rules (details in the skill):

- Define every `RA()`/`RR()` for a triage batch in one edit and rebuild once;
  do the same for the `RF()` entries. Never edit and rebuild `main.cpp` per
  root - each rebuild recompiles the harness and every variant copy.
- Digging into the library is not required to file a report. The sanitizer
  stack, the failing `test_*` function and the variant it picked are enough.
- The standalone reproducer in `reportN.md` is a modification of the original
  `test_*` function from `main.cpp` (harness removed, code trimmed), compiled
  with the failing variant's `INI_*` defines - not a program written from
  library knowledge.

## Builds

- Every build directory lives in `fuzzer/build/<variant>/` - the reproducer
  is `fuzzer/build/repro/fuzz2` (ASAN+UBSAN, `-O0`). There is no `repro-msan`:
  the harness is C++ and MSAN without an MSAN-built libc++ is noise. Never
  create `build-repro*` or other build directories at the repository root.
- Reuse existing builds and rebuild incrementally
  (`cmake --build fuzzer/build/repro --target fuzz2`). Configure only when the
  directory is missing, through `./fuzz build repro`.
- There is no library archive: `ini.c` is compiled into `fuzz2` directly.
  Standalone reproducers compile `ini.c` themselves, with the variant's
  defines.
- Never build in `fuzzer/build/` while `./fuzz build` runs
  (`pgrep -af 'fuzz build'`); it rebuilds every variant, `repro` last.

## Reports and issues

- Reports live in `report/`: `report/reportN.md`, next free N, each with a
  row in `report/README.md`. Undersized buffer settings (`INI_MAX_SECTION` /
  `INI_MAX_NAME` = 0, `INI_MAX_LINE` / `INI_INITIAL_ALLOC` = 1) are invalid
  configurations, not bugs: don't report them.
- Every reported bug the harness reaches keeps its `RA()` + `RF()` pair at the
  bottom of `src/fuzz/main.cpp`, under `harvested cases`, tagged
  `/* reportN.md */`, with either the `gh issue create` comment or the issue
  URL above the `RF()`.
- Never run `gh issue create` on your own: filing is the user's call. When
  the user asks you to file, run the prepared command, then replace the
  comment above the `RF()` with the issue URL. Always spell out
  `--repo benhoyt/inih`.
- Once upstream fixes a bug, confirm that `tc<n>` passes, then delete its pair.
  A passing `tc<n>` is noise, not a test.
