"""The project configuration: fuzzer/project.toml, overridden by the environment.

Every key is optional. A key set in the environment wins over project.toml,
which wins over the default here - so ``JOBS=8 ./fuzz run`` overrides a value
for one run, exactly as v1's ``KEY="${KEY:-value}"`` lines did. The names are
v1's: every knob this toolkit invents is FUZZ_*, never AFL_* - afl-cc warns
about every AFL_* name it does not know, and that warning has to stay worth
reading. AFL_* names here are AFL++'s own.

Relative paths in project.toml are relative to the repository root; relative
paths in the environment are relative to the current directory, as a shell
user would expect.
"""

import os
import re
import shlex
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import log
from .log import Die
from .util import physical_cores

# ── variants ──────────────────────────────────────────────────────────────────
ALL_VARIANTS = (
    "fast", "asan", "cmplog", "msan", "lsan", "laf",
    "sand-asan", "sand-msan", "cov", "repro", "repro-msan",
)  # fmt: skip

# Replayed by default: cmplog exists to be passed to afl-fuzz -c, cov and laf
# carry no sanitizer, and the sand-* oracles are asan/msan without an edge map.
DEFAULT_TRIAGE_VARIANTS = ("asan", "msan", "lsan", "fast", "sand-msan")


def binary_name(variant: str) -> str:
    """The binary a variant's build produces: campaign builds are all `fuzz`."""
    if variant == "cov":
        return "fuzz_cov"
    if variant in ("repro", "repro-msan"):
        return "fuzz2"
    return "fuzz"


# ── the settings ──────────────────────────────────────────────────────────────
# name -> (kind, default). kind is str, int, list (of str) or path. A default
# of None is derived from other settings in Config.load.
SETTINGS: dict[str, tuple[str, Any]] = {
    # Names the campaign dir (../fuzz/<name>), tmux session and containers.
    "PROJECT_NAME": ("str", None),
    # The harness: a CMake project building fuzz, fuzz2 and fuzz_cov.
    "HARNESS_DIR": ("str", "src/fuzz"),
    # afl-fuzz -x: default the first *.dict in HARNESS_DIR; "none" for no -x.
    "DICT": ("str", ""),
    # Bytes the harness takes off the front of every input as its flag seed.
    "FLAG_PREFIX_BYTES": ("int", 4),
    # afl-fuzz -a for the plans' FMT token, unless GROUP_FORMAT names the group.
    "FUZZ_FORMAT": ("str", "text"),
    # Cap on the number of lanes, whatever the core count (0: no cap).
    "FUZZ_MAX_JOBS": ("int", 0),
    "FUZZ_VARIANTS": ("list", list(ALL_VARIANTS)),
    "TRIAGE_VARIANTS": ("list", list(DEFAULT_TRIAGE_VARIANTS)),
    # Extra cmake arguments for every variant.
    "FUZZ_CMAKE_ARGS": ("list", []),
    # What `./fuzz run -h` says TC can name.
    "TC_HELP": ("str", None),
    "FUZZ_IMAGE": ("str", "aflplusplus/aflplusplus:stable"),
    "FUZZ_BACKEND": ("str", "auto"),
    "FUZZ_SHM_SIZE": ("str", "2g"),
    # lto | fast | auto: which afl-cc mode builds the campaign binaries.
    "FUZZ_CC_MODE": ("str", "auto"),
    # Campaign state, outside the repo so `git clean` never eats a campaign.
    "FUZZ_DIR": ("path", None),
    "SEED_ROOT": ("path", None),
    "SEED_DIR": ("path", None),
    "OUT_DIR": ("path", None),
    "LOG_DIR": ("path", None),
    "CMIN_DIR": ("path", None),
    "BUILD_ROOT": ("path", None),
    "PLAN_DIR": ("path", None),
    # The campaign dir on remote hosts (grab, status IP...), as root@IP.
    "REMOTE_CAMPAIGN_DIR": ("str", None),
    "TMUX_SESSION": ("str", None),
    "CONTAINER_PREFIX": ("str", None),
    # afl-fuzz -G, the max input length.
    "FUZZ_MAX_LEN": ("int", 4000),
    # afl-cmin -T: parallel showmap workers (all = one per CPU).
    "FUZZ_CMIN_THREADS": ("str", "all"),
    "TIMEOUT_FAST": ("int", 2000),
    "TIMEOUT_SAN": ("int", 5000),
    "TIMEOUT_MSAN": ("int", 10000),
    # Cap on any single allocation, MB (sanitizer max_allocation_size_mb).
    "FUZZ_MEM_MB": ("int", 2048),
    # run: plan selection and core pinning.
    "FUZZ_PLAN": ("str", "auto"),
    "FUZZ_CORE_OFFSET": ("int", 0),
    # status: refresh interval and health thresholds.
    "REFRESH": ("int", 600),
    "MIN_STABILITY": ("int", 85),
    "STALE_INSTANCE": ("int", 120),
    "STALE_FIND": ("int", 7200),
}

# Tables rather than values: GROUP_FORMAT maps a seed group to text|binary.
TABLES = {"GROUP_FORMAT": {"binary": "binary"}}

# Read from the environment only - they describe one run, not the project.
RUNTIME_ENV = ("FUZZ_GROUP", "TC", "JOBS", "VERBOSE", "AFL_PATH")


def _coerce(name: str, kind: str, value: Any, source: str) -> Any:
    if kind == "int":
        if isinstance(value, bool):
            raise Die(f"{source}: {name} must be an integer, not {value!r}")
        if isinstance(value, int):
            return value
        text = str(value).strip()
        if not re.fullmatch(r"-?\d+", text):
            raise Die(f"{source}: {name}={value!r} is not an integer")
        return int(text)
    if kind == "list":
        if isinstance(value, str):
            return shlex.split(value)
        if isinstance(value, list) and all(isinstance(v, str) for v in value):
            return list(value)
        raise Die(f"{source}: {name} must be a list of strings")
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        raise Die(f"{source}: {name} must be a string")
    return str(value)


def read_toml(path: Path) -> dict[str, Any]:
    try:
        with path.open("rb") as fh:
            return tomllib.load(fh)
    except FileNotFoundError:
        return {}
    except tomllib.TOMLDecodeError as exc:
        raise Die(f"{path}: {exc}") from None


@dataclass
class Config:
    """Everything the commands need to know about the project and the run."""

    fuzz_root: Path
    repo_dir: Path
    values: dict[str, Any]
    group_format_table: dict[str, str]
    env: Mapping[str, str]
    conf_path: Path
    warnings: list[str] = field(default_factory=list)

    # ── loading ──
    @classmethod
    def load(
        cls,
        fuzz_root: Path | str | None = None,
        env: Mapping[str, str] | None = None,
        cwd: Path | None = None,
    ) -> Config:
        env = dict(os.environ if env is None else env)
        if fuzz_root is None:
            if not env.get("FUZZ_ROOT"):
                raise Die("FUZZ_ROOT is unset - run the toolkit through ./fuzz")
            fuzz_root = env["FUZZ_ROOT"]
        fuzz_root = Path(fuzz_root).resolve()
        repo_dir = fuzz_root.parent
        cwd = cwd or Path.cwd()

        conf_path = Path(env.get("PROJECT_CONF") or fuzz_root / "project.toml")
        raw = read_toml(conf_path)
        warnings: list[str] = []
        if not conf_path.exists() and (fuzz_root / "project.conf").exists():
            warnings.append(
                f"{fuzz_root / 'project.conf'} is v1 (bash) configuration and is not read -"
                " convert it with: afl-toolkit install <repo>  (or write project.toml)"
            )

        values: dict[str, Any] = {}
        tables = {k: dict(v) for k, v in TABLES.items()}
        for key, value in raw.items():
            if key in TABLES:
                if not isinstance(value, dict) or not all(
                    isinstance(v, str) for v in value.values()
                ):
                    raise Die(f"{conf_path}: [{key}] must be a table of strings")
                tables[key].update(value)
            elif key in SETTINGS:
                kind = SETTINGS[key][0]
                v = _coerce(key, kind, value, str(conf_path))
                if kind == "path" and v:
                    v = str((repo_dir / v).resolve()) if not Path(v).is_absolute() else v
                values[key] = v
            else:
                # A typo is the likely reason - say so instead of ignoring it.
                warnings.append(f"{conf_path}: unknown key {key!r} ignored")

        for key, (kind, _default) in SETTINGS.items():
            if key in env and env[key] != "":
                v = _coerce(key, kind, env[key], f"environment {key}")
                if kind == "path":
                    v = str((cwd / v).resolve()) if not Path(v).is_absolute() else v
                values[key] = v

        cfg = cls(fuzz_root, repo_dir, values, tables["GROUP_FORMAT"], env, conf_path, warnings)
        cfg._derive()
        return cfg

    def _derive(self) -> None:
        v = self.values
        for key, (_kind, default) in SETTINGS.items():
            if key not in v and default is not None:
                v[key] = list(default) if isinstance(default, list) else default
        v.setdefault("PROJECT_NAME", self.repo_dir.name)
        unknown = [x for x in v["FUZZ_VARIANTS"] if x not in ALL_VARIANTS]
        if unknown:
            raise Die(f"FUZZ_VARIANTS: unknown variant(s) {' '.join(unknown)}")
        if v["FUZZ_BACKEND"] not in ("auto", "host", "docker"):
            raise Die("FUZZ_BACKEND must be auto|docker|host")
        if v["FLAG_PREFIX_BYTES"] < 0:
            raise Die("FLAG_PREFIX_BYTES must be 0 or more")

    # ── plain settings ──
    def __getitem__(self, key: str) -> Any:
        return self.values.get(key)

    @property
    def project_name(self) -> str:
        return self.values["PROJECT_NAME"]

    @property
    def variants(self) -> list[str]:
        return self.values["FUZZ_VARIANTS"]

    @property
    def triage_variants(self) -> list[str]:
        return self.values["TRIAGE_VARIANTS"]

    @property
    def flag_prefix_bytes(self) -> int:
        return self.values["FLAG_PREFIX_BYTES"]

    @property
    def min_seed_bytes(self) -> int:
        # The harness eats the flag prefix and returns early on anything not
        # longer, so a seed must be at least one byte past it.
        return self.flag_prefix_bytes + 1

    # ── runtime choices (environment only) ──
    @property
    def group(self) -> str:
        """FUZZ_GROUP: the seeds a campaign starts from, and its name."""
        return self.env.get("FUZZ_GROUP", "")

    @property
    def campaign(self) -> str:
        return self.group or "all"

    @property
    def tc(self) -> str:
        """TC: which test cases the harness runs. Independent of FUZZ_GROUP."""
        return self.env.get("TC", "")

    @property
    def tc_help(self) -> str:
        return self.values.get("TC_HELP") or (
            f"a group function or a single test case of {self.values['HARNESS_DIR']}"
        )

    @property
    def jobs(self) -> int:
        """JOBS, default one per physical core, capped by FUZZ_MAX_JOBS."""
        raw = self.env.get("JOBS", "")
        if raw:
            if not raw.isdigit() or int(raw) < 1:
                raise Die(f"JOBS={raw}: not a positive number")
            jobs = int(raw)
        else:
            jobs = len(physical_cores())
        cap = self.values["FUZZ_MAX_JOBS"]
        return min(jobs, cap) if cap > 0 else jobs

    def group_format(self, group: str) -> str:
        """afl-fuzz -a for a seed group: text or binary."""
        return self.group_format_table.get(group, self.values["FUZZ_FORMAT"])

    # ── paths ──
    def _path(self, key: str, default: Path) -> Path:
        value = self.values.get(key)
        return Path(value) if value else default

    @property
    def harness_path(self) -> Path:
        return self.repo_dir / self.values["HARNESS_DIR"]

    @property
    def fuzz_dir(self) -> Path:
        return self._path("FUZZ_DIR", self.repo_dir.parent / "fuzz" / self.project_name)

    @property
    def build_root(self) -> Path:
        return self._path("BUILD_ROOT", self.fuzz_root / "build")

    @property
    def plan_dir(self) -> Path:
        return self._path("PLAN_DIR", self.fuzz_root / "plans")

    @property
    def seed_root(self) -> Path:
        return self._path("SEED_ROOT", self.fuzz_root / "seeds")

    @property
    def empty_seed_dir(self) -> Path:
        return self.fuzz_dir / "seed.empty"

    @property
    def seed_dir(self) -> Path:
        default = self.seed_root / self.group if self.group else self.empty_seed_dir
        return self._path("SEED_DIR", default)

    @property
    def state_root(self) -> Path:
        return self.fuzz_dir / "state"

    @property
    def out_dir(self) -> Path:
        return self._path("OUT_DIR", self.state_root / self.campaign)

    @property
    def log_dir(self) -> Path:
        return self._path("LOG_DIR", self.fuzz_dir / "logs")

    @property
    def triage_log_dir(self) -> Path:
        """$LOG_DIR without TC, ${LOG_DIR}_<TC> with it: a replay under TC runs
        other test cases than one without, so each TC is a sweep of its own."""
        tc = self.tc.replace("/", "_")
        return self.log_dir.with_name(f"{self.log_dir.name}_{tc}") if tc else self.log_dir

    @property
    def cmin_dir(self) -> Path:
        return self._path("CMIN_DIR", self.fuzz_dir / "corpus.cmin")

    @property
    def cov_dir(self) -> Path:
        return self.fuzz_dir / "cov"

    @property
    def remote_campaign_dir(self) -> str:
        return self.values.get("REMOTE_CAMPAIGN_DIR") or f"/root/fuzz/{self.project_name}"

    @property
    def tmux_session(self) -> str:
        return self.values.get("TMUX_SESSION") or f"afl-{self.project_name}-{self.campaign}"

    @property
    def container_prefix(self) -> str:
        return self.values.get("CONTAINER_PREFIX") or f"afl-{self.project_name}-{self.campaign}"

    @property
    def dict_path(self) -> Path | None:
        """The plans' DICT: set, "none", or the first *.dict in the harness."""
        value = self.values.get("DICT", "")
        if value == "none":
            return None
        if value:
            p = Path(value)
            return p if p.is_absolute() else (self.repo_dir / p)
        try:
            found = sorted(self.harness_path.glob("*.dict"))
        except OSError:
            found = []
        return found[0] if found else None

    def bin_of(self, variant: str) -> Path:
        return self.build_root / variant / binary_name(variant)

    def built(self, variant: str) -> bool:
        return os.access(self.bin_of(variant), os.X_OK)

    @property
    def fuzz_script(self) -> Path:
        """The ./fuzz wrapper, for commands that start the toolkit again (tmux)."""
        return self.repo_dir / "fuzz"

    def passthrough_env(self) -> dict[str, str]:
        """The environment that shaped this run, for a process tmux starts.

        A tmux window inherits the tmux *server's* environment, not this
        process's: without this, a dashboard started by `FUZZ_GROUP=g ./fuzz
        run` on a host with a tmux server already up would watch campaign 'all'.
        """
        keep = set(SETTINGS) | {"FUZZ_GROUP", "TC", "JOBS", "AFL_PATH", "PROJECT_CONF", "NO_COLOR"}
        return {k: v for k, v in self.env.items() if k in keep or k.startswith("FUZZ_")}

    def report_warnings(self) -> None:
        for w in self.warnings:
            log.warn(w)


# ── runtime environment shared by every instance ──────────────────────────────
# AFL_TMPDIR      - the per-instance .cur_input in tmpfs, off the SSD (the host
#                   backend gives each lane its own subdirectory: afl-fuzz
#                   refuses to start when .cur_input already exists there)
# AFL_FAST_CAL    - 3 calibration runs per new queue entry instead of 8;
#                   measured on a 432-seed yaml corpus: startup to "ready"
#                   fast 11.7 -> 6.1 s, asan 41 -> 18 s; stability unchanged
# AFL_TESTCACHE_SIZE - cache queue entries in RAM instead of re-reading them
# AFL_AUTORESUME  - re-running `run` continues instead of refusing to start
# AFL_IGNORE_SEED_PROBLEMS - skip seeds that crash or time out, do not abort
# AFL_NO_AFFINITY - the instance is already pinned (cpuset / taskset)
# AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES - the host core_pattern is a pipe
#                   (systemd-coredump); `sudo afl-system-config` fixes it
# AFL_SAN_ABSTRACTION=coverage_increase - the SAND oracles (-w) re-run only new
#                   queue entries: ~1% of execs instead of 55% with the default
#                   abstraction on this kind of harness, at native lane speed
AFL_ENV = (
    "AFL_SAN_ABSTRACTION=coverage_increase",
    "AFL_TMPDIR=/dev/shm",
    "AFL_FAST_CAL=1",
    "AFL_TESTCACHE_SIZE=250",
    "AFL_AUTORESUME=1",
    "AFL_IGNORE_SEED_PROBLEMS=1",
    "AFL_SKIP_CPUFREQ=1",
    "AFL_NO_AFFINITY=1",
    "AFL_IMPORT_FIRST=1",
    "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1",
)


def san_env(mem_mb: int) -> tuple[str, ...]:
    """Sanitizer settings for *fuzzing*: no symbolization, signals left to AFL,
    and an abort so AFL sees the crash. AFL refuses to start if LSAN_OPTIONS or
    UBSAN_OPTIONS lack symbolize=0. max_allocation_size_mb with
    allocator_may_return_null hands the harness NULL instead of swapping."""
    return (
        "ASAN_OPTIONS=abort_on_error=1:symbolize=0:detect_leaks=0:allocator_may_return_null=1"
        ":detect_odr_violation=0:detect_stack_use_after_return=0:malloc_context_size=0"
        ":handle_segv=0:handle_sigbus=0:handle_abort=0:handle_sigfpe=0:handle_sigill=0"
        f":max_allocation_size_mb={mem_mb}",
        "UBSAN_OPTIONS=halt_on_error=1:abort_on_error=1:symbolize=0:print_stacktrace=0",
        "LSAN_OPTIONS=detect_leaks=0:symbolize=0:allocator_may_return_null=1"
        f":max_allocation_size_mb={mem_mb}",
        "MSAN_OPTIONS=abort_on_error=1:symbolize=0:halt_on_error=1:exit_code=86:handle_segv=0"
        ":handle_sigbus=0:handle_abort=0:allocator_may_return_null=1"
        f":max_allocation_size_mb={mem_mb}",
        f"FUZZ_MEM_MB={mem_mb}",
    )


def lsan_lane_env(mem_mb: int) -> tuple[str, ...]:
    """The lsan lane wants leak detection on; __AFL_LEAK_CHECK() in the harness
    turns a leak into a per-input _exit(23)."""
    return (
        "LSAN_OPTIONS=detect_leaks=1:symbolize=0:malloc_context_size=30:print_suppressions=0"
        f":allocator_may_return_null=1:max_allocation_size_mb={mem_mb}",
    )


# ── v1 project.conf -> project.toml ───────────────────────────────────────────
_ASSIGN = re.compile(r"^(?:export\s+)?([A-Z_][A-Z0-9_]*)=(.*)$")
_DEFAULTED = re.compile(r'^"\$\{(\w+):-(.*)\}"$')


def _shell_value(text: str) -> str:
    text = text.strip()
    m = _DEFAULTED.match(text)
    if m:
        return m.group(2)
    try:
        parts = shlex.split(text, comments=True)
    except ValueError:
        return text
    return parts[0] if parts else ""


def _repo_relative(value: str) -> str:
    for prefix in ("$REPO_DIR/", "${REPO_DIR}/"):
        if value.startswith(prefix):
            return value[len(prefix) :]
    return value


def convert_project_conf(text: str) -> tuple[dict[str, Any], list[str]]:
    """The settings of a v1 project.conf, and the lines that could not be read.

    Understands what project.conf.example documents: KEY="${KEY:-value}",
    KEY="value", KEY=value and KEY=(a b c). Anything else - a group_format()
    function, a computed value - is returned for the caller to report.
    """
    settings: dict[str, Any] = {}
    leftovers: list[str] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        i += 1
        if not line or line.startswith("#"):
            continue
        m = _ASSIGN.match(line)
        if not m:
            leftovers.append(line)
            continue
        key, rhs = m.groups()
        if key not in SETTINGS:
            leftovers.append(line)
            continue
        kind = SETTINGS[key][0]
        if rhs.startswith("("):
            body = rhs[1:]
            while ")" not in body and i < len(lines):
                body += "\n" + lines[i].strip()
                i += 1
            body = body.split(")", 1)[0]
            settings[key] = shlex.split(body, comments=True)
            continue
        value = _repo_relative(_shell_value(rhs))
        if "$" in value or "`" in value:
            leftovers.append(line)
            continue
        if kind == "int" and re.fullmatch(r"-?\d+", value):
            settings[key] = int(value)
        elif kind == "list":
            settings[key] = shlex.split(value)
        else:
            settings[key] = value
    return settings, leftovers


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    s = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{s}"'


def render_toml(settings: Mapping[str, Any], header: str = "", leftovers: list[str] = ()) -> str:
    out = [header.rstrip() + "\n"] if header else []
    for key, value in settings.items():
        if isinstance(value, dict):
            continue
        out.append(f"{key} = {_toml_value(value)}\n")
    for key, value in settings.items():
        if isinstance(value, dict):
            out.append(f"\n[{key}]\n")
            out.extend(f"{k} = {_toml_value(v)}\n" for k, v in value.items())
    if leftovers:
        out.append("\n# Not converted from project.conf - redo by hand:\n")
        out.extend(f"#   {line}\n" for line in leftovers)
    return "".join(out)
