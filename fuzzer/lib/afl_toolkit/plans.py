"""Instance plans: plans/<lanes>.plan, one lane per line.

    name | variant | afl-fuzz args | env

  name     tmux window, container and -S name. The lane called `main` is the
           -M hub and must come first; every other lane gets `-S <name> -z`:
           deterministic mutations produce the same inputs on every instance
           that runs them.
  variant  the build the lane executes (fast, asan, laf, lsan, ...)
  args     afl-fuzz options, with these tokens expanded (whole words only):
             DICT          the dictionary      (-x DICT dropped if there is none)
             CMPLOG        the cmplog build    (the lane is skipped if unbuilt)
             FMT           text or binary, for the seed group        (-a FMT)
             ASAN_ORACLE   the sand-asan build (-w dropped if unbuilt)
             MSAN_ORACLE   the sand-msan build (-w dropped if unbuilt)
             TIMEOUT_FAST, TIMEOUT_SAN, TIMEOUT_MSAN   the -t values
           A lane without -t gets TIMEOUT_FAST.
  env      space-separated K=V added to the lane, or empty

FUZZ_PLAN=auto takes the smallest numbered plan with at least JOBS lanes and
runs its first JOBS lanes, so every plan is ordered by what to keep when cores
are short.
"""

import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from .config import Config
from .log import Die
from .util import version_key

ORACLES = {"ASAN_ORACLE": "sand-asan", "MSAN_ORACLE": "sand-msan"}
_NAME = re.compile(r"^[A-Za-z0-9_.+-]+$")


@dataclass
class PlanLine:
    name: str
    variant: str
    args: list[str]
    env: list[str]
    where: str  # file:line, for error messages


@dataclass
class Lane:
    name: str
    variant: str
    args: list[str]  # tokens still unexpanded, drops applied
    env: list[str]

    @property
    def is_main(self) -> bool:
        return self.name == "main"


@dataclass
class Resolved:
    lanes: list[Lane]
    skipped: list[str] = field(default_factory=list)
    dropped_oracles: list[str] = field(default_factory=list)
    dropped_dict: bool = False


def parse_plan(path: Path) -> list[PlanLine]:
    try:
        text = path.read_text()
    except OSError as exc:
        raise Die(f"cannot read plan {path}: {exc.strerror}") from None
    lines: list[PlanLine] = []
    seen: set[str] = set()
    for no, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        where = f"{path}:{no}"
        fields = [f.strip() for f in raw.split("|")]
        if len(fields) < 2 or len(fields) > 4:
            raise Die(f"{where}: expected 'name | variant | args | env', got {stripped!r}")
        fields += [""] * (4 - len(fields))
        name, variant, args, env = fields
        if not _NAME.match(name):
            raise Die(f"{where}: bad lane name {name!r}")
        if name in seen:
            raise Die(f"{where}: lane {name!r} appears twice")
        seen.add(name)
        if not variant:
            raise Die(f"{where}: lane {name!r} has no variant")
        try:
            arg_list = shlex.split(args)
            env_list = shlex.split(env)
        except ValueError as exc:
            raise Die(f"{where}: {exc}") from None
        bad = [e for e in env_list if "=" not in e or e.startswith("=")]
        if bad:
            raise Die(f"{where}: env entries must be K=V: {' '.join(bad)}")
        lines.append(PlanLine(name, variant, arg_list, env_list, where))
    return lines


def numbered_plans(plan_dir: Path) -> list[Path]:
    try:
        found = [p for p in plan_dir.glob("*.plan") if p.name[:1].isdigit()]
    except OSError:
        return []
    return sorted(found, key=lambda p: version_key(p.name))


def plan_names(plan_dir: Path) -> list[str]:
    try:
        return sorted((p.stem for p in plan_dir.glob("*.plan")), key=version_key)
    except OSError:
        return []


def select_plan(cfg: Config, jobs: int) -> Path:
    choice = cfg["FUZZ_PLAN"]
    if choice == "auto":
        plans = numbered_plans(cfg.plan_dir)
        if not plans:
            raise Die(f"no plan in {cfg.plan_dir} (*.plan named by lane count)")
        for p in plans:
            if len(parse_plan(p)) >= jobs:
                return p
        return plans[-1]
    path = Path(choice) if "/" in choice else cfg.plan_dir / f"{choice}.plan"
    if not path.is_file():
        raise Die(f"no plan '{path}' (known: {' '.join(plan_names(cfg.plan_dir)) or 'none'})")
    return path


def _drop_pair(args: list[str], flag: str, token: str) -> tuple[list[str], bool]:
    """args without every `flag token` pair."""
    out: list[str] = []
    dropped = False
    i = 0
    while i < len(args):
        if args[i] == flag and i + 1 < len(args) and args[i + 1] == token:
            dropped = True
            i += 2
            continue
        out.append(args[i])
        i += 1
    return out, dropped


def resolve(lines: list[PlanLine], built: Callable[[str], bool], has_dict: bool) -> Resolved:
    """Drop what cannot run: a lane whose build is missing is skipped, a SAND
    oracle that is not built is left off its lane, and so is -x DICT when the
    project has no dictionary."""
    res = Resolved([])
    for line in lines:
        if not built(line.variant):
            res.skipped.append(f"{line.name} (no {line.variant} build)")
            continue
        if "CMPLOG" in line.args and not built("cmplog"):
            res.skipped.append(f"{line.name} (no cmplog build)")
            continue
        args = list(line.args)
        for token, variant in ORACLES.items():
            if token in args and not built(variant):
                args, dropped = _drop_pair(args, "-w", token)
                if dropped and variant not in res.dropped_oracles:
                    res.dropped_oracles.append(variant)
        if not has_dict and "DICT" in args:
            args, dropped = _drop_pair(args, "-x", "DICT")
            res.dropped_dict |= dropped
        res.lanes.append(Lane(line.name, line.variant, args, list(line.env)))
    return res


def expand_args(lane: Lane, tokens: dict[str, str], timeout_fast: int) -> list[str]:
    """The lane's afl-fuzz options with every token replaced, -t defaulted."""
    out = [tokens.get(a, a) for a in lane.args]
    if "-t" not in lane.args:
        out += ["-t", str(timeout_fast)]
    return out


def role_args(lane: Lane) -> list[str]:
    return ["-M", "main"] if lane.is_main else ["-S", lane.name, "-z"]
