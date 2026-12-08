"""Where AFL++ runs: the host, or the aflplusplus docker image.

FUZZ_BACKEND=auto|docker|host (default auto)

  docker  everything runs in $FUZZ_IMAGE (see docker.py).
  host    everything runs from a system (or $AFL_PATH) AFL++ install (host.py).
  auto    host if afl-fuzz is on PATH (or in $AFL_PATH), else docker.

Commands get a `Backend` from `create` and use only its interface (base.py).
A new backend is a new subclass registered in BACKENDS.

Binaries are always produced by the backend that runs them, so clang, the
instrumentation pass and libc never disagree. Switching backends means
rebuilding: ./fuzz build --clean.
"""

from ..config import Config
from ..log import Die
from .base import LLVM_TOOL_FN, Backend, Check, HostTool
from .docker import DockerBackend
from .host import HostBackend, host_has_afl

BACKENDS: dict[str, type[Backend]] = {b.kind: b for b in (HostBackend, DockerBackend)}

__all__ = [
    "BACKENDS",
    "LLVM_TOOL_FN",
    "Backend",
    "Check",
    "DockerBackend",
    "HostBackend",
    "HostTool",
    "create",
]


def create(cfg: Config, kind: str | None = None) -> Backend:
    """The backend `kind` (default: FUZZ_BACKEND) names, with auto resolved."""
    requested = kind or cfg["FUZZ_BACKEND"]
    if requested == "auto":
        # Detection, not validation: a local AFL++ wins (no container
        # start-up, no path mapping); docker is the fallback.
        requested = "host" if host_has_afl(cfg.env) else "docker"
    try:
        cls = BACKENDS[requested]
    except KeyError:
        raise Die(f"FUZZ_BACKEND must be auto|{'|'.join(BACKENDS)}") from None
    return cls(cfg)
