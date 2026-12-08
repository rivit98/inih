"""Everything in $FUZZ_IMAGE. Host paths are mapped onto two fixed mount
points, the repo -> /repo and $FUZZ_DIR -> /fuzz; every instance is one --rm
container named after its lane."""

import os
import shutil
import subprocess
from collections.abc import Iterable, Sequence
from pathlib import Path

from .. import log
from ..log import Die
from .base import Backend, Check, HostTool


def containers(prefix: str, running_only: bool = False) -> list[str]:
    """Ids of the containers named <prefix>-*; [] without docker."""
    cmd = ["docker", "ps", "-q", "--filter", f"name=^{prefix}-"]
    if not running_only:
        cmd.insert(2, "-a")
    try:
        res = subprocess.run(cmd, capture_output=True, text=True)
    except FileNotFoundError:
        return []
    return res.stdout.split() if res.returncode == 0 else []


def remove_containers(prefix: str) -> int:
    """Force-remove the containers named <prefix>-*; how many there were."""
    ids = containers(prefix) if shutil.which("docker") else []
    if ids:
        subprocess.run(["docker", "rm", "-f", *ids], capture_output=True)
    return len(ids)


class DockerBackend(Backend):
    kind = "docker"

    @property
    def image(self) -> str:
        return self.cfg["FUZZ_IMAGE"]

    def cpath(self, path: Path | str) -> str:
        p = Path(os.path.abspath(path))
        for root, mount in ((self.cfg.repo_dir, "/repo"), (self.cfg.fuzz_dir, "/fuzz")):
            try:
                rel = p.relative_to(root)
            except ValueError:
                continue
            return mount if str(rel) == "." else f"{mount}/{rel}"
        raise Die(f"{p} is outside the mounted trees ({self.cfg.repo_dir}, {self.cfg.fuzz_dir})")

    def tool(self, name: str) -> str:
        return name

    def command(
        self,
        argv: Sequence[str],
        *,
        name: str | None = None,
        cpuset: str | None = None,
        env: Iterable[str] = (),
        tty: bool = False,
        nice: bool = False,
    ) -> list[str]:
        """One --rm container running as the invoking uid:gid, so nothing in
        the mounted trees ends up root-owned, with a real /dev/shm. `nice` is
        ignored: the container's cpuset already keeps it off other cores."""
        out = ["docker", "run", "--rm"]
        if tty:
            out.append("-it")
        out += [
            "-u", f"{os.getuid()}:{os.getgid()}",
            "-v", f"{self.cfg.repo_dir}:/repo",
            "-v", f"{self.cfg.fuzz_dir}:/fuzz",
            f"--shm-size={self.cfg['FUZZ_SHM_SIZE']}",
            "-w", "/repo",
            "-e", "HOME=/tmp",
        ]  # fmt: skip
        for e in env:
            out += ["-e", e]
        if name:
            out += ["--name", name]
        if cpuset:
            out += ["--cpuset-cpus", cpuset]
        return out + [self.image, *argv]

    def prepare(self, cmd: Sequence[str]) -> None:
        # The bind mount needs its source: docker would create it root-owned.
        self.cfg.fuzz_dir.mkdir(parents=True, exist_ok=True)

    # ── preparing it ──
    def require(self) -> None:
        """The image is pulled the first time it is needed."""
        try:
            res = subprocess.run(
                ["docker", "image", "inspect", self.image],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except FileNotFoundError:
            raise Die("docker not found (FUZZ_BACKEND=docker) - install it, or AFL++") from None
        if res.returncode == 0:
            return
        log.info(f"pulling {self.image} (first use of the docker backend)")
        if subprocess.run(["docker", "pull", self.image], stdout=subprocess.DEVNULL).returncode:
            raise Die(f"docker pull {self.image} failed")
        log.ok("image ready")

    def describe(self) -> str:
        return f"docker - inside {self.image}"

    def host_tools(self) -> list[HostTool]:
        return [HostTool("docker", "FUZZ_BACKEND=docker")]

    def readiness(self) -> tuple[bool, list[Check]]:
        by = "FUZZ_BACKEND=docker"
        if not shutil.which("docker"):
            return False, []  # already reported among the host tools
        if subprocess.run(["docker", "info"], capture_output=True).returncode:
            return False, [Check("missing", "docker daemon",
                                 "not reachable - running? in the docker group?", by)]  # fmt: skip
        image = self.image
        if subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode:
            return False, [
                Check("missing", "image", f"{image} not pulled - docker pull {image}", by)
            ]
        return True, [Check("ok", "image", image, by)]

    # ── campaign lifecycle ──
    def _prefix(self, every: bool = False) -> str:
        return f"afl-{self.cfg.project_name}" if every else self.cfg.container_prefix

    def running_instances(self, every: bool = False) -> int:
        return len(containers(self._prefix(every), running_only=True))

    def clear_leftovers(self) -> None:
        # A container from a killed session would make docker refuse the name.
        remove_containers(self._prefix())

    def stop(self, force: bool, grace: int) -> None:
        prefix = self._prefix()
        running = containers(prefix, running_only=True)
        if not running:
            log.warn(f"no {prefix}-* containers running")
            return
        log.info(f"stopping {len(running)} instance(s)")
        subprocess.run(["docker", "kill", "--signal=INT", *running], capture_output=True)
        if not self.wait_gone(lambda: containers(prefix, True), grace) and force:
            log.warn(f"killed {remove_containers(prefix)} container(s) that ignored SIGINT")
