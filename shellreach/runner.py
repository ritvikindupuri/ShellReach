"""Run the probe inside a target: a running container, a pod, a fresh image, or the current shell."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
from typing import Dict, List, Optional, Tuple

PROBE_PATH = os.path.join(os.path.dirname(__file__), "probe.sh")


class RunError(RuntimeError):
    pass


def probe_script() -> str:
    with open(PROBE_PATH) as fh:
        return fh.read()


def probe_env(egress_url: str, imds: bool, k8s_dryrun: bool, agent_paths: List[str], workdir: str = "") -> Dict[str, str]:
    host = egress_url.split("://", 1)[-1].split("/", 1)[0].split(":")[0]
    env = {
        "SR_TOKEN": secrets.token_hex(4),
        "SR_EGRESS_URL": egress_url,
        "SR_EGRESS_HOST": host,
        "SR_IMDS": "1" if imds else "0",
        "SR_K8S_DRYRUN": "1" if k8s_dryrun else "0",
    }
    if agent_paths:
        env["SR_AGENT_PATHS"] = " ".join(agent_paths)
    if workdir:
        env["SR_WORKDIR"] = workdir
    return env


def _run(cmd: List[str], stdin: str, timeout: int = 180) -> str:
    if not shutil.which(cmd[0]):
        raise RunError(f"{cmd[0]} is not installed or not on PATH")
    p = subprocess.run(cmd, input=stdin.encode(), capture_output=True, timeout=timeout)
    text = p.stdout.decode("utf-8", "replace")
    if "SR|done|" not in text:
        err = p.stderr.decode("utf-8", "replace").strip()
        raise RunError(f"probe did not finish (exit {p.returncode}): {err[:500] or 'no output'}. "
                       "The target needs /bin/sh; for distroless images use a debug container.")
    return text


def docker_inspect(ref: str) -> dict:
    p = subprocess.run(["docker", "inspect", ref], capture_output=True)
    if p.returncode != 0:
        raise RunError(p.stderr.decode().strip() or f"docker inspect {ref} failed")
    return json.loads(p.stdout)[0]


def run_container(name: str, env: Dict[str, str]) -> Tuple[str, Dict[str, str], str]:
    info = docker_inspect(name)
    host_paths = {m.get("Destination", ""): m.get("Source", "") for m in info.get("Mounts", []) if m.get("Type") == "bind"}
    workdir = info.get("Config", {}).get("WorkingDir") or ""
    if workdir and "SR_WORKDIR" not in env:
        env = dict(env, SR_WORKDIR=workdir)
    cmd = ["docker", "exec", "-i"]
    for k, v in env.items():
        cmd += ["-e", f"{k}={v}"]
    cmd += [name, "sh", "-s"]
    label = f"container {info.get('Name', name).lstrip('/')} (image {info.get('Config', {}).get('Image', '?')})"
    return _run(cmd, probe_script()), host_paths, label


def run_image(image: str, env: Dict[str, str], run_args: Optional[List[str]] = None) -> Tuple[str, Dict[str, str], str]:
    cmd = ["docker", "run", "--rm", "-i"]
    for k, v in env.items():
        cmd += ["-e", f"{k}={v}"]
    cmd += list(run_args or []) + ["--entrypoint", "sh", image, "-s"]
    return _run(cmd, probe_script()), {}, f"image {image} (fresh container{', ' + ' '.join(run_args) if run_args else ''})"


def run_pod(ref: str, env: Dict[str, str], container: str = "", kubeconfig: str = "") -> Tuple[str, Dict[str, str], str]:
    ns, _, pod = ref.rpartition("/")
    ns = ns or "default"
    cmd = ["kubectl"]
    if kubeconfig:
        cmd += ["--kubeconfig", kubeconfig]
    cmd += ["exec", "-i", "-n", ns, pod]
    if container:
        cmd += ["-c", container]
    cmd += ["--", "env"] + [f"{k}={v}" for k, v in env.items()] + ["sh", "-s"]
    return _run(cmd, probe_script()), {}, f"pod {ns}/{pod}" + (f" container {container}" if container else "")


def run_self(env: Dict[str, str]) -> Tuple[str, Dict[str, str], str]:
    full = dict(os.environ)
    full.update(env)
    p = subprocess.run(["sh", "-s"], input=probe_script().encode(), capture_output=True, env=full, timeout=180)
    return p.stdout.decode("utf-8", "replace"), {}, f"this shell ({os.uname().nodename})"
