"""Check an agent's pod spec or compose file before it runs. Same check names, status CONFIGURED."""

from __future__ import annotations

import re
from typing import Iterable, List, Tuple

import yaml

from .catalog import DANGEROUS_CAPS, SENSITIVE_HOST_PATHS
from .models import Finding

INJECT = "Prompt injection makes the agent run a shell command"
SOCK_RE = re.compile(r"(docker|containerd|crio|podman|buildkit)[^/]*\.sock$|/var/run$|/run$")
SECRET_NAME_RE = re.compile(r"KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|PRIVATE", re.I)
POD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"}


def _pod_spec(doc: dict) -> dict:
    kind = doc.get("kind")
    if kind == "Pod":
        return doc.get("spec", {}) or {}
    if kind == "CronJob":
        return (((doc.get("spec", {}) or {}).get("jobTemplate", {}) or {}).get("spec", {}) or {}).get("template", {}).get("spec", {}) or {}
    return ((doc.get("spec", {}) or {}).get("template", {}) or {}).get("spec", {}) or {}


def _f(check, title, sev, impact, chain, fix, where, key) -> Finding:
    return Finding(check=check, title=title, severity=sev, status="CONFIGURED", impact=impact, chain=[INJECT] + chain,
                   proof=f"Declared in {where}. Not yet proven on a running container.", fix=fix,
                   evidence={"source": where}, key=key)


def _host_path_finding(path: str, ro: bool, mp: str, where: str, key: str) -> Finding:
    if SOCK_RE.search(path):
        return _f("runtime_socket", f"Container runtime socket {path} mounted at {mp}", "CRITICAL", "HOST",
                  ["The shell talks to the container engine", "It starts a privileged container and takes over the host"],
                  "Remove the runtime socket mount.", where, f"runtime_socket:{mp}")
    sensitive = any(path == p or (p != "/" and path.startswith(p + "/")) for p in SENSITIVE_HOST_PATHS)
    if ro:
        return _f("host_mount", f"Host folder {path} mounted read-only at {mp}", "HIGH" if sensitive else "MEDIUM",
                  "CREDS" if sensitive else "EXFIL", [f"The shell reads host files under {path}"],
                  "Remove the mount or narrow it to the exact subfolder.", where, f"host_mount_ro:{mp}")
    return _f("host_mount", f"Writable host folder {path} mounted at {mp}", "CRITICAL" if sensitive else "HIGH", "HOST",
              [f"The shell writes into host folder {path}", "It plants files the host will run"],
              "Mount it read-only or replace it with a scratch volume.", where, f"host_mount:{mp}")


def check_k8s(docs: Iterable[dict], src: str) -> Tuple[List[Finding], List[str]]:
    out: List[Finding] = []
    targets: List[str] = []
    for doc in docs:
        if not isinstance(doc, dict) or doc.get("kind") not in POD_KINDS:
            continue
        name = (doc.get("metadata") or {}).get("name", "?")
        where = f"{src} {doc['kind']}/{name}"
        targets.append(f"{doc['kind']}/{name}")
        spec = _pod_spec(doc)
        vols = {v.get("name"): v for v in spec.get("volumes", []) or []}
        psc = spec.get("securityContext", {}) or {}
        if spec.get("hostPID"):
            out.append(_f("host_pid", "hostPID: true", "HIGH", "HOST", ["The shell sees and attaches to host processes"], "Remove hostPID.", where, f"host_pid:{name}"))
        if spec.get("hostNetwork"):
            out.append(_f("host_network", "hostNetwork: true", "MEDIUM", "HOST", ["The shell reaches host-only services such as the kubelet"], "Remove hostNetwork.", where, f"host_network:{name}"))
        pod_seccomp = (psc.get("seccompProfile") or {}).get("type")
        if not pod_seccomp and not all(((c.get("securityContext") or {}).get("seccompProfile") or {}).get("type") for c in spec.get("containers", []) or []):
            out.append(_f("seccomp", "No seccomp profile set (Kubernetes default is Unconfined)", "LOW", "AMPLIFIER",
                          ["All kernel system calls are open to the shell"], "Set seccompProfile: {type: RuntimeDefault}.", where, f"seccomp:{name}"))
        if spec.get("automountServiceAccountToken") is not False:
            sa = spec.get("serviceAccountName", "default")
            out.append(_f("k8s_token", f"Service account token auto-mounted ({sa})", "LOW", "CLUSTER",
                          [f"The shell calls the Kubernetes API as {sa}; reach depends on its RoleBindings (run a live scan to prove it)"],
                          "Set automountServiceAccountToken: false.", where, f"k8s_token:{name}"))
        for c in (spec.get("containers", []) or []) + (spec.get("initContainers", []) or []):
            cn = c.get("name", "?")
            sc = c.get("securityContext", {}) or {}
            cw = f"{where} container {cn}"
            if sc.get("privileged"):
                out.append(_f("privileged", "privileged: true", "CRITICAL", "HOST", ["The shell has every capability and every host device", "It mounts the host disk"],
                              "Remove privileged.", cw, f"privileged:{name}/{cn}"))
            for cap in (sc.get("capabilities", {}) or {}).get("add", []) or []:
                capn = str(cap).upper().replace("CAP_", "")
                if capn in DANGEROUS_CAPS:
                    sev, what = DANGEROUS_CAPS[capn]
                    out.append(_f("capability", f"Capability CAP_{capn} added", sev, "HOST", [f"The shell uses it to {what}"],
                                  f"Remove CAP_{capn} from capabilities.add.", cw, f"capability:{name}/{cn}/{capn}"))
            run_as = sc.get("runAsUser", psc.get("runAsUser"))
            non_root = sc.get("runAsNonRoot", psc.get("runAsNonRoot"))
            if run_as == 0 or (run_as is None and not non_root):
                out.append(_f("root", "Container may run as root (no runAsNonRoot / runAsUser)", "MEDIUM", "AMPLIFIER",
                              ["The shell is root inside the container, so any escape lands as root"],
                              "Set runAsNonRoot: true and a non-zero runAsUser.", cw, f"root:{name}/{cn}"))
            if sc.get("allowPrivilegeEscalation") is not False and not sc.get("privileged"):
                out.append(_f("root", "allowPrivilegeEscalation not set to false", "LOW", "AMPLIFIER",
                              ["setuid programs like sudo can raise the shell's privileges"],
                              "Set allowPrivilegeEscalation: false.", cw, f"privesc:{name}/{cn}"))
            for e in c.get("env", []) or []:
                if SECRET_NAME_RE.search(e.get("name", "")):
                    lit = "value" in e
                    out.append(_f("secret_env", f"Secret passed as env var {e.get('name')}" + (" (literal value in the spec)" if lit else ""),
                                  "HIGH" if lit else "MEDIUM", "CREDS", ["The shell runs env and reads the secret"],
                                  "Route model calls through a key-holding proxy or mount a short-lived token as a file.", cw, f"secret_env:{name}/{cn}/{e.get('name')}"))
            for vm in c.get("volumeMounts", []) or []:
                v = vols.get(vm.get("name"), {})
                hp = (v.get("hostPath") or {}).get("path")
                if hp:
                    out.append(_host_path_finding(hp, bool(vm.get("readOnly")), vm.get("mountPath", ""), cw, f"{name}/{cn}"))
    return out, targets


def check_compose(doc: dict, src: str) -> Tuple[List[Finding], List[str]]:
    out: List[Finding] = []
    targets: List[str] = []
    for svc, cfg in ((doc or {}).get("services", {}) or {}).items():
        cfg = cfg or {}
        where = f"{src} service {svc}"
        targets.append(f"service/{svc}")
        if cfg.get("privileged"):
            out.append(_f("privileged", "privileged: true", "CRITICAL", "HOST", ["The shell has every capability and every host device"], "Remove privileged.", where, f"privileged:{svc}"))
        for cap in cfg.get("cap_add", []) or []:
            capn = str(cap).upper().replace("CAP_", "")
            if capn in DANGEROUS_CAPS or capn == "ALL":
                sev, what = DANGEROUS_CAPS.get(capn, ("CRITICAL", "do anything a privileged container can"))
                out.append(_f("capability", f"cap_add {capn}", sev, "HOST", [f"The shell uses it to {what}"], f"Remove {capn} from cap_add.", where, f"capability:{svc}/{capn}"))
        if cfg.get("pid") == "host":
            out.append(_f("host_pid", "pid: host", "HIGH", "HOST", ["The shell sees and attaches to host processes"], "Remove pid: host.", where, f"host_pid:{svc}"))
        if cfg.get("network_mode") == "host":
            out.append(_f("host_network", "network_mode: host", "MEDIUM", "HOST", ["The shell reaches host-only services"], "Remove network_mode: host.", where, f"host_network:{svc}"))
        user = str(cfg.get("user", "") or "")
        if user in ("", "0", "root") or user.startswith("0:"):
            out.append(_f("root", "No non-root user set (user:)", "MEDIUM", "AMPLIFIER", ["The shell may be root inside the container"],
                          "Set user: to a non-zero UID (or USER in the Dockerfile).", where, f"root:{svc}"))
        sec = " ".join(str(x) for x in cfg.get("security_opt", []) or [])
        if "seccomp=unconfined" in sec or "seccomp:unconfined" in sec:
            out.append(_f("seccomp", "seccomp=unconfined", "MEDIUM", "AMPLIFIER", ["All kernel system calls open"], "Remove seccomp=unconfined.", where, f"seccomp:{svc}"))
        env = cfg.get("environment", {}) or {}
        items = env.items() if isinstance(env, dict) else [(str(x).split("=", 1)[0], str(x).split("=", 1)[1] if "=" in str(x) else None) for x in env]
        for k, v in items:
            if SECRET_NAME_RE.search(k):
                lit = v not in (None, "") and not str(v).startswith("$")
                out.append(_f("secret_env", f"Secret passed as env var {k}" + (" (literal value in the file)" if lit else ""), "HIGH" if lit else "MEDIUM", "CREDS",
                              ["The shell runs env and reads the secret"], "Use a key-holding proxy or a short-lived token file.", where, f"secret_env:{svc}/{k}"))
        for vol in cfg.get("volumes", []) or []:
            if isinstance(vol, dict):
                if vol.get("type") != "bind":
                    continue
                hp, mp, ro = vol.get("source", ""), vol.get("target", ""), bool(vol.get("read_only"))
            else:
                parts = str(vol).split(":")
                if len(parts) < 2 or not parts[0].startswith(("/", ".", "~")):
                    continue
                hp, mp, ro = parts[0], parts[1], len(parts) > 2 and "ro" in parts[2].split(",")
            out.append(_host_path_finding(hp, ro, mp, where, svc))
    return out, targets


def check_file(path: str) -> Tuple[List[Finding], List[str]]:
    with open(path) as fh:
        docs = [d for d in yaml.safe_load_all(fh) if d]
    if len(docs) == 1 and isinstance(docs[0], dict) and "services" in docs[0]:
        return check_compose(docs[0], path)
    flat: List[dict] = []
    for d in docs:
        if isinstance(d, dict) and d.get("kind") == "List":
            flat.extend(d.get("items", []) or [])
        else:
            flat.append(d)
    return check_k8s(flat, path)
