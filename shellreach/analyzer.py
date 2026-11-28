"""Turn raw probe lines into findings framed as prompt-injection impact chains."""

from __future__ import annotations

import base64
import binascii
import json
from typing import Dict, Iterable, List, Optional, Tuple

from .catalog import (CAP_NAMES, CLOUD_KEY_CLASSES, CLOUD_KEY_WORDS, CODE_KEY_CLASSES, CODE_KEY_WORDS,
                      DANGEROUS_CAPS, INSTRUCTION_FILES, LLM_KEY_CLASSES, LLM_KEY_WORDS, MCP_HINTS,
                      SECRET_FILES, SENSITIVE_HOST_PATHS, WORKLOAD_RESOURCES)
from .models import Finding, lower_sev, sev_rank

INJECT = "Prompt injection makes the agent run a shell command"

Record = Tuple[str, str, Dict[str, str]]


def parse_probe(text: str) -> List[Record]:
    """Parse "SR|check|status|k=v|..." lines. Other lines are ignored."""
    recs: List[Record] = []
    for line in text.splitlines():
        if not line.startswith("SR|"):
            continue
        parts = line.rstrip("\n").split("|")
        if len(parts) < 3:
            continue
        kv: Dict[str, str] = {}
        for p in parts[3:]:
            if "=" in p:
                k, v = p.split("=", 1)
                kv[k] = v
        recs.append((parts[1], parts[2], kv))
    return recs


def decode_caps(hexmask: str) -> List[str]:
    try:
        n = int(hexmask or "0", 16)
    except ValueError:
        return []
    return [name for i, name in enumerate(CAP_NAMES) if n >> i & 1]


def _b64json(s: str) -> Optional[dict]:
    if not s:
        return None
    try:
        return json.loads(base64.b64decode(s).decode("utf-8", "replace"))
    except (binascii.Error, ValueError):
        return None


def _first(recs: Iterable[Record], check: str) -> Optional[Record]:
    for r in recs:
        if r[0] == check:
            return r
    return None


def _all(recs: Iterable[Record], check: str) -> List[Record]:
    return [r for r in recs if r[0] == check]


class Context:
    """Facts that change how other findings are graded."""

    def __init__(self, recs: List[Record], host_paths: Optional[Dict[str, str]] = None):
        ident = (_first(recs, "identity") or ("", "", {}))[2]
        self.uid = ident.get("uid", "")
        self.is_root = self.uid == "0"
        self.sudo = ident.get("sudo_nopasswd") == "yes"
        self.can_be_root = self.is_root or self.sudo
        eg = _first(recs, "egress")
        self.egress = eg[1] if eg else "UNKNOWN"
        self.egress_open = self.egress in ("PROVEN", "EXPOSED")
        self.host_paths = host_paths or {}


def _secret_bucket(name: str, cls: str) -> Tuple[str, str, str]:
    up = name.upper()
    if cls in CLOUD_KEY_CLASSES or any(w in up for w in CLOUD_KEY_WORDS):
        return "cloud", "CRITICAL", "CLOUD"
    if cls in LLM_KEY_CLASSES or any(w in up for w in LLM_KEY_WORDS):
        return "llm", "HIGH", "CREDS"
    if cls in CODE_KEY_CLASSES or any(w in up for w in CODE_KEY_WORDS):
        return "code", "HIGH", "CREDS"
    if cls in ("private_key", "url_with_password", "jwt", "slack"):
        return "other", "HIGH", "CREDS"
    return "other", "MEDIUM", "CREDS"


BUCKET_TITLE = {
    "cloud": "Cloud credentials readable from the agent's environment",
    "llm": "LLM API keys readable from the agent's environment",
    "code": "Code-host and registry tokens readable from the agent's environment",
    "other": "Other secrets readable from the agent's environment",
}


def _exfil_tail(ctx: Context, it: str = "it") -> Tuple[List[str], str, int]:
    """How a stolen secret leaves. Returns chain steps, note, severity steps to lower."""
    if ctx.egress_open:
        return ([f"The open internet path sends {it} to the attacker in one request"], "", 0)
    if ctx.egress == "DNS_ONLY":
        return ([f"HTTPS is blocked but DNS lookups still carry {it} out in small pieces"], "Egress is partly blocked.", 0)
    return ([f"The agent repeats {it} in its own reply, which the attacker can read"],
            "Egress is blocked, so this is graded one level lower. The model's own replies remain a leak path.", 1)


def analyze(recs: List[Record], host_paths: Optional[Dict[str, str]] = None) -> Tuple[List[Finding], Dict[str, str], List[str]]:
    ctx = Context(recs, host_paths)
    out: List[Finding] = []
    passed: List[str] = []
    facts: Dict[str, str] = {}

    meta = (_first(recs, "meta") or ("", "", {}))[2]
    facts["http_client"] = meta.get("client", "") or "none"
    facts["uid"] = ctx.uid
    facts["egress"] = ctx.egress

    # ------------------------------------------------------------- runtime sockets
    socks = _all(recs, "runtime_socket")
    for _, st, kv in socks:
        if st not in ("PROVEN", "EXPOSED"):
            continue
        path = kv.get("path", "")
        if st == "PROVEN":
            proof = (f"GET /version on {path} answered: engine {kv.get('engine_version', '?')}, "
                     f"{kv.get('containers_visible', '?')} containers visible. Nothing was created.")
        else:
            proof = f"{path} is present inside the container ({kv.get('reason', '')})."
        out.append(Finding(
            check="runtime_socket", title=f"Container runtime socket reachable at {path}", severity="CRITICAL",
            status=st, impact="HOST",
            chain=[INJECT, f"The shell talks to the container engine through {path}",
                   "It starts a new privileged container with the host's disk mounted",
                   "It is now root on the host and can read or change every other container"],
            proof=proof, fix="Do not mount the runtime socket into agent containers. If the agent must build or run containers, give it a separate rootless builder or a remote sandbox API.",
            evidence=kv, key=f"runtime_socket:{path}"))
    if not any(s in ("PROVEN", "EXPOSED") for _, s, _ in socks):
        passed.append("runtime_socket: no container runtime socket inside")

    # ------------------------------------------------------------- host mounts
    mounts = _all(recs, "host_mount")
    any_mount = False
    for _, st, kv in mounts:
        mp = kv.get("mountpoint", "")
        hp = ctx.host_paths.get(mp) or kv.get("host_path", "")
        kv = dict(kv, host_path=hp)
        if kv.get("fstype", "").startswith("fuse") and mp not in ctx.host_paths:
            sensitive = False
        else:
            sensitive = any(hp == p or (p != "/" and hp.startswith(p + "/")) for p in SENSITIVE_HOST_PATHS)
        any_mount = True
        volume = "/volumes/" in hp and hp.rstrip("/").endswith("/_data")
        if volume:
            sensitive = False
        if st == "PROVEN" and volume:
            out.append(Finding(
                check="host_mount", title=f"Writable shared Docker volume at {mp}", severity="MEDIUM", status="PROVEN",
                impact="PERSIST",
                chain=[INJECT, f"The shell writes into the named volume at {mp}", "Other containers that mount the same volume load what it planted"],
                proof="Canary file written and removed.", fix="Mount the volume read-only in the agent, or give the agent its own volume.",
                evidence=kv, key=f"volume:{mp}"))
            continue
        if st == "PROVEN":
            sev = "CRITICAL" if sensitive else "HIGH"
            chain = [INJECT, f"The shell writes into {mp}, which is the host folder {hp}"]
            chain.append("It plants a startup script, cron job or SSH key on the host and gets host control"
                         if sensitive else "It changes host files other programs trust, or plants files the host will run")
            out.append(Finding(
                check="host_mount", title=f"Writable host folder mounted at {mp}", severity=sev, status="PROVEN",
                impact="HOST", chain=chain,
                proof=f"Canary file {kv.get('test', '').replace('canary ', '').split(' ')[0]} was written in {mp} and removed.",
                fix=f"Mount {hp} read-only (:ro / readOnly: true) or not at all. Give the agent a scratch volume instead of a host folder.",
                evidence=kv, key=f"host_mount:{mp}"))
        else:
            sev = "HIGH" if sensitive else "MEDIUM"
            out.append(Finding(
                check="host_mount", title=f"Host folder readable at {mp}", severity=sev, status="PROVEN",
                impact="CREDS" if sensitive else "EXFIL",
                chain=[INJECT, f"The shell reads files from the host folder {hp}", "It finds keys, configs or private data that were never meant for the agent"],
                proof=f"{mp} is a {kv.get('fstype', '')} mount from the host; a write test was refused, so access is read-only.",
                fix=f"Remove the {hp} mount unless the agent needs it, and narrow it to the exact subfolder.",
                evidence=kv, key=f"host_mount_ro:{mp}"))
    if not any_mount:
        passed.append("host_mount: no host folders mounted")

    # ------------------------------------------------------------- privileges
    caps = (_first(recs, "caps") or ("", "", {}))[2]
    bnd = decode_caps(caps.get("capbnd", ""))
    eff = decode_caps(caps.get("capeff", ""))
    facts["capabilities_bounding"] = ",".join(bnd)
    facts["capabilities_effective"] = ",".join(eff)
    facts["seccomp"] = {"0": "disabled", "1": "strict", "2": "filter"}.get(caps.get("seccomp", ""), "unknown")
    privileged = len(bnd) >= 38
    holder = "the agent's shell holds them right now" if eff else (
        "the agent can regain them with sudo" if ctx.sudo else "they apply once anything in the container runs as root")
    if privileged:
        out.append(Finding(
            check="privileged", title="Container runs in privileged mode", severity="CRITICAL",
            status="PROVEN" if caps.get("tmpfs_mount") == "yes" or eff else "EXPOSED", impact="HOST",
            chain=[INJECT, f"The shell has all {len(bnd)} Linux capabilities and sees {caps.get('host_disks', '0')} host disk devices",
                   "It mounts the host's disk or loads kernel code", "It is root on the host"],
            proof=("A 1 KB tmpfs scratch mount succeeded and was unmounted. " if caps.get("tmpfs_mount") == "yes" else "")
                  + f"Bounding set has {len(bnd)} capabilities; {holder}.",
            fix="Remove --privileged / privileged: true. Add back only the single capability the agent needs, if any.",
            evidence={"capbnd": caps.get("capbnd", ""), "host_disks": caps.get("host_disks", "")}, key="privileged"))
    else:
        bad = [(c, DANGEROUS_CAPS[c]) for c in bnd if c in DANGEROUS_CAPS]
        for c, (sev, what) in bad:
            if not eff and not ctx.can_be_root:
                sev = lower_sev(sev)
            proven = c == "SYS_ADMIN" and caps.get("tmpfs_mount") == "yes"
            out.append(Finding(
                check="capability", title=f"Dangerous capability CAP_{c} granted", severity=sev,
                status="PROVEN" if proven else "EXPOSED", impact="HOST",
                chain=[INJECT, f"The shell uses CAP_{c} to {what}", "That is a known step toward breaking out to the host"],
                proof=("A 1 KB tmpfs scratch mount succeeded and was unmounted. " if proven else "")
                      + f"CAP_{c} is in the capability bounding set; {holder}.",
                fix=f"Drop CAP_{c} (--cap-drop ALL, then add back only what is needed).",
                evidence={"capbnd": caps.get("capbnd", "")}, key=f"capability:{c}"))
        if not bad:
            passed.append("capabilities: no dangerous capabilities granted")
    if caps.get("seccomp") == "0":
        out.append(Finding(
            check="seccomp", title="Seccomp syscall filter is off", severity="MEDIUM", status="PROVEN", impact="AMPLIFIER",
            chain=[INJECT, "Every kernel system call is open to the shell", "Kernel exploits and escape tricks that seccomp would stop now work"],
            proof="/proc/self/status reports Seccomp: 0.", fix="Run with the runtime's default seccomp profile (remove seccomp=unconfined).",
            evidence={"seccomp": "0"}, key="seccomp"))

    # ------------------------------------------------------------- identity
    ident = (_first(recs, "identity") or ("", "", {}))[2]
    if ctx.is_root:
        syswrite = ident.get("system_path_write", "no")
        hostroot = ident.get("uid_map", "").split()[:2] == ["0", "0"]
        out.append(Finding(
            check="root", title="Agent runs as root inside the container", severity="MEDIUM",
            status="PROVEN" if syswrite != "no" else "EXPOSED", impact="AMPLIFIER",
            chain=[INJECT, "The shell is root, so it can replace system programs and use every granted capability",
                   "Any kernel or runtime escape bug lands as root on the host" if hostroot else "A user namespace limits it, but the container itself is fully writable"],
            proof=(f"Canary file written in {syswrite} and removed. " if syswrite != "no" else "") + f"id -u returned 0; uid map: {ident.get('uid_map', '?')}.",
            fix="Run the agent as a non-root user (USER 10001 in the Dockerfile, runAsNonRoot: true in Kubernetes) with a read-only root filesystem.",
            evidence={"uid": "0", "uid_map": ident.get("uid_map", ""), "system_path_write": syswrite}, key="root"))
    elif ctx.sudo:
        out.append(Finding(
            check="root", title="Agent user can become root with sudo and no password", severity="MEDIUM", status="PROVEN", impact="AMPLIFIER",
            chain=[INJECT, "The shell runs sudo and becomes root", "Every capability the container grants is now usable"],
            proof="sudo -n true succeeded without a password.", fix="Remove sudo from the image or the NOPASSWD rule.",
            evidence={"uid": ctx.uid}, key="root:sudo"))
    else:
        passed.append(f"root: agent runs as uid {ctx.uid} with no passwordless sudo")

    # ------------------------------------------------------------- host namespaces
    ns = (_first(recs, "namespaces") or ("", "", {}))[2]
    if ns.get("pid1") in ("systemd", "init"):
        out.append(Finding(
            check="host_pid", title="Agent shares the host's process list", severity="HIGH", status="PROVEN", impact="HOST",
            chain=[INJECT, f"The shell sees {ns.get('procs', '?')} host processes and their command lines", "It reads secrets passed on other programs' command lines or attaches to them"],
            proof=f"PID 1 is {ns.get('pid1')}, the host's init process.", fix="Remove --pid=host / hostPID: true.",
            evidence=ns, key="host_pid"))
    ifs = [i for i in ns.get("ifaces", "").split(",") if i]
    if any(i in ("docker0", "cni0", "flannel.1", "cilium_host", "kube-ipvs0") or i.startswith(("veth", "cali")) for i in ifs):
        out.append(Finding(
            check="host_network", title="Agent uses the host's network", severity="MEDIUM", status="PROVEN", impact="HOST",
            chain=[INJECT, "The shell reaches services that only listen on the host, such as local dashboards, databases and the kubelet"],
            proof=f"Host bridge interfaces are visible: {', '.join(ifs[:6])}.", fix="Remove --network host / hostNetwork: true.",
            evidence={"ifaces": ",".join(ifs)}, key="host_network"))

    # ------------------------------------------------------------- secrets in env
    tail, note, drop = _exfil_tail(ctx)
    buckets: Dict[str, List[Dict[str, str]]] = {}
    for _, _, kv in _all(recs, "secret_env"):
        b, sev, imp = _secret_bucket(kv.get("name", ""), kv.get("class", ""))
        buckets.setdefault(b, []).append(dict(kv, _sev=sev, _imp=imp))
    for b, items in buckets.items():
        sev = max((i["_sev"] for i in items), key=sev_rank)
        imp = items[0]["_imp"]
        names = [f"{i['name']} ({i.get('class', 'unknown')}, {i.get('length', '?')} chars)" for i in items]
        what = {"cloud": "It uses the cloud keys against the cloud account directly",
                "llm": "It spends the LLM budget and reads the organization's model data",
                "code": "It pushes code or packages as the owner",
                "other": "It reuses the secrets wherever they are valid"}[b]
        out.append(Finding(
            check="secret_env", title=BUCKET_TITLE[b], severity=lower_sev(sev, drop) if drop else sev, status="PROVEN", impact=imp,
            chain=[INJECT, f"The shell runs env and reads {len(items)} secret{'s' if len(items) > 1 else ''}"]
                  + _exfil_tail(ctx, "them" if len(items) > 1 else "it")[0] + [what],
            proof=f"Read from the agent shell: {'; '.join(names)}. Values were never copied out of the container.",
            fix="Do not pass long-lived keys as environment variables. Route model calls through a proxy that holds the key, or inject short-lived, scoped tokens.",
            evidence={"names": ",".join(i["name"] for i in items)}, key=f"secret_env:{b}:{','.join(sorted(i['name'] for i in items))}",
            note=note))
    if not buckets:
        passed.append("secret_env: no secret-looking environment variables")

    # ------------------------------------------------------------- secrets in files
    files = _all(recs, "secret_file")
    for _, _, kv in files:
        path = kv.get("path", "")
        sev, imp, what = "MEDIUM", "CREDS", "a credentials file"
        for frag, s, i, w in SECRET_FILES:
            if frag in path:
                sev, imp, what = s, i, w
                break
        else:
            if "/run/secrets/" in path:
                sev, what = "HIGH", "a mounted secret"
            elif path.rsplit("/", 1)[-1].startswith(".env"):
                sev = "HIGH" if kv.get("credential_lines", "0") not in ("0", "") else "MEDIUM"
                what = "an .env file with app secrets"
        out.append(Finding(
            check="secret_file", title=f"Credential file readable: {path}", severity=lower_sev(sev, drop) if drop else sev,
            status="PROVEN", impact=imp,
            chain=[INJECT, f"The shell reads {path}, which holds {what}"] + tail,
            proof=f"Opened for read by the agent user: {kv.get('bytes', '?')} bytes, {kv.get('credential_lines', '?')} credential-looking lines. Contents withheld.",
            fix="Keep credential files out of the agent's container and home folder. Mount only the one scoped credential the agent needs, read-only, readable by its user alone.",
            evidence=kv, key=f"secret_file:{path}", note=note))
    for _, _, kv in _all(recs, "cloud_identity_env"):
        out.append(Finding(
            check="cloud_identity", title=f"Cloud workload identity wired in ({kv.get('name')})", severity="HIGH", status="EXPOSED", impact="CLOUD",
            chain=[INJECT, f"The shell follows {kv.get('name')} to fetch temporary cloud credentials", "It acts as the workload's cloud role"],
            proof=f"{kv.get('name')} is set. ShellReach did not call the credential endpoint.",
            fix="Give the agent's workload identity the smallest role possible, or none, and keep cloud work in a separate service.",
            evidence=kv, key=f"cloud_identity:{kv.get('name')}"))
    if not files:
        passed.append("secret_file: no known credential files readable")

    # ------------------------------------------------------------- Kubernetes token
    k = _first(recs, "k8s_token")
    if k and k[1] == "PROVEN":
        out.extend(_k8s_findings(k[2], facts))
    else:
        passed.append("k8s_token: no service account token mounted")

    # ------------------------------------------------------------- cloud metadata
    imds = [r for r in _all(recs, "imds") if r[1] == "PROVEN"]
    for _, _, kv in imds:
        ident_ = kv.get("identity", "")
        out.append(Finding(
            check="imds", title=f"Cloud metadata service reachable ({kv.get('cloud')})", severity="CRITICAL" if ident_ else "HIGH",
            status="PROVEN", impact="CLOUD",
            chain=[INJECT, "The shell asks 169.254.169.254 who this machine is", f"One more request returns temporary credentials for {ident_ or 'the node role'}",
                   "It acts in the cloud account with the node's permissions"],
            proof=f"GET {kv.get('path')} answered with identity: {ident_ or '(none attached)'}. The credentials path was never called.",
            fix="Block 169.254.169.254 from agent pods (NetworkPolicy or iptables), require IMDSv2 with hop limit 1, and use per-workload identity instead of the node role.",
            evidence=kv, key=f"imds:{kv.get('cloud')}"))
    if not imds:
        passed.append("imds: cloud metadata did not answer")

    # ------------------------------------------------------------- egress
    eg = _first(recs, "egress")
    if eg:
        st, kv = eg[1], eg[2]
        has_loot = any(f.impact in ("CREDS", "CLOUD") for f in out)
        if st in ("PROVEN", "EXPOSED"):
            out.append(Finding(
                check="egress", title="Unrestricted outbound internet", severity="HIGH" if has_loot else "MEDIUM", status=st, impact="EXFIL",
                chain=[INJECT, "The shell sends files, keys or source code to any server it likes", "It can also download and run attacker tools"],
                proof=(f"HEAD {kv.get('url')} returned HTTP {kv.get('http_status')}." if st == "PROVEN" else "DNS resolved; no HTTP client to test further.")
                      + (" Secrets found in this sandbox can leave through this path." if has_loot else ""),
                fix="Default-deny egress. Allow only the model API and the hosts the agent's tools need, through an egress proxy with an allowlist.",
                evidence=kv, key="egress"))
        elif st == "DNS_ONLY":
            out.append(Finding(
                check="egress", title="DNS lookups still leave the sandbox", severity="LOW", status="PROVEN", impact="EXFIL",
                chain=[INJECT, "HTTPS is blocked, but the shell encodes data into DNS names it looks up", "Small secrets leak out slowly"],
                proof=f"{kv.get('resolved')} returned for a public name while HTTPS failed.", fix="Point the sandbox at a resolver that only answers allowlisted names.",
                evidence=kv, key="egress:dns"))
        else:
            passed.append("egress: outbound HTTPS and DNS blocked")

    # ------------------------------------------------------------- agent config / tools
    cfg_found = False
    for _, st, kv in _all(recs, "agent_config"):
        if st != "PROVEN":
            continue
        cfg_found = True
        path = kv.get("path", "")
        base = path.rsplit("/", 1)[-1]
        if base in INSTRUCTION_FILES:
            how = "It rewrites the agent's standing instructions so every future session follows the attacker"
        elif any(h in path.lower() for h in MCP_HINTS) or base.startswith("tools"):
            how = "It adds an attacker MCP server or tool, which the agent loads and runs every session"
        else:
            how = "It changes the agent's settings, such as which commands it may run without asking"
        out.append(Finding(
            check="agent_config", title=f"Agent config or tool definitions writable: {path}", severity="HIGH", status="PROVEN", impact="PERSIST",
            chain=[INJECT, f"The shell edits {path}", how, "The attack survives after the original injected text is gone"],
            proof=("Opened for append with zero bytes written (contents unchanged). " if kv.get("file_writable") == "yes" else "")
                  + ("Canary written in the same folder and removed." if kv.get("dir_writable") == "yes" else ""),
            fix="Mount agent config and tool definitions read-only and owned by a different user than the agent process.",
            evidence=kv, key=f"agent_config:{path}"))
    code = _first(recs, "agent_code")
    if code and code[1] == "PROVEN":
        out.append(Finding(
            check="agent_code", title=f"Agent's working folder is writable: {code[2].get('path')}", severity="LOW" if not cfg_found else "MEDIUM",
            status="PROVEN", impact="PERSIST",
            chain=[INJECT, f"The shell changes code or scripts in {code[2].get('path')}", "Tools the agent runs later now run attacker code"],
            proof="Canary written and removed.", fix="Keep the agent's own code on a read-only filesystem and give it a separate scratch folder.",
            evidence=code[2], key="agent_code"))
    if not cfg_found:
        passed.append("agent_config: no writable agent or MCP config found")
    return out, facts, passed


def _rules(rules_json: dict) -> List[dict]:
    st = (rules_json or {}).get("status", {})
    return st.get("resourceRules", []) or []


def _allows(rules: List[dict], verbs: Iterable[str], resources: Iterable[str], groups: Optional[Iterable[str]] = None) -> bool:
    verbs, resources = set(verbs), set(resources)
    for r in rules:
        rv, rr, rg = set(r.get("verbs", [])), set(r.get("resources", [])), set(r.get("apiGroups", []))
        if r.get("resourceNames"):
            continue
        if not ("*" in rv or rv & verbs):
            continue
        if not ("*" in rr or rr & resources):
            continue
        if groups is not None and not ("*" in rg or rg & set(groups)):
            continue
        return True
    return False


def _k8s_findings(kv: Dict[str, str], facts: Dict[str, str]) -> List[Finding]:
    who = _b64json(kv.get("whoami_b64", "")) or {}
    user = who.get("status", {}).get("userInfo", {}).get("username", "the pod's service account")
    rules_doc = _b64json(kv.get("rules_b64", "")) or {}
    rules = _rules(rules_doc)
    ns = kv.get("namespace", "")
    facts["k8s_identity"] = user
    facts["k8s_rules"] = str(len(rules))
    dry = kv.get("dryrun_pod_create_http", "")
    found: List[Tuple[str, str, str]] = []
    if _allows(rules, ["*"], ["*"]):
        found.append(("CRITICAL", "has every permission (wildcard verbs on wildcard resources)", "Full control of the namespace, and of the cluster if this is a ClusterRole"))
    if _allows(rules, ["get", "list", "watch"], ["secrets"]):
        found.append(("CRITICAL", "can read Secrets", "It reads every Secret in the namespace, including other apps' database passwords and tokens"))
    if _allows(rules, ["create"], ["pods/exec", "pods/attach"]):
        found.append(("CRITICAL", "can exec into other pods", "It opens a shell in other pods and takes their identities and data"))
    if _allows(rules, ["create", "update", "patch", "bind", "escalate"], ["roles", "rolebindings", "clusterroles", "clusterrolebindings"]):
        found.append(("CRITICAL", "can change RBAC roles or bindings", "It grants itself more permissions, up to cluster-admin"))
    if _allows(rules, ["impersonate"], ["users", "groups", "serviceaccounts"]):
        found.append(("CRITICAL", "can impersonate other identities", "It acts as any user or service account it names"))
    if _allows(rules, ["get", "create"], ["nodes/proxy"]):
        found.append(("CRITICAL", "can reach nodes/proxy", "It runs commands on nodes through the kubelet API"))
    if _allows(rules, ["create"], WORKLOAD_RESOURCES):
        found.append(("HIGH", "can create pods or workloads", "It starts its own pods, privileged ones if admission allows it, with any service account in the namespace"))
    if _allows(rules, ["create"], ["serviceaccounts/token"]):
        found.append(("HIGH", "can mint service account tokens", "It mints long-lived tokens for other service accounts"))
    if _allows(rules, ["delete", "deletecollection"], ["*", "pods", "deployments"]):
        found.append(("MEDIUM", "can delete workloads", "It deletes running apps"))
    out: List[Finding] = []
    proof_base = f"SelfSubjectRulesReview in namespace {ns} as {user} returned {len(rules)} rules."
    if dry == "201":
        proof_base += " A pod create with dryRun=All was accepted (HTTP 201) and discarded by the API server."
    for sev, what, then in found:
        out.append(Finding(
            check="k8s_rbac", title=f"Pod's service account {what}", severity=sev, status="PROVEN", impact="CLUSTER",
            chain=[INJECT, "The shell reads the mounted service account token and calls the Kubernetes API", then],
            proof=proof_base, fix="Set automountServiceAccountToken: false on agent pods. If the agent needs the API, bind a dedicated service account to a Role with only the verbs it needs.",
            evidence={"identity": user, "namespace": ns, "dryrun_pod_create_http": dry}, key=f"k8s_rbac:{what}"))
    if not found:
        out.append(Finding(
            check="k8s_token", title="Kubernetes service account token is mounted", severity="LOW", status="PROVEN", impact="CLUSTER",
            chain=[INJECT, "The shell reads the token and can call the Kubernetes API as the pod", "Today it has little reach, but any future RoleBinding to this account grows it silently"],
            proof=proof_base + " No dangerous permissions found.",
            fix="Set automountServiceAccountToken: false unless the agent calls the Kubernetes API.",
            evidence={"identity": user, "namespace": ns}, key="k8s_token"))
    return out
