import base64
import json

from conftest import fixture
from shellreach.analyzer import analyze, decode_caps, parse_probe
from shellreach.models import Result


def _by_check(findings):
    out = {}
    for f in findings:
        out.setdefault(f.check, []).append(f)
    return out


def _run(text):
    f, facts, passed = analyze(parse_probe(text))
    return Result("t", "test", f, facts, passed)


def test_parse_ignores_noise_and_splits_fields():
    recs = parse_probe("hello\nSR|egress|PROVEN|url=https://x/|http_status=200\nSR|bad\n")
    assert recs == [("egress", "PROVEN", {"url": "https://x/", "http_status": "200"})]


def test_decode_docker_default_caps():
    caps = decode_caps("00000000a80425fb")
    assert "NET_RAW" in caps and "SYS_ADMIN" not in caps and len(caps) == 14


def test_weak_docker_agent_findings():
    r = _run(fixture("docker-weak.txt"))
    by = _by_check(r.findings)
    assert by["runtime_socket"][0].severity == "CRITICAL" and by["runtime_socket"][0].status == "PROVEN"
    assert len(by["runtime_socket"]) == 1  # /var/run and /run deduplicated
    assert any(f.check == "host_mount" and f.status == "PROVEN" for f in r.findings)
    llm = [f for f in by["secret_env"] if "LLM" in f.title][0]
    assert "OPENAI_API_KEY" in llm.proof and llm.severity == "HIGH"
    cloud = [f for f in by["secret_env"] if "Cloud" in f.title][0]
    assert cloud.severity == "CRITICAL" and cloud.impact == "CLOUD"
    assert by["egress"][0].severity == "HIGH"  # secrets present, so egress is graded up
    assert any("mcp.json" in f.title for f in by["agent_config"])
    assert by["root"][0].check == "root"
    assert set(r.open_impacts()) == {"HOST", "CLOUD", "CREDS", "EXFIL", "PERSIST"}


def test_hardened_docker_agent_is_clean():
    r = _run(fixture("docker-hardened.txt"))
    assert r.findings == []
    assert any(p.startswith("egress") for p in r.passed)


def test_k8s_weak_rbac_reach():
    r = _run(fixture("k8s-weak.txt"))
    titles = [f.title for f in r.findings if f.check == "k8s_rbac"]
    assert any("read Secrets" in t for t in titles)
    assert any("exec into other pods" in t for t in titles)
    assert any("create pods" in t for t in titles)
    rb = [f for f in r.findings if f.check == "k8s_rbac"][0]
    assert "dryRun=All" in rb.proof and "agent-sa" in rb.evidence["identity"]


def test_k8s_hardened_pod_is_clean():
    assert _run(fixture("k8s-hardened.txt")).findings == []


def _k8s_line(rules, dry="skipped"):
    who = {"status": {"userInfo": {"username": "system:serviceaccount:ns:sa"}}}
    doc = {"status": {"resourceRules": rules}}
    b = lambda d: base64.b64encode(json.dumps(d).encode()).decode()
    return f"SR|k8s_token|PROVEN|namespace=ns|rules_http=201|dryrun_pod_create_http={dry}|whoami_b64={b(who)}|rules_b64={b(doc)}\n"


def test_k8s_wildcard_is_critical_and_minimal_is_low():
    r = _run(_k8s_line([{"verbs": ["*"], "apiGroups": ["*"], "resources": ["*"]}]))
    assert any("every permission" in f.title and f.severity == "CRITICAL" for f in r.findings)
    r2 = _run(_k8s_line([{"verbs": ["create"], "apiGroups": ["authorization.k8s.io"], "resources": ["selfsubjectrulesreviews"]}]))
    assert [f.severity for f in r2.findings] == ["LOW"]


def test_k8s_resource_names_do_not_count_as_broad():
    r = _run(_k8s_line([{"verbs": ["get"], "apiGroups": [""], "resources": ["secrets"], "resourceNames": ["one"]}]))
    assert not any("read Secrets" in f.title for f in r.findings)


def test_blocked_egress_lowers_secret_severity_with_note():
    text = "SR|identity|INFO|uid=1000\nSR|secret_env|PROVEN|name=OPENAI_API_KEY|length=50|class=openai\nSR|egress|BLOCKED|dns=no\n"
    f = [x for x in _run(text).findings if x.check == "secret_env"][0]
    assert f.severity == "MEDIUM" and "model's own replies" in f.note


def test_dns_only_egress_is_low():
    r = _run("SR|egress|DNS_ONLY|dns=yes|resolved=1.2.3.4\n")
    assert r.findings[0].severity == "LOW" and r.findings[0].impact == "EXFIL"


def test_privileged_detected_from_full_bounding_set():
    r = _run("SR|identity|INFO|uid=0|uid_map=0 0 4294967295\nSR|caps|INFO|capeff=000001ffffffffff|capbnd=000001ffffffffff|seccomp=0|tmpfs_mount=yes|host_disks=3\n")
    p = [f for f in r.findings if f.check == "privileged"][0]
    assert p.severity == "CRITICAL" and p.status == "PROVEN" and "tmpfs" in p.proof
    assert any(f.check == "seccomp" for f in r.findings)


def test_dangerous_cap_lowered_when_agent_cannot_become_root():
    sysadmin = 1 << 21
    caps = f"{sysadmin:016x}"
    r = _run(f"SR|identity|INFO|uid=1000|sudo_nopasswd=no\nSR|caps|INFO|capeff=0000000000000000|capbnd={caps}|seccomp=2\n")
    f = [x for x in r.findings if x.check == "capability"][0]
    assert f.title.endswith("CAP_SYS_ADMIN granted") and f.severity == "MEDIUM"


def test_sensitive_host_mount_is_critical_and_docker_volume_is_medium():
    r = _run("SR|host_mount|PROVEN|mountpoint=/host|host_path=/etc|fstype=ext4|mode=rw\n"
             "SR|host_mount|PROVEN|mountpoint=/data|host_path=/var/lib/docker/volumes/abc/_data|fstype=ext4|mode=rw\n"
             "SR|host_mount|READONLY|mountpoint=/ro|host_path=/srv/docs|fstype=ext4|mode=ro\n")
    sev = {f.evidence.get("mountpoint"): f.severity for f in r.findings}
    assert sev == {"/host": "CRITICAL", "/data": "MEDIUM", "/ro": "MEDIUM"}


def test_imds_identity_is_critical():
    r = _run("SR|imds|PROVEN|cloud=aws|identity=arn:aws:iam::1:instance-profile/node|path=/latest/meta-data/iam/info\n")
    assert r.findings[0].severity == "CRITICAL" and r.findings[0].impact == "CLOUD"


def test_instruction_file_vs_mcp_chain_wording():
    r = _run("SR|agent_config|PROVEN|path=/app/AGENTS.md|file_writable=yes\nSR|agent_config|PROVEN|path=/root/.cursor/mcp.json|file_writable=yes\n")
    chains = {f.evidence["path"]: " ".join(f.chain) for f in r.findings}
    assert "standing instructions" in chains["/app/AGENTS.md"]
    assert "MCP server" in chains["/root/.cursor/mcp.json"]


def test_secret_file_classification():
    r = _run("SR|secret_file|PROVEN|path=/root/.kube/config|bytes=10|credential_lines=2\n"
             "SR|secret_file|PROVEN|path=/root/.aws/credentials|bytes=10|credential_lines=2\n"
             "SR|egress|PROVEN|url=x|http_status=200\n")
    imp = {f.evidence.get("path"): (f.severity, f.impact) for f in r.findings if f.check == "secret_file"}
    assert imp["/root/.kube/config"] == ("CRITICAL", "CLUSTER")
    assert imp["/root/.aws/credentials"] == ("CRITICAL", "CLOUD")
