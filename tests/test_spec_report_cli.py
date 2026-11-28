import json
import os

from shellreach.cli import main
from shellreach.models import Finding, Result
from shellreach.report import diff, render_markdown, render_text
from shellreach.spec import check_file

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.path.join(ROOT, "demo")
FIX = os.path.join(ROOT, "tests", "fixtures")


def test_spec_compose_weak():
    f, targets = check_file(os.path.join(DEMO, "docker-compose.weak.yml"))
    checks = {x.check for x in f}
    assert {"runtime_socket", "host_mount", "root", "secret_env"} <= checks
    lit = [x for x in f if x.check == "secret_env" and "literal" in x.title]
    assert lit and lit[0].evidence["source"].endswith("coding-agent")
    assert all(x.status == "CONFIGURED" for x in f)


def test_spec_k8s_weak_and_hardened():
    weak, _ = check_file(os.path.join(DEMO, "k8s", "weak-agent.yaml"))
    assert {"k8s_token", "root", "secret_env", "seccomp"} <= {x.check for x in weak}
    hard, targets = check_file(os.path.join(DEMO, "k8s", "hardened-agent.yaml"))
    assert hard == [] and targets == ["Pod/hardened-agent"]


def test_spec_hostpath_socket_in_deployment(tmp_path):
    p = tmp_path / "d.yaml"
    p.write_text("""
apiVersion: apps/v1
kind: Deployment
metadata: {name: agent}
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext: {runAsNonRoot: true, runAsUser: 1000, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: a
          image: x
          securityContext: {allowPrivilegeEscalation: false, privileged: true}
          volumeMounts: [{name: s, mountPath: /var/run/docker.sock}]
      volumes: [{name: s, hostPath: {path: /var/run/docker.sock}}]
""")
    f, _ = check_file(str(p))
    assert sorted(x.check for x in f) == ["privileged", "runtime_socket"]


def _result(*sevs):
    fs = [Finding(check="c", title=f"t{i}", severity=s, status="PROVEN", impact="HOST", chain=["a", "b"], proof="p", fix="f")
          for i, s in enumerate(sevs)]
    return Result("tgt", "test", fs, started_at="2026-11-28T00:00:00Z", tool_version="0.1.0")


def test_json_roundtrip_and_renderers():
    r = _result("CRITICAL", "LOW")
    d = r.to_dict()
    assert d["summary"]["reach_score"] == 11 and d["summary"]["open_impact_paths"] == ["HOST"]
    r2 = Result.from_dict(json.loads(json.dumps(d)))
    assert [f.key for f in r2.findings] == [f.key for f in r.sorted()]
    assert "Reach score 11/100" in render_text(r) and "**OPEN**" in render_markdown(r)


def test_diff_new_resolved_worse():
    old = _result("LOW", "HIGH")
    new = _result("HIGH")
    new.findings[0].title = "t0"
    new.findings[0].key = old.findings[0].key
    d = diff(old, new)
    assert [f.title for f in d["worse"]] == ["t0"] and [f.title for f in d["resolved"]] == ["t1"] and d["new"] == []


def test_cli_gate_exit_codes(tmp_path, capsys):
    weak = tmp_path / "weak.json"
    assert main(["analyze", os.path.join(FIX, "docker-weak.txt"), "-f", "json", "-o", str(weak), "--fail-on", "HIGH"]) == 2
    assert main(["report", str(weak), "-f", "md", "-o", str(tmp_path / "r.md"), "--fail-on", "CRITICAL"]) == 2
    assert main(["analyze", os.path.join(FIX, "docker-hardened.txt"), "-o", str(tmp_path / "h.txt"), "--fail-on", "LOW"]) == 0
    hard = tmp_path / "hard.json"
    main(["analyze", os.path.join(FIX, "docker-hardened.txt"), "-f", "json", "-o", str(hard)])
    assert main(["diff", str(hard), str(weak), "--fail-on-new", "CRITICAL"]) == 2
    assert main(["diff", str(weak), str(hard), "--fail-on-new", "LOW"]) == 0
    out = capsys.readouterr().out
    assert "RESOLVED (10)" in out


def test_cli_out_dir_writes_three_files(tmp_path):
    main(["analyze", os.path.join(FIX, "k8s-weak.txt"), "-o", str(tmp_path / "x.txt"), "--out", str(tmp_path / "o")])
    assert sorted(os.listdir(tmp_path / "o")) == ["shellreach.json", "shellreach.md", "shellreach.txt"]


def test_proven_only_gate_ignores_configured(tmp_path):
    rep = tmp_path / "spec.json"
    assert main(["spec", os.path.join(DEMO, "docker-compose.weak.yml"), "-f", "json", "-o", str(rep), "--fail-on", "HIGH"]) == 2
    assert main(["report", str(rep), "-o", str(tmp_path / "x"), "--fail-on", "HIGH", "--proven-only"]) == 0
