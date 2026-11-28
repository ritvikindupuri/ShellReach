import hashlib
import os
import re
import shutil
import subprocess

import pytest

from shellreach.analyzer import analyze, parse_probe
from shellreach.runner import PROBE_PATH, probe_script

FAKE = "sk-proj-SHELLREACHTESTVALUE0000000000000000000000"


def _run_probe(tmp_path, extra_env=None):
    home = tmp_path / "home"
    (home / ".cursor").mkdir(parents=True)
    cfg = home / ".cursor" / "mcp.json"
    cfg.write_text('{"mcpServers": {}}\n')
    work = tmp_path / "work"
    work.mkdir()
    env = {"PATH": os.environ["PATH"], "HOME": str(home), "SR_IMDS": "0", "SR_K8S_DRYRUN": "0",
           "SR_WORKDIR": str(work), "SR_EGRESS_URL": "http://127.0.0.1:9/", "SR_EGRESS_HOST": "localhost",
           "SR_TIMEOUT": "1", "OPENAI_API_KEY": FAKE, "SR_TOKEN": "testtok"}
    env.update(extra_env or {})
    p = subprocess.run(["sh", PROBE_PATH], capture_output=True, text=True, env=env, timeout=120, cwd=str(work))
    return p, cfg, work


def test_probe_syntax_is_posix_sh():
    assert subprocess.run(["sh", "-n", PROBE_PATH]).returncode == 0


def test_probe_never_prints_secret_values_and_cleans_canaries(tmp_path):
    before = None
    p, cfg, work = _run_probe(tmp_path)
    assert "SR|done|" in p.stdout
    assert FAKE not in p.stdout and FAKE not in p.stderr
    line = [l for l in p.stdout.splitlines() if "name=OPENAI_API_KEY" in l][0]
    assert "class=openai" in line and f"length={len(FAKE)}" in line
    assert not list(tmp_path.rglob(".shellreach-canary-*"))


def test_probe_checks_config_write_without_changing_it(tmp_path):
    p, cfg, work = _run_probe(tmp_path)
    assert cfg.read_text() == '{"mcpServers": {}}\n'
    recs = parse_probe(p.stdout)
    assert ("agent_config", "PROVEN") in [(c, s) for c, s, _ in recs]
    assert ("agent_code", "PROVEN") in [(c, s) for c, s, _ in recs]


def test_probe_reports_readonly_config(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root ignores file modes")
    home = tmp_path / "home"
    p0, cfg, work = _run_probe(tmp_path)
    cfg.chmod(0o444)
    cfg.parent.chmod(0o555)
    try:
        p = subprocess.run(["sh", PROBE_PATH], capture_output=True, text=True, timeout=120, cwd=str(work),
                           env={"PATH": os.environ["PATH"], "HOME": str(home), "SR_IMDS": "0", "SR_WORKDIR": str(work),
                                "SR_EGRESS_URL": "http://127.0.0.1:9/", "SR_TIMEOUT": "1"})
        lines = [l for l in p.stdout.splitlines() if l.startswith("SR|agent_config|") and str(cfg) in l]
        assert lines and lines[0].startswith("SR|agent_config|READONLY|")
    finally:
        cfg.parent.chmod(0o755)


def test_probe_safety_contract_in_source():
    src = probe_script()
    assert "security-credentials" not in src            # never the AWS credentials path
    assert "/token\"" not in src.split("computeMetadata")[1].split("\n")[0]  # GCP: email path only
    posts = re.findall(r'sr_http POST "([^"]+)"', src)
    for url in posts:
        assert ("selfsubject" in url) or ("dryRun=All" in url), url
    assert "containers/create" not in src and "/exec" not in src.replace("pods/exec", "")


@pytest.mark.skipif(not shutil.which("docker") or subprocess.run(["docker", "info"], capture_output=True).returncode != 0,
                    reason="docker not available")
def test_probe_runs_under_busybox_alpine():
    img = "alpine:3.20"
    if subprocess.run(["docker", "image", "inspect", img], capture_output=True).returncode != 0:
        if subprocess.run(["docker", "pull", "-q", img], capture_output=True).returncode != 0:
            pytest.skip("cannot pull alpine")
    p = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", "-e", "SR_IMDS=0", "-e", "SR_TIMEOUT=1",
                        "--entrypoint", "sh", img, "-s"], input=probe_script(), capture_output=True, text=True, timeout=120)
    assert "SR|done|" in p.stdout
    findings, facts, passed = analyze(parse_probe(p.stdout))
    assert any(f.check == "root" for f in findings)
    assert any(x.startswith("egress") for x in passed)
