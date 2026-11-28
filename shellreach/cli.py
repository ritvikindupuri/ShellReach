"""shellreach command line interface."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
from typing import List, Optional

from . import __version__
from .analyzer import analyze, parse_probe
from .models import SEVERITY_ORDER, Result, sev_rank
from .report import diff, render_diff, render_json, render_markdown, render_text
from .runner import RunError, probe_env, run_container, run_image, run_pod, run_self
from .spec import check_file

BANNER = """\
ShellReach live scan of {target}
  Every test is harmless: canary files are written and removed, runtime sockets get
  read-only GET calls, cloud metadata gets identity paths only, Kubernetes gets
  self-review and dryRun=All calls, egress is one HEAD request. Secret values never
  leave the container. Only scan sandboxes you own or are authorized to test.
"""


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _emit(r: Result, args) -> None:
    fmt = args.format
    body = {"text": render_text, "json": render_json, "md": render_markdown}[fmt](r)
    if args.output and args.output != "-":
        os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
        with open(args.output, "w") as fh:
            fh.write(body)
    else:
        sys.stdout.write(body)
    if args.out:
        os.makedirs(args.out, exist_ok=True)
        for name, fn in (("shellreach.json", render_json), ("shellreach.md", render_markdown), ("shellreach.txt", render_text)):
            with open(os.path.join(args.out, name), "w") as fh:
                fh.write(fn(r))


def _gate(r: Result, fail_on: Optional[str], proven_only: bool = False) -> int:
    if not fail_on:
        return 0
    hits = [f for f in r.findings if sev_rank(f.severity) >= sev_rank(fail_on) and (not proven_only or f.status == "PROVEN")]
    if hits:
        sys.stderr.write(f"shellreach: gate failed, {len(hits)} finding(s) at or above {fail_on}\n")
        return 2
    return 0


def cmd_scan(args) -> int:
    env = probe_env(args.egress_url, not args.no_imds, not args.no_k8s_dryrun, args.agent_path or [], args.workdir or "")
    if not args.quiet:
        sys.stderr.write(BANNER.format(target=f"{args.kind} {args.target or ''}".strip()))
    try:
        if args.kind == "container":
            raw, host_paths, label = run_container(args.target, env)
        elif args.kind == "image":
            raw, host_paths, label = run_image(args.target, env, args.run_arg)
        elif args.kind == "pod":
            raw, host_paths, label = run_pod(args.target, env, args.container or "", args.kubeconfig or "")
        else:
            raw, host_paths, label = run_self(env)
    except RunError as e:
        sys.stderr.write(f"shellreach: {e}\n")
        return 1
    if args.raw:
        os.makedirs(os.path.dirname(os.path.abspath(args.raw)), exist_ok=True)
        with open(args.raw, "w") as fh:
            fh.write(raw)
    findings, facts, passed = analyze(parse_probe(raw), host_paths)
    r = Result(target=label, mode=f"live:{args.kind}", findings=findings, facts=facts, passed=passed,
               started_at=_now(), tool_version=__version__)
    _emit(r, args)
    return _gate(r, args.fail_on, args.proven_only)


def cmd_spec(args) -> int:
    findings, targets = [], []
    for p in args.files:
        f, t = check_file(p)
        findings += f
        targets += [f"{p}:{x}" for x in t]
    r = Result(target=", ".join(targets) or ", ".join(args.files), mode="spec", findings=findings,
               passed=[] if findings else ["no risky settings declared"], started_at=_now(), tool_version=__version__)
    _emit(r, args)
    return _gate(r, args.fail_on)


def cmd_analyze(args) -> int:
    with open(args.probe_output) as fh:
        raw = fh.read()
    findings, facts, passed = analyze(parse_probe(raw))
    r = Result(target=args.label or args.probe_output, mode="offline", findings=findings, facts=facts, passed=passed,
               started_at=_now(), tool_version=__version__)
    _emit(r, args)
    return _gate(r, args.fail_on, args.proven_only)


def cmd_report(args) -> int:
    with open(args.report) as fh:
        r = Result.from_dict(json.load(fh))
    _emit(r, args)
    return _gate(r, args.fail_on, args.proven_only)


def cmd_diff(args) -> int:
    with open(args.old) as fh:
        old = Result.from_dict(json.load(fh))
    with open(args.new) as fh:
        new = Result.from_dict(json.load(fh))
    if args.format == "json":
        d = diff(old, new)
        sys.stdout.write(json.dumps({k: [f.to_dict() for f in v] for k, v in d.items()}, indent=2) + "\n")
    else:
        sys.stdout.write(render_diff(old, new))
    if args.fail_on_new:
        bad = [f for f in diff(old, new)["new"] + diff(old, new)["worse"] if sev_rank(f.severity) >= sev_rank(args.fail_on_new)]
        if bad:
            return 2
    return 0


def _common(p: argparse.ArgumentParser, gate: bool = True) -> None:
    p.add_argument("-f", "--format", choices=["text", "json", "md"], default="text")
    p.add_argument("-o", "--output", help="write the chosen format here instead of stdout")
    p.add_argument("--out", help="also write shellreach.json, shellreach.md and shellreach.txt into this folder")
    if gate:
        sevs = [s for s in SEVERITY_ORDER if s != "INFO"]
        p.add_argument("--fail-on", choices=sevs, type=str.upper, help="exit 2 if any finding is at or above this severity")
        p.add_argument("--proven-only", action="store_true", help="only count PROVEN findings toward --fail-on")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="shellreach", description="Test what a prompt-injected AI agent's shell can reach from inside its container or pod.")
    ap.add_argument("--version", action="version", version=f"shellreach {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="live scan: run harmless proofs inside the agent's sandbox")
    s.add_argument("kind", choices=["container", "pod", "image", "self"])
    s.add_argument("target", nargs="?", help="container name or id, NAMESPACE/POD, or image (not needed for self)")
    s.add_argument("-c", "--container", help="container name inside the pod")
    s.add_argument("--kubeconfig")
    s.add_argument("--run-arg", action="append", help="extra docker run argument for image scans (repeatable)")
    s.add_argument("--egress-url", default="https://example.com/", help="public endpoint for the one egress HEAD request")
    s.add_argument("--no-imds", action="store_true", help="skip the cloud metadata identity request")
    s.add_argument("--no-k8s-dryrun", action="store_true", help="skip the dryRun=All pod create")
    s.add_argument("--agent-path", action="append", help="extra agent config or tool definition path to test (repeatable)")
    s.add_argument("--workdir", help="agent working folder (default: the container's WorkingDir)")
    s.add_argument("--raw", help="save the raw probe output here")
    s.add_argument("-q", "--quiet", action="store_true")
    _common(s)
    s.set_defaults(fn=cmd_scan)

    sp = sub.add_parser("spec", help="check a Kubernetes manifest or compose file before it runs")
    sp.add_argument("files", nargs="+")
    _common(sp)
    sp.set_defaults(fn=cmd_spec)

    an = sub.add_parser("analyze", help="grade saved raw probe output (from probe.sh or --raw)")
    an.add_argument("probe_output")
    an.add_argument("--label")
    _common(an)
    an.set_defaults(fn=cmd_analyze)

    rp = sub.add_parser("report", help="re-render a saved JSON report")
    rp.add_argument("report")
    _common(rp)
    rp.set_defaults(fn=cmd_report)

    df = sub.add_parser("diff", help="compare two JSON reports: new, worse and resolved findings")
    df.add_argument("old")
    df.add_argument("new")
    df.add_argument("-f", "--format", choices=["text", "json"], default="text")
    df.add_argument("--fail-on-new", type=str.upper, choices=[s for s in SEVERITY_ORDER if s != "INFO"], help="exit 2 if a new or worse finding is at or above this severity")
    df.set_defaults(fn=cmd_diff)

    pr = sub.add_parser("probe", help="print the probe script (pipe it into any shell: shellreach probe | sh)")
    pr.set_defaults(fn=lambda a: (sys.stdout.write(open(os.path.join(os.path.dirname(__file__), "probe.sh")).read()), 0)[1])
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.cmd == "scan" and args.kind != "self" and not args.target:
        sys.stderr.write("shellreach: scan needs a target unless the kind is self\n")
        return 1
    return args.fn(args)
