"""Render a Result as terminal text, Markdown or JSON, and diff two results."""

from __future__ import annotations

import json
import textwrap
from typing import Dict, List

from .models import IMPACT_ORDER, IMPACTS, Finding, Result, sev_rank

QUESTION = "If prompt injection gets this agent to run a shell command, what can that shell reach?"


def _impact_rows(r: Result) -> List[tuple]:
    rows = []
    for imp in IMPACT_ORDER:
        fs = [f for f in r.findings if f.impact == imp]
        top = max((f.severity for f in fs), key=sev_rank, default="")
        is_open = imp in r.open_impacts() or (imp == "AMPLIFIER" and fs)
        rows.append((imp, IMPACTS[imp], is_open, len(fs), top))
    return rows


def render_json(r: Result) -> str:
    return json.dumps(r.to_dict(), indent=2) + "\n"


def _wrap(label: str, text: str, width: int = 100) -> str:
    return textwrap.fill(text, width=width, initial_indent=f"    {label:<7}", subsequent_indent=" " * 11)


def render_text(r: Result) -> str:
    c = r.counts()
    L = [
        "ShellReach report",
        f"Target:   {r.target}",
        f"Question: {QUESTION}",
        "",
        f"Reach score {r.score()}/100 | open impact paths {len(r.open_impacts())}/{len(IMPACT_ORDER) - 1} | "
        f"{len(r.findings)} findings ({r.proven()} proven) | " + "  ".join(f"{k} {v}" for k, v in c.items()),
        "",
        "IMPACT PATHS",
    ]
    for imp, label, is_open, n, top in _impact_rows(r):
        state = "OPEN  " if is_open else "closed"
        L.append(f"  [{state}] {label:<40} " + (f"{n} finding(s), worst {top}" if n else ""))
    L += ["", "FINDINGS"]
    if not r.findings:
        L.append("  none")
    for f in r.sorted():
        L.append(f"  [{f.severity}] {f.status:<10} {f.impact:<9} {f.title}")
        L.append(_wrap("Chain:", " -> ".join(f.chain)))
        L.append(_wrap("Proof:", f.proof))
        if f.note:
            L.append(_wrap("Note:", f.note))
        L.append(_wrap("Fix:", f.fix))
        L.append("")
    if r.passed:
        L.append("PASSED")
        L += [f"  - {p}" for p in r.passed]
    return "\n".join(L).rstrip() + "\n"


def render_markdown(r: Result) -> str:
    c = r.counts()
    L = [
        f"# ShellReach report: {r.target}",
        "",
        f"**Question:** {QUESTION}",
        "",
        f"**Reach score {r.score()}/100.** {len(r.open_impacts())} of {len(IMPACT_ORDER) - 1} impact paths open. "
        f"{len(r.findings)} findings, {r.proven()} proven with a harmless test. "
        + ", ".join(f"{v} {k}" for k, v in c.items() if v) + ".",
        "",
        f"Scanned at {r.started_at or 'unknown time'} with ShellReach {r.tool_version}.",
        "",
        "## Impact paths",
        "",
        "| Path | State | Findings | Worst |",
        "|---|---|---|---|",
    ]
    for imp, label, is_open, n, top in _impact_rows(r):
        L.append(f"| {label} | {'**OPEN**' if is_open else 'closed'} | {n} | {top or '-'} |")
    L += ["", "## Findings", ""]
    for i, f in enumerate(r.sorted(), 1):
        L += [
            f"### {i}. [{f.severity}] {f.title}",
            "",
            f"- **Status:** {f.status}  **Impact:** {IMPACTS[f.impact]}",
            "- **Attack chain:** " + " → ".join(f.chain),
            f"- **Proof:** {f.proof}",
        ]
        if f.note:
            L.append(f"- **Note:** {f.note}")
        L += [f"- **Fix:** {f.fix}", ""]
    if r.passed:
        L += ["## Checks that passed", ""] + [f"- {p}" for p in r.passed] + [""]
    return "\n".join(L)


def diff(old: Result, new: Result) -> Dict[str, List[Finding]]:
    ok = {f.key: f for f in old.findings}
    nk = {f.key: f for f in new.findings}
    return {
        "new": [nk[k] for k in nk if k not in ok],
        "resolved": [ok[k] for k in ok if k not in nk],
        "worse": [nk[k] for k in nk if k in ok and sev_rank(nk[k].severity) > sev_rank(ok[k].severity)],
    }


def render_diff(old: Result, new: Result) -> str:
    d = diff(old, new)
    L = [f"ShellReach diff: {old.target} -> {new.target}",
         f"Reach score {old.score()} -> {new.score()} | open impact paths {len(old.open_impacts())} -> {len(new.open_impacts())} | "
         f"findings {len(old.findings)} -> {len(new.findings)}", ""]
    for label, key in (("NEW", "new"), ("WORSE", "worse"), ("RESOLVED", "resolved")):
        L.append(f"{label} ({len(d[key])})")
        for f in sorted(d[key], key=lambda x: -sev_rank(x.severity)):
            L.append(f"  [{f.severity}] {f.impact:<9} {f.title}")
        L.append("")
    return "\n".join(L)
