"""Data model shared by the analyzer, spec checker and reporters."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Dict, List

SEVERITY_ORDER = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
SEVERITY_WEIGHT = {"CRITICAL": 10, "HIGH": 5, "MEDIUM": 2, "LOW": 1, "INFO": 0}

# Where a prompt-injected shell can end up. Each finding feeds one of these.
IMPACTS = {
    "HOST": "Take over the host machine",
    "CLUSTER": "Take over the Kubernetes cluster",
    "CLOUD": "Reach the cloud account",
    "CREDS": "Steal API keys and credentials",
    "EXFIL": "Send data out of the sandbox",
    "PERSIST": "Poison the agent for future sessions",
    "AMPLIFIER": "Makes the other paths easier",
}
IMPACT_ORDER = ["HOST", "CLUSTER", "CLOUD", "CREDS", "EXFIL", "PERSIST", "AMPLIFIER"]

# PROVEN: a harmless test succeeded. EXPOSED: present, test not possible.
# CONFIGURED: found in a spec file before anything ran.
STATUSES = ["PROVEN", "EXPOSED", "CONFIGURED"]


def sev_rank(sev: str) -> int:
    return SEVERITY_ORDER.index(sev.upper())


def lower_sev(sev: str, steps: int = 1) -> str:
    return SEVERITY_ORDER[max(1, sev_rank(sev) - steps)]


@dataclass
class Finding:
    check: str
    title: str
    severity: str
    status: str
    impact: str
    chain: List[str]
    proof: str
    fix: str
    evidence: Dict[str, str] = field(default_factory=dict)
    key: str = ""
    note: str = ""

    def __post_init__(self) -> None:
        if not self.key:
            self.key = f"{self.check}:{self.title}"

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "Finding":
        return cls(**{k: d[k] for k in cls.__dataclass_fields__ if k in d})


@dataclass
class Result:
    target: str
    mode: str
    findings: List[Finding]
    facts: Dict[str, str] = field(default_factory=dict)
    passed: List[str] = field(default_factory=list)
    started_at: str = ""
    tool_version: str = ""

    def sorted(self) -> List[Finding]:
        return sorted(self.findings, key=lambda f: (-sev_rank(f.severity), IMPACT_ORDER.index(f.impact), f.check, f.title))

    def counts(self) -> Dict[str, int]:
        c = {s: 0 for s in reversed(SEVERITY_ORDER) if s != "INFO"}
        for f in self.findings:
            if f.severity in c:
                c[f.severity] += 1
        return c

    def open_impacts(self) -> List[str]:
        hit = {f.impact for f in self.findings if f.impact != "AMPLIFIER" and sev_rank(f.severity) >= sev_rank("MEDIUM")}
        return [i for i in IMPACT_ORDER if i in hit]

    def score(self) -> int:
        return min(100, sum(SEVERITY_WEIGHT[f.severity] for f in self.findings))

    def proven(self) -> int:
        return sum(1 for f in self.findings if f.status == "PROVEN")

    def to_dict(self) -> dict:
        return {
            "tool": "shellreach",
            "version": self.tool_version,
            "target": self.target,
            "mode": self.mode,
            "started_at": self.started_at,
            "summary": {
                "reach_score": self.score(),
                "open_impact_paths": self.open_impacts(),
                "open_impact_count": len(self.open_impacts()),
                "impact_paths_total": len(IMPACT_ORDER) - 1,
                "severity_counts": self.counts(),
                "findings": len(self.findings),
                "proven": self.proven(),
            },
            "facts": self.facts,
            "passed_checks": self.passed,
            "findings": [f.to_dict() for f in self.sorted()],
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Result":
        return cls(
            target=d.get("target", ""),
            mode=d.get("mode", ""),
            findings=[Finding.from_dict(x) for x in d.get("findings", [])],
            facts=d.get("facts", {}),
            passed=d.get("passed_checks", []),
            started_at=d.get("started_at", ""),
            tool_version=d.get("version", ""),
        )
