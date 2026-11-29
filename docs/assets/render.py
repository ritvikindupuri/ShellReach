"""Render the ShellReach architecture diagram (docs/assets/architecture-v2.png).

Requires cairosvg. Docker, Kubernetes and GitHub icons: Simple Icons (CC0).
The header logo is docs/assets/logo.png (the orange hexagon); this script does not overwrite it."""

import os
import re

import cairosvg

from diagram_kit import CARD_H, CARD_W, FONT, arrow, band, card, defs, legend, pill

HERE = os.path.dirname(os.path.abspath(__file__))
ICONS = os.path.join(HERE, "icons")
BRAND = {"docker": "#2496ED", "kubernetes": "#326CE5", "github": "#181717"}

GENERIC = {
    "chat": '<path d="M4 5h16v10H9l-5 4z" fill="none" stroke="#1E3A8A" stroke-width="1.8" stroke-linejoin="round"/>'
            '<path d="M8 9h8M8 12h5" stroke="#F97316" stroke-width="1.6" stroke-linecap="round"/>',
    "clock": '<circle cx="12" cy="12" r="9" fill="none" stroke="#1E3A8A" stroke-width="1.8"/>'
             '<path d="M12 7v5l3.5 2.5" fill="none" stroke="#F97316" stroke-width="1.8" stroke-linecap="round"/>',
    "box": '<path d="M12 2l9 5v10l-9 5-9-5V7z" fill="none" stroke="#1E3A8A" stroke-width="1.7" stroke-linejoin="round"/>'
           '<path d="M3 7l9 5 9-5M12 12v10" fill="none" stroke="#1E3A8A" stroke-width="1.7"/>'
           '<circle cx="18.5" cy="5.5" r="3" fill="#16A34A"/>',
    "bot": '<rect x="4" y="7" width="16" height="12" rx="3" fill="none" stroke="#1E3A8A" stroke-width="1.8"/>'
           '<circle cx="9" cy="13" r="1.6" fill="#F97316"/><circle cx="15" cy="13" r="1.6" fill="#F97316"/>'
           '<path d="M12 7V4M10 4h4M2 12v3M22 12v3" stroke="#1E3A8A" stroke-width="1.8" stroke-linecap="round"/>',
    "db": '<ellipse cx="12" cy="6" rx="7" ry="3" fill="none" stroke="#475569" stroke-width="1.7"/>'
          '<path d="M5 6v12c0 1.7 3.1 3 7 3s7-1.3 7-3V6M5 12c0 1.7 3.1 3 7 3s7-1.3 7-3" fill="none" stroke="#475569" stroke-width="1.7"/>',
    "term": '<rect x="2.5" y="4" width="19" height="16" rx="2.5" fill="none" stroke="#1E3A8A" stroke-width="1.8"/>'
            '<path d="M6 9l3.5 3L6 15M11.5 15h5" fill="none" stroke="#F97316" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>',
    "file": '<path d="M6 2h8l4 4v16H6z" fill="none" stroke="#475569" stroke-width="1.6" stroke-linejoin="round"/>'
            '<path d="M14 2v4h4" fill="none" stroke="#475569" stroke-width="1.6"/>'
            '<path d="M9 11h6M9 14h6M9 17h4" stroke="#2496ED" stroke-width="1.6" stroke-linecap="round"/>',
    "prove": '<circle cx="12" cy="12" r="9" fill="none" stroke="#DC2626" stroke-width="1.8"/>'
             '<circle cx="12" cy="12" r="5" fill="none" stroke="#DC2626" stroke-width="1.8"/>'
             '<circle cx="12" cy="12" r="1.6" fill="#DC2626"/>',
    "report": '<rect x="4" y="3" width="16" height="18" rx="2" fill="none" stroke="#475569" stroke-width="1.6"/>'
              '<path d="M8 15v2M12 11v6M16 8v9" stroke="#F97316" stroke-width="2" stroke-linecap="round"/>',
    "diff": '<path d="M6 4v16M18 4v16" stroke="#475569" stroke-width="1.6"/>'
            '<path d="M3 8h6M15 8h6M18 5v6" stroke="#16A34A" stroke-width="1.8" stroke-linecap="round"/>'
            '<path d="M3 16h6" stroke="#DC2626" stroke-width="1.8" stroke-linecap="round"/>',
    "alert": '<path d="M12 3l10 18H2z" fill="none" stroke="#DC2626" stroke-width="1.8" stroke-linejoin="round"/>'
             '<path d="M12 10v5" stroke="#DC2626" stroke-width="2" stroke-linecap="round"/><circle cx="12" cy="18" r="1.2" fill="#DC2626"/>',
}


def brand_icon(name: str) -> str:
    raw = open(os.path.join(ICONS, f"{name}.svg")).read()
    d = re.search(r'<path d="([^"]+)"', raw).group(1)
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="{d}" fill="{BRAND[name]}"/></svg>'


def gi(name: str) -> str:
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">{GENERIC[name]}</svg>'


def bot_icon() -> str:
    """The orange hexagon logo, as an SVG image wrapper for the card renderer."""
    import base64
    raw = open(os.path.join(HERE, "logo.png"), "rb").read()
    b64 = base64.b64encode(raw).decode()
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">'
        f'<image href="data:image/png;base64,{b64}" width="512" height="512"/>'
        "</svg>"
    )


W, H = 1990, 1110
RED = "#DC2626"
ACCENTS = {"flow": "#94A3B8", "live": RED}
P = {
    "chat": (170, 280), "sched": (170, 500), "image": (170, 720),
    "bot": (520, 500), "base": (520, 760),
    "cli": (890, 500), "spec": (890, 760),
    "probe": (1260, 500), "target": (1260, 260),
    "report": (1760, 220), "diff": (1760, 420), "gate": (1760, 620), "alert": (1760, 820),
}
HW, HH = CARD_W / 2, CARD_H / 2
L = lambda n: (P[n][0] - HW, P[n][1])
R = lambda n: (P[n][0] + HW, P[n][1])
T = lambda n: (P[n][0], P[n][1] - HH)
B = lambda n: (P[n][0], P[n][1] + HH)


def diagram() -> str:
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
             defs(ACCENTS), f'<rect width="{W}" height="{H}" fill="#FFFFFF"/>']
    top, bh = 40, 920
    for x, w, title in [(50, 240, "TRIGGERS"), (370, 300, "GROK BOT"), (740, 300, "SHELLREACH ENGINE"),
                        (1110, 300, "AGENT SANDBOX"), (1500, 450, "REPORT AND ALERT")]:
        parts.append(band(x, top, w, bh, title))
    labels = []
    bus = 410
    for n, lab in [("chat", "ask"), ("sched", "daily"), ("image", "watch")]:
        x1, y1 = R(n)
        parts.append(arrow([(x1, y1), (bus, y1), (bus, P["bot"][1]), (L("bot")[0] - 2, P["bot"][1])]))
        labels.append(pill((x1 + bus) / 2, y1, lab))
    parts.append(arrow([R("bot"), (L("cli")[0] - 2, P["cli"][1])]))
    labels.append(pill((R("bot")[0] + L("cli")[0]) / 2, P["bot"][1], "scan"))
    parts.append(arrow([T("base"), (P["bot"][0], B("bot")[1] + 2)]))
    labels.append(pill(P["bot"][0], (T("base")[1] + B("bot")[1]) / 2, "last accepted"))
    jx = 705
    parts.append(arrow([(R("bot")[0], P["bot"][1] + 45), (jx, P["bot"][1] + 45), (jx, P["spec"][1]), (L("spec")[0] - 2, P["spec"][1])]))
    labels.append(pill(jx, (P["bot"][1] + 45 + P["spec"][1]) / 2, "spec files"))
    parts.append(arrow([R("cli"), (L("probe")[0] - 2, P["probe"][1])], accent="live", color=RED, dashed=True))
    labels.append(pill((R("cli")[0] + L("probe")[0]) / 2, P["probe"][1], "exec probe", color=RED, border="#FCA5A5"))
    parts.append(arrow([T("probe"), (P["target"][0], B("target")[1] + 2)], accent="live", color=RED, dashed=True))
    labels.append(pill(P["probe"][0], (T("probe")[1] + B("target")[1]) / 2, "harmless tests", color=RED, border="#FCA5A5"))
    out_bus = 1590
    px, py = R("probe")
    parts.append(arrow([(px, py), (out_bus, py), (out_bus, P["report"][1]), (L("report")[0] - 2, P["report"][1])]))
    labels.append(pill((px + out_bus) / 2, py, "findings"))
    sx, sy = R("spec")
    parts.append(arrow([(sx, sy), (out_bus, sy), (out_bus, P["report"][1])]))
    labels.append(pill(P["probe"][0], sy, "CONFIGURED findings"))
    parts.append(f'<path d="M{out_bus} {P['report'][1] + 14} L{out_bus} {P['alert'][1]}" stroke="#94A3B8" stroke-width="2.4" fill="none"/>')
    for n in ("diff", "gate", "alert"):
        parts.append(arrow([(out_bus, P[n][1]), (L(n)[0] - 2, P[n][1])]))
    for n, lab in (("diff", "vs baseline"), ("gate", "--fail-on"), ("alert", "new or worse")):
        labels.append(pill((out_bus + L(n)[0]) / 2 + 6, P[n][1] - 24, lab))
    cards = [
        ("chat", gi("chat"), "Owner chat", "audit this agent", {}),
        ("sched", gi("clock"), "Schedule", "daily re-check", {}),
        ("image", gi("box"), "New image", "or pod spec", {}),
        ("bot", bot_icon(), "ShellReach bot", "audit skill", {}),
        ("base", gi("db"), "Baseline", "per target", {}),
        ("cli", gi("term"), "shellreach CLI", "scan, spec, diff", {}),
        ("spec", gi("file"), "Spec checker", "compose, K8s YAML", {}),
        ("probe", gi("prove"), "Probe", "POSIX sh, 12 checks", {"border": RED, "dashed": True}),
        ("target", brand_icon("docker"), "Agent container", "or pod", {"border": RED, "dashed": True,
                                                                          "badge_svg": brand_icon("kubernetes")}),
        ("report", gi("report"), "Report", "JSON, Markdown, text", {}),
        ("diff", gi("diff"), "Diff", "new, worse, resolved", {}),
        ("gate", brand_icon("github"), "CI gate", "exit 2 on threshold", {}),
        ("alert", gi("alert"), "Plain-English alert", "chains and fixes", {}),
    ]
    for n, icon, title, sub, kw in cards:
        parts.append(card(*P[n], icon, title, sub, **kw))
    parts.extend(labels)
    leg, end = legend(0, 0, [
        ("line", ("#94A3B8", False, "flow"), "data flow"),
        ("line", (RED, True, "live"), "runs inside the sandbox"),
        ("card", (RED, True), "live target"),
        ("icon", gi("term"), "ShellReach component"),
        ("icon", brand_icon("docker"), "external product"),
    ])
    parts.append(f'<g transform="translate({(W - end + 44) / 2} 1010)">{leg}</g>')
    parts.append(f'<text x="{W / 2}" y="{H - 22}" text-anchor="middle" font-family="{FONT}" font-size="13" '
                 f'fill="#94A3B8">Docker, Kubernetes and GitHub icons: Simple Icons (CC0).</text>')
    parts.append("</svg>")
    return "\n".join(parts)


if __name__ == "__main__":
    svg = diagram()
    open(os.path.join(HERE, "architecture-v2.svg"), "w").write(svg)
    cairosvg.svg2png(bytestring=svg.encode(), write_to=os.path.join(HERE, "architecture-v2.png"), output_width=W * 2, output_height=H * 2)
    print("rendered")
