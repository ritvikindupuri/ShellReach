import importlib.util
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TPL = os.path.join(ROOT, "grokbot-template")


def _build():
    spec = importlib.util.spec_from_file_location("bt", os.path.join(TPL, "build_template.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.build()


def test_packed_template_matches_sources():
    with open(os.path.join(TPL, "shellreach-template.json")) as fh:
        packed = json.load(fh)
    assert packed == _build(), "run python3 grokbot-template/build_template.py"


def test_template_shape_and_skill_frontmatter():
    t = _build()
    names = [s["name"] for s in t["skills"]]
    assert t["gettingStarted"] in names
    for s in t["skills"]:
        assert s["markdown"].startswith("---\nname: " + s["name"] + "\n")
    assert len(t["routines"]) == 2 and all(r["prompt"] and r["trigger"] for r in t["routines"])
    blob = json.dumps(t)
    for bad in ("sk-proj-", "AKIA", "BEGIN PRIVATE"):
        assert bad not in blob
