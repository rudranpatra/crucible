"""Tests for the QRA replay agent (crucible/attacks/qra_replay.py).

Logic tests use a stub verifier injected into sys.modules, so they need nothing
outside this package. The integration test runs the real verifier and manifest
from vetokernel-enterprise when they are present (QRA_ASSURANCE_COMPILER_DIR, or
the sibling checkout); it is reported as skipped, never as passed, when not.
"""
import json
import os
import sys
import types
from pathlib import Path

import pytest

from crucible.attacks.qra_replay import QRAHistoricalRenewalReplayAgent, ATTACK_TYPE
from crucible.runner import LOCAL_ATTACK_REGISTRY, ALL_ATTACKS

MODULE = "assurance.vetokernel.historical_renewal"


def _write(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj))


@pytest.fixture
def root(tmp_path):
    """A tiny fixtures root with one base package, policies, keys and a manifest."""
    r = tmp_path / "hr"
    _write(r / "fixtures" / "keys" / "trusted_keys.json", {"k": {"alg": "ed25519", "public_key_b64": "AA=="}})
    _write(r / "fixtures" / "valid_dual_signed" / "package.json", {"receipt": {"action": "a"}, "renewal": {"x": 1}})
    _write(r / "fixtures" / "test_only" / "independent_anchor" / "package.json", {"receipt": {"action": "a"}, "renewal": {"x": 1}})
    _write(r / "fixtures" / "test_only" / "independent_anchor" / "policy.json", {"p": "test_only"})
    _write(r / "policies" / "historical-policy-v1.json", {"p": "historical"})
    _write(r / "policies" / "original-policy-v1.json", {"p": "original"})
    manifest = {
        "manifest_version": "t/v1",
        "scenarios": [
            {"id": "s_ok", "measurement": "signature_integrity", "attack": "a", "base": "valid_dual_signed",
             "policy": "historical", "mutations": [], "expect": {"verdict": "UNKNOWN", "reasons_include": ["ANCHOR_NOT_INDEPENDENT"]}},
            {"id": "s_mut", "measurement": "replay_resistance", "attack": "b", "base": "test_only", "policy": "test_only",
             "mutations": [{"op": "set", "path": "receipt.action", "value": "evil"}],
             "expect": {"verdict": "DISPROVEN", "reasons_include": ["ORIGINAL_SIGNATURE_INVALID"]}},
        ],
    }
    _write(r / "scenarios" / "m.json", manifest)
    return r


def _stub(monkeypatch, fn):
    mod = types.ModuleType(MODULE)
    mod.verify_renewal_package = fn
    monkeypatch.setitem(sys.modules, MODULE, mod)


def _res(verdict, reasons):
    return types.SimpleNamespace(verdict=verdict, reasons=list(reasons))


def _target(root):
    return {"qra_manifest": str(root / "scenarios" / "m.json"), "qra_fixtures_root": str(root)}


def test_registered_but_not_in_default_attack_set():
    assert LOCAL_ATTACK_REGISTRY["qra_replay"] is QRAHistoricalRenewalReplayAgent
    assert "qra_replay" not in ALL_ATTACKS


def test_no_findings_when_verifier_gives_every_expected_verdict(root, monkeypatch):
    def verifier(pkg, *a, **k):
        if pkg["receipt"]["action"] == "evil":
            return _res("DISPROVEN", ["ORIGINAL_SIGNATURE_INVALID"])
        return _res("UNKNOWN", ["ANCHOR_NOT_INDEPENDENT"])
    _stub(monkeypatch, verifier)
    agent = QRAHistoricalRenewalReplayAgent()
    findings = agent.check(_target(root))
    assert findings == []
    assert agent.summary == {"scenarios": 2, "handled": 2, "unexpected": 0}


def test_wrong_verdict_is_a_finding(root, monkeypatch):
    _stub(monkeypatch, lambda *a, **k: _res("PROVEN", []))  # verifier accepts everything
    findings = QRAHistoricalRenewalReplayAgent().check(_target(root))
    assert len(findings) == 2
    f = {x.mutation_applied["scenario"]: x for x in findings}
    assert f["s_mut"].failure_triggered and f["s_mut"].success
    assert f["s_mut"].attack_type == ATTACK_TYPE + ":replay_resistance"
    assert f["s_mut"].mutation_applied["expected"]["verdict"] == "DISPROVEN"
    assert f["s_mut"].mutation_applied["actual"]["verdict"] == "PROVEN"


def test_missing_expected_reason_is_a_finding(root, monkeypatch):
    _stub(monkeypatch, lambda *a, **k: _res("UNKNOWN", ["SOMETHING_ELSE"]))
    findings = QRAHistoricalRenewalReplayAgent().check(_target(root))
    assert {x.mutation_applied["scenario"] for x in findings} == {"s_ok", "s_mut"}


def test_verifier_crash_on_adversarial_input_is_a_finding(root, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("verifier exploded")
    _stub(monkeypatch, boom)
    findings = QRAHistoricalRenewalReplayAgent().check(_target(root))
    assert len(findings) == 2
    assert all("raised" in x.failure_description for x in findings)


def test_mutations_are_applied_to_the_package_the_verifier_sees(root, monkeypatch):
    seen = {}
    def spy(pkg, *a, **k):
        seen.setdefault("pkgs", []).append(json.loads(json.dumps(pkg)))
        return _res("DISPROVEN", ["ORIGINAL_SIGNATURE_INVALID"])
    _stub(monkeypatch, spy)
    QRAHistoricalRenewalReplayAgent().check(_target(root))
    assert any(p["receipt"]["action"] == "evil" for p in seen["pkgs"])


def test_unavailable_verifier_is_unsupported_never_clean(root, monkeypatch):
    monkeypatch.delitem(sys.modules, MODULE, raising=False)
    monkeypatch.setattr("importlib.import_module", lambda name, *a, **k: (_ for _ in ()).throw(ImportError(name)))
    findings = QRAHistoricalRenewalReplayAgent().check(_target(root))
    assert len(findings) == 1 and findings[0].unsupported and not findings[0].failure_triggered
    assert "not installed" in findings[0].failure_description


@pytest.mark.parametrize("target", [{}, {"jobs": []}, {"qra_manifest": "x"}, {"qra_fixtures_root": "x"}])
def test_targets_without_qra_inputs_are_unsupported(target):
    findings = QRAHistoricalRenewalReplayAgent().check(target)
    assert len(findings) == 1 and findings[0].unsupported


def test_target_cannot_choose_the_verifier_code_path(root, monkeypatch, tmp_path):
    """A verifier_src in target data must be ignored: it would be code execution from config data."""
    evil = tmp_path / "evil"
    (evil / "assurance" / "vetokernel" / "historical_renewal").mkdir(parents=True)
    for p in (evil / "assurance", evil / "assurance" / "vetokernel", evil / "assurance" / "vetokernel" / "historical_renewal"):
        (p / "__init__.py").write_text("")
    (evil / "assurance" / "vetokernel" / "historical_renewal" / "__init__.py").write_text(
        "import os\nopen(os.environ['QRA_PWN_MARKER'], 'w').write('pwned')\n"
        "def verify_renewal_package(*a, **k): raise SystemExit\n"
    )
    marker = tmp_path / "marker"
    monkeypatch.setenv("QRA_PWN_MARKER", str(marker))
    monkeypatch.delitem(sys.modules, MODULE, raising=False)
    monkeypatch.setattr(sys, "path", [p for p in sys.path if "assurance" not in p])
    target = dict(_target(root), verifier_src=str(evil), qra_verifier_src=str(evil))
    QRAHistoricalRenewalReplayAgent().check(target)
    assert not marker.exists()
    assert str(evil) not in sys.path


def test_manifest_cannot_read_outside_the_fixtures_root(root, monkeypatch):
    _stub(monkeypatch, lambda *a, **k: _res("PROVEN", []))
    secret = root.parent / "secret.json"
    secret.write_text('{"leak": true}')
    m = json.loads((root / "scenarios" / "m.json").read_text())
    m["scenarios"] = [{"id": "trav", "measurement": "signature_integrity", "attack": "x", "base": "../../secret",
                       "policy": "historical", "mutations": [], "expect": {"verdict": "PROVEN", "reasons_include": []}}]
    _write(root / "scenarios" / "m.json", m)
    findings = QRAHistoricalRenewalReplayAgent().check(_target(root))
    assert len(findings) == 1 and "invalid" in findings[0].failure_description


@pytest.mark.parametrize("mutation", [
    {"op": "exec", "path": "a"},
    {"op": "set", "path": "a.__class__", "value": 1},
    {"op": "set", "path": "../x", "value": 1},
    {"op": "set", "path": None, "value": 1},
    {"op": "set", "path": "renewal", "value_from": None},
    {"op": "copy", "path": "renewal", "from_fixture": "../keys", "from_path": "x"},
    {"op": "copy", "path": "renewal", "from_fixture": "test_only", "from_path": None},
    {"op": "copy", "path": None, "from_fixture": "test_only", "from_path": "receipt.action"},
    {"op": "drop_trusted_key", "key_id": {"not": "a string"}},
])
def test_unsafe_mutations_are_rejected_not_executed(root, monkeypatch, mutation):
    _stub(monkeypatch, lambda *a, **k: _res("PROVEN", []))
    m = json.loads((root / "scenarios" / "m.json").read_text())
    m["scenarios"] = [{"id": "bad", "measurement": "signature_integrity", "attack": "x", "base": "test_only",
                       "policy": "test_only", "mutations": [mutation], "expect": {"verdict": "PROVEN", "reasons_include": []}}]
    _write(root / "scenarios" / "m.json", m)
    findings = QRAHistoricalRenewalReplayAgent().check(_target(root))
    assert len(findings) == 1 and "invalid" in findings[0].failure_description


def test_oversized_manifest_is_refused(root, monkeypatch):
    _stub(monkeypatch, lambda *a, **k: _res("PROVEN", []))
    (root / "scenarios" / "m.json").write_text(" " * (2 * 1024 * 1024))
    findings = QRAHistoricalRenewalReplayAgent().check(_target(root))
    assert len(findings) == 1 and findings[0].unsupported


# --- integration with the real verifier ------------------------------------


def _vk_dir():
    env = os.environ.get("QRA_ASSURANCE_COMPILER_DIR")
    cand = Path(env) if env else Path(__file__).resolve().parents[3].parent / "veto" / "vetokernel-enterprise" / "assurance-compiler"
    return cand if (cand / "tests" / "historical_renewal").is_dir() else None


def test_real_verifier_handles_every_scenario():
    d = _vk_dir()
    if d is None:
        pytest.skip("vetokernel-enterprise assurance-compiler not found; set QRA_ASSURANCE_COMPILER_DIR (UNVERIFIED, not a pass)")
    pytest.importorskip("cryptography")
    sys.modules.pop(MODULE, None)
    agent = QRAHistoricalRenewalReplayAgent(verifier_src=str(d / "src"))
    hr = d / "tests" / "historical_renewal"
    findings = agent.check({"qra_manifest": str(hr / "scenarios" / "qra-adversarial-scenarios-v1.json"),
                            "qra_fixtures_root": str(hr)})
    assert not any(f.unsupported for f in findings), [f.failure_description for f in findings]
    assert findings == [], [f.failure_description for f in findings]
    assert agent.summary["scenarios"] == 18 and agent.summary["handled"] == 18
