"""The QRA-Bench threat model example imports cleanly through the Threat Dragon importer.

The file is generated from vetokernel-enterprise's adversarial manifest
(assurance-compiler/tests/historical_renewal/scenarios/). It describes attacks
on a signature-renewal verifier, not on a CI/CD pipeline; it is an example of
the flat importer shape and of feeding migration scenarios into Crucible.
Replaying them needs the verifier from that repository, which this package
does not depend on.
"""

from pathlib import Path

from crucible.threats.importer import ThreatDragonImporter

MODEL = Path(__file__).resolve().parent.parent / "examples" / "qra-threat-model.json"


def test_qra_model_imports_all_open_threats():
    threats = ThreatDragonImporter().import_file(str(MODEL))
    assert len(threats) == 16
    assert len({t.id for t in threats}) == 16


def test_qra_model_maps_fields_and_severity():
    threats = {t.id: t for t in ThreatDragonImporter().import_file(str(MODEL))}
    downgrade = threats["qra_downgraded"]
    assert downgrade.severity == "high"
    assert downgrade.technique == "algorithm_downgrade_protection"
    assert "RENEWAL_ALG_POLICY_VIOLATION" in downgrade.source["mitigation"]
    assert threats["qra_missing_anchor"].severity == "medium"
    assert {t.severity for t in threats.values()} <= {"high", "medium"}


def test_qra_model_has_no_control_scenarios():
    ids = {t.id for t in ThreatDragonImporter().import_file(str(MODEL))}
    assert "qra_valid_dual_signed" not in ids
    assert "adv_control_independent_anchor" not in ids
