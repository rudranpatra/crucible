import json
import sys

import pytest

from crucible.cli.crucible import main
from crucible import __version__


def test_cli_version_reports_installed_package(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["crucible", "--version"])

    with pytest.raises(SystemExit) as exc:
        main()

    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == f"crucible {__version__}"


def test_attack_unsupported_input_exits_nonzero_and_keeps_json(monkeypatch, capsys, tmp_path):
    workflow = tmp_path / "invalid.yml"
    workflow.write_text("jobs: []\n")
    monkeypatch.setattr(
        sys, "argv", ["crucible", "attack", "--target", str(workflow), "--json"]
    )

    with pytest.raises(SystemExit) as exc:
        main()

    captured = capsys.readouterr()
    result = json.loads(captured.out)
    assert exc.value.code == 2
    assert result["grade"] == "UNSUPPORTED"
    assert result["format_supported"] is False


def test_audit_unsupported_input_exits_nonzero(monkeypatch, capsys, tmp_path):
    workflow = tmp_path / "invalid.yml"
    workflow.write_text("jobs: []\n")
    monkeypatch.setattr(
        sys, "argv", ["crucible", "audit", str(workflow)]
    )

    with pytest.raises(SystemExit) as exc:
        main()

    assert exc.value.code == 2
    assert "UNSUPPORTED" in capsys.readouterr().out
