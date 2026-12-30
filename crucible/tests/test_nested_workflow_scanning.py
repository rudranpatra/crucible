"""Nested local GitHub Actions references must not disappear from static scan."""

import pytest

from crucible.integrations.github_actions.parser import GitHubActionsParser
from crucible.runner import CrucibleRunner


def _write_workflow(root, text):
    path = root / ".github" / "workflows" / "main.yml"
    path.parent.mkdir(parents=True)
    path.write_text(text)
    return path


@pytest.mark.asyncio
async def test_composite_action_unpinned_reference_is_scanned(tmp_path):
    workflow = _write_workflow(
        tmp_path,
        """
name: main
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/build
""",
    )
    action_dir = tmp_path / ".github" / "actions" / "build"
    action_dir.mkdir(parents=True)
    (action_dir / "action.yml").write_text(
        """
name: build
runs:
  using: composite
  steps:
    - name: checkout
      uses: actions/checkout@v4
"""
    )

    result = await CrucibleRunner(verbose=False).run(str(workflow))

    assert result["failure_count"] == 1
    assert "actions/checkout" in result["top_vulnerabilities"][0]


@pytest.mark.asyncio
async def test_reusable_workflow_and_nested_composite_are_scanned(tmp_path):
    workflow = _write_workflow(
        tmp_path,
        """
name: main
on: [push]
jobs:
  call:
    uses: ./.github/workflows/reusable.yml
""",
    )
    (tmp_path / ".github" / "workflows" / "reusable.yml").write_text(
        """
name: reusable
on:
  workflow_call:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/deep
"""
    )
    action_dir = tmp_path / ".github" / "actions" / "deep"
    action_dir.mkdir(parents=True)
    (action_dir / "action.yaml").write_text(
        """
name: deep
runs:
  using: composite
  steps:
    - name: cache
      uses: actions/cache@v3
"""
    )

    result = await CrucibleRunner(verbose=False).run(str(workflow))

    assert result["failure_count"] == 1
    assert "actions/cache" in result["top_vulnerabilities"][0]


@pytest.mark.asyncio
async def test_local_action_paths_resolve_from_git_repository_root(tmp_path):
    (tmp_path / ".git").mkdir()
    workflow = tmp_path / "automation" / "ci.yml"
    workflow.parent.mkdir()
    workflow.write_text(
        """
name: main
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/build
"""
    )
    action_dir = tmp_path / ".github" / "actions" / "build"
    action_dir.mkdir(parents=True)
    (action_dir / "action.yml").write_text(
        """
name: build
runs:
  using: composite
  steps:
    - name: checkout
      uses: actions/checkout@v4
"""
    )

    result = await CrucibleRunner(verbose=False).run(str(workflow))

    assert result["failure_count"] == 1
    assert "actions/checkout" in result["top_vulnerabilities"][0]


@pytest.mark.asyncio
async def test_uninspectable_local_action_is_not_scored_clean(tmp_path):
    workflow = _write_workflow(
        tmp_path,
        """
name: main
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/missing
""",
    )

    result = await CrucibleRunner(verbose=False).run(str(workflow))

    assert result["format_supported"] is False
    assert result["grade"] == "UNSUPPORTED"
    assert result["unsupported_reasons"]


def test_job_level_external_reusable_workflow_reference_is_scanned():
    target = GitHubActionsParser().parse(
        {
            "jobs": {
                "call": {
                    "uses": "vendor/build/.github/workflows/reusable.yml@main",
                    "steps": [],
                }
            }
        }
    )

    from crucible.attacks.basic_strategies import BasicSupplyChainAgent

    findings = BasicSupplyChainAgent().check(target)
    assert len(findings) == 1
    assert findings[0].failure_triggered is True
    assert findings[0].mutation_applied["uses"].endswith("@main")


@pytest.mark.asyncio
async def test_pinned_action_inside_composite_is_not_flagged(tmp_path):
    workflow = _write_workflow(
        tmp_path,
        """
name: main
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/build
""",
    )
    action_dir = tmp_path / ".github" / "actions" / "build"
    action_dir.mkdir(parents=True)
    (action_dir / "action.yml").write_text(
        """
name: build
runs:
  using: composite
  steps:
    - name: checkout
      uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
"""
    )

    result = await CrucibleRunner(verbose=False).run(str(workflow))

    assert result["failure_count"] == 0
    assert result["grade"] == "A"


@pytest.mark.asyncio
async def test_malformed_nested_uses_value_is_not_scored_clean(tmp_path):
    workflow = _write_workflow(
        tmp_path,
        """
name: main
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/build
""",
    )
    action_dir = tmp_path / ".github" / "actions" / "build"
    action_dir.mkdir(parents=True)
    (action_dir / "action.yml").write_text(
        """
name: build
runs:
  using: composite
  steps:
    - name: malformed
      uses: [not, a, string]
"""
    )

    result = await CrucibleRunner(verbose=False).run(str(workflow))

    assert result["format_supported"] is False
    assert result["grade"] == "UNSUPPORTED"


@pytest.mark.asyncio
async def test_local_action_reference_cannot_escape_repository_root(tmp_path):
    workflow = _write_workflow(
        tmp_path,
        """
name: main
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: ./../outside-action
""",
    )

    result = await CrucibleRunner(verbose=False).run(str(workflow))

    assert result["format_supported"] is False
    assert any("escapes repository root" in reason for reason in result["unsupported_reasons"])


@pytest.mark.asyncio
async def test_remote_reusable_workflow_content_is_not_reported_clean(tmp_path):
    workflow = _write_workflow(
        tmp_path,
        """
name: main
on: [push]
jobs:
  call:
    uses: vendor/build/.github/workflows/reusable.yml@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
""",
    )

    result = await CrucibleRunner(verbose=False).run(str(workflow))

    assert result["format_supported"] is False
    assert result["grade"] == "UNSUPPORTED"
    assert any("remote reusable workflow" in reason for reason in result["unsupported_reasons"])


def test_in_memory_workflow_with_local_reference_is_unsupported():
    from crucible.attacks.basic_strategies import BasicSupplyChainAgent

    target = GitHubActionsParser().parse(
        {
            "jobs": {
                "build": {
                    "steps": [{"name": "local", "uses": "./.github/actions/build"}]
                }
            }
        }
    )

    findings = BasicSupplyChainAgent().check(target)

    assert len(findings) == 1
    assert findings[0].unsupported is True
