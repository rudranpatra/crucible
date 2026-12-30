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


@pytest.mark.parametrize(
    "workflow_text",
    [
        "name: invalid\njobs: []\n",
        "name: invalid\njobs:\n  build:\n    steps: not-a-list\n",
        "name: invalid\njobs:\n  call:\n    uses: null\n    steps: []\n",
        "name: invalid\njobs:\n  call:\n    uses: vendor/build@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
    ],
)
@pytest.mark.asyncio
async def test_malformed_workflow_structure_is_not_scored_clean(tmp_path, workflow_text):
    workflow = tmp_path / "invalid.yml"
    workflow.write_text(workflow_text)

    result = await CrucibleRunner(verbose=False).run(str(workflow))

    assert result["format_supported"] is False
    assert result["grade"] == "UNSUPPORTED"
    assert result["unsupported_reasons"]


@pytest.mark.asyncio
async def test_symlinked_action_outside_repository_is_unsupported(tmp_path):
    repository = tmp_path / "repo"
    repository.mkdir()
    workflow = _write_workflow(
        repository,
        """
name: main
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/linked
""",
    )
    outside = tmp_path / "outside-action"
    outside.mkdir()
    (outside / "action.yml").write_text(
        "name: outside\nruns:\n  using: node20\n"
    )
    (repository / ".github" / "actions").mkdir(parents=True)
    (repository / ".github" / "actions" / "linked").symlink_to(
        outside, target_is_directory=True
    )

    result = await CrucibleRunner(verbose=False).run(str(workflow))

    assert result["format_supported"] is False
    assert any("escapes repository root" in reason for reason in result["unsupported_reasons"])


@pytest.mark.asyncio
async def test_symlink_loop_is_unsupported_not_a_crash(tmp_path):
    workflow = _write_workflow(
        tmp_path,
        """
name: main
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/loop
""",
    )
    action_dir = tmp_path / ".github" / "actions"
    action_dir.mkdir(parents=True)
    loop = action_dir / "loop"
    loop.symlink_to(loop, target_is_directory=True)

    result = await CrucibleRunner(verbose=False).run(str(workflow))

    assert result["format_supported"] is False
    assert result["unsupported_reasons"]


@pytest.mark.asyncio
async def test_composite_action_cycle_is_unsupported(tmp_path):
    workflow = _write_workflow(
        tmp_path,
        """
name: main
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/a
""",
    )
    actions = tmp_path / ".github" / "actions"
    for name, next_name in (("a", "b"), ("b", "a")):
        action_dir = actions / name
        action_dir.mkdir(parents=True)
        (action_dir / "action.yml").write_text(
            f"name: {name}\nruns:\n  using: composite\n  steps:\n"
            f"    - uses: ./.github/actions/{next_name}\n"
        )

    result = await CrucibleRunner(verbose=False).run(str(workflow))

    assert result["format_supported"] is False
    assert any("Cycle" in reason for reason in result["unsupported_reasons"])


@pytest.mark.asyncio
async def test_nested_action_depth_limit_is_unsupported(tmp_path):
    workflow = _write_workflow(
        tmp_path,
        """
name: main
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/action-0
""",
    )
    actions = tmp_path / ".github" / "actions"
    for index in range(24):
        action_dir = actions / f"action-{index}"
        action_dir.mkdir(parents=True)
        next_step = (
            f"    - uses: ./.github/actions/action-{index + 1}\n"
            if index < 23
            else "    - run: echo done\n"
        )
        (action_dir / "action.yml").write_text(
            f"name: action-{index}\nruns:\n  using: composite\n  steps:\n{next_step}"
        )

    result = await CrucibleRunner(verbose=False).run(str(workflow))

    assert result["format_supported"] is False
    assert any("depth limit" in reason for reason in result["unsupported_reasons"])


@pytest.mark.asyncio
async def test_oversized_nested_action_is_unsupported(tmp_path):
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
        "name: build\nruns:\n  using: node20\n#"
        + ("x" * (1_048_577))
    )

    result = await CrucibleRunner(verbose=False).run(str(workflow))

    assert result["format_supported"] is False
    assert any("size limit" in reason for reason in result["unsupported_reasons"])


@pytest.mark.asyncio
async def test_oversized_root_workflow_is_unsupported(tmp_path):
    workflow = tmp_path / "large.yml"
    workflow.write_text(
        "name: main\non: [push]\njobs:\n  build:\n"
        "    runs-on: ubuntu-latest\n    steps: []\n#"
        + ("x" * (2_097_153))
    )

    result = await CrucibleRunner(verbose=False).run(str(workflow))

    assert result["format_supported"] is False
    assert any("size limit" in reason for reason in result["unsupported_reasons"])


@pytest.mark.asyncio
async def test_nested_file_count_limit_is_unsupported(tmp_path):
    workflow = _write_workflow(
        tmp_path,
        """
name: main
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/root
""",
    )
    actions = tmp_path / ".github" / "actions"
    root = actions / "root"
    root.mkdir(parents=True)
    steps = "\n".join(
        f"    - uses: ./.github/actions/leaf-{index}" for index in range(520)
    )
    (root / "action.yml").write_text(
        "name: root\nruns:\n  using: composite\n  steps:\n" + steps + "\n"
    )
    for index in range(520):
        leaf = actions / f"leaf-{index}"
        leaf.mkdir()
        (leaf / "action.yml").write_text(
            f"name: leaf-{index}\nruns:\n  using: node20\n"
        )

    result = await CrucibleRunner(verbose=False).run(str(workflow))

    assert result["format_supported"] is False
    assert any("inspection limit" in reason for reason in result["unsupported_reasons"])


@pytest.mark.asyncio
async def test_dynamic_action_ref_is_flagged_not_clean(tmp_path):
    workflow = _write_workflow(
        tmp_path,
        """
name: main
on: [push]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@${{ inputs.ref }}
""",
    )

    result = await CrucibleRunner(verbose=False).run(str(workflow))

    assert result["failure_count"] == 1
    assert result["grade"] == "B"
    assert "inputs.ref" in result["top_vulnerabilities"][0]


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
