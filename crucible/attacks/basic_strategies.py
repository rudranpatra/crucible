"""Basic OSS/local attack: static supply-chain check.

Independently authored — not derived from the proprietary Cloud attack
strategies. This is a static check only (no subprocess execution, no
network chaos, no dependency resolution) — those live in Cloud. It flags
GitHub Actions steps that reference a third-party action by a mutable tag
or branch instead of a pinned commit SHA.
"""
import re
from typing import Any, Dict, List, Optional

from crucible.agents.base_agent import AttackResult, BaseLocalAgent

_FULL_SHA_RE = re.compile(r"^[0-9a-f]{40}$")

# Formats whose parsers put jobs/steps in a shape this check doesn't
# understand at all (GitLab CI has no "uses" concept; Playwright tests
# aren't CI jobs). Identified by the marker fields those parsers set on
# their target dict — see crucible/integrations/gitlab/parser.py:88
# ('type': 'gitlab_ci') and crucible/integrations/playwright/parser.py:225
# ('source_type': 'playwright'). GitHub Actions targets (real or the
# --demo-mode fixture) set neither.
_UNSUPPORTED_TARGET_TYPES = {"gitlab_ci"}
_UNSUPPORTED_SOURCE_TYPES = {"playwright"}


class BasicSupplyChainAgent(BaseLocalAgent):
    attack_type = "supply_chain_basic"
    description = "Static check: third-party GitHub Actions not pinned to a commit SHA"

    def check(self, target: Dict[str, Any]) -> List[AttackResult]:
        if (
            target.get("type") in _UNSUPPORTED_TARGET_TYPES
            or target.get("source_type") in _UNSUPPORTED_SOURCE_TYPES
        ):
            # ponytail: this check only ever looks at job.steps[].uses (a
            # GitHub-Actions-only concept), so on these formats it has
            # nothing to analyze. Say so explicitly instead of silently
            # returning zero findings, which the scorer would otherwise read
            # as a clean 100/A. Add a real GitLab/Playwright-shaped check
            # here when this agent needs to score those formats for real.
            return [AttackResult(
                success=False,
                failure_triggered=False,
                failure_description=(
                    f"target format {target.get('type') or target.get('source_type')!r} "
                    "is not supported by local static analysis: this check only "
                    "understands GitHub Actions job.steps[].uses references"
                ),
                attack_type=self.attack_type,
                unsupported=True,
            )]

        findings: List[AttackResult] = []
        for job in target.get("jobs", []):
            job_uses = job.get("uses", "")
            if job_uses:
                finding = self._unpinned_finding(job_uses, job.get("name", "job"))
                if finding:
                    findings.append(finding)
            for step in job.get("steps", []):
                uses = step.get("uses", "")
                finding = self._unpinned_finding(uses, step.get("name", ""))
                if finding:
                    findings.append(finding)
        for reference in target.get("nested_action_references", []):
            if not isinstance(reference, dict):
                continue
            finding = self._unpinned_finding(
                reference.get("uses", ""),
                reference.get("step", reference.get("source_file", "nested action")),
            )
            if finding:
                findings.append(finding)
        incomplete = target.get("analysis_incomplete", [])
        if incomplete:
            findings.append(AttackResult(
                success=False,
                failure_triggered=False,
                failure_description=(
                    "GitHub Actions analysis incomplete: " + "; ".join(map(str, incomplete))
                ),
                attack_type=self.attack_type,
                unsupported=True,
            ))
        return findings

    def _unpinned_finding(self, uses: Any, step_name: str) -> Optional[AttackResult]:
        if not isinstance(uses, str) or not uses or uses.startswith("./"):
            return None
        action, _, ref = uses.partition("@")
        if ref and _FULL_SHA_RE.match(ref):
            return None
        return AttackResult(
            success=True,
            failure_triggered=True,
            failure_description=(
                f"{action} is referenced by '{ref or '(no ref)'}', not a pinned "
                "commit SHA — a compromised or retagged upstream action runs "
                "in your pipeline unnoticed."
            ),
            affected_steps=[step_name],
            attack_type=self.attack_type,
            mutation_applied={"uses": uses},
        )
