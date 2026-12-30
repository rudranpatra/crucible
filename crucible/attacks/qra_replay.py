"""QRA replay agent: replay post-quantum migration scenarios against the verifier.

Independently authored. Unlike BasicSupplyChainAgent this does not analyze a CI
pipeline: it takes a scenario manifest (the vetokernel-enterprise
``qra-adversarial-scenarios-v1.json`` format), applies each scenario's
mutations to a stored evidence package, runs the historical-renewal verifier on
the result and reports a finding when the verifier does NOT return the verdict
the manifest expects (a forged, downgraded or tampered package that was
accepted, mis-classified, or that crashed the verifier).

    crucible attack --attacks qra_replay   # target must carry the inputs below

Target inputs (data only)::

    {"qra_manifest": "<path to manifest json>",
     "qra_fixtures_root": "<path to tests/historical_renewal>"}

Trust boundaries:

* The verifier code location is NOT taken from the target. It comes only from
  the constructor argument or the ``QRA_VERIFIER_SRC`` environment variable of
  the Crucible process. Target data therefore cannot cause code to be imported.
* The manifest is data. Operations are an allowlist (set, copy,
  drop_trusted_key); paths and fixture names are validated and every file read
  is resolved and confined to ``qra_fixtures_root``.
* The optional dependency is not required: if the verifier cannot be imported
  the agent returns an explicit ``unsupported`` result, never a clean score.

The ``assurance-compiler`` package is a separate repository; this module
imports it lazily and only to call ``verify_renewal_package``.
"""
import copy
import importlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from crucible.agents.base_agent import AttackResult, BaseLocalAgent

ATTACK_TYPE = "qra_replay"
_MODULE = "assurance.vetokernel.historical_renewal"
_MAX_MANIFEST_BYTES = 1024 * 1024
_MAX_SCENARIOS = 1000
_PATH_RE = re.compile(r"^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)*$")
_NAME_RE = re.compile(r"^[a-z0-9_]+$")
_POLICIES = {"historical": "policies/historical-policy-v1.json"}
_TEST_ONLY = "fixtures/test_only/independent_anchor"


class _Invalid(Exception):
    pass


def _unsupported(reason: str) -> List[AttackResult]:
    return [AttackResult(
        success=False,
        failure_triggered=False,
        failure_description=reason,
        attack_type=ATTACK_TYPE,
        unsupported=True,
    )]


def _confined(root: Path, *parts: str) -> Path:
    path = root.joinpath(*parts).resolve()
    try:
        path.relative_to(root)
    except ValueError:
        raise _Invalid("path escapes the fixtures root")
    return path


def _load(root: Path, *parts: str) -> Any:
    path = _confined(root, *parts)
    if not path.is_file():
        raise _Invalid("missing fixture file")
    return json.loads(path.read_text(encoding="utf-8"))


def _check_path(dotted: Any) -> List[str]:
    if not isinstance(dotted, str) or not _PATH_RE.match(dotted):
        raise _Invalid("invalid path")
    parts = dotted.split(".")
    if any(p.startswith("__") for p in parts):
        raise _Invalid("invalid path")
    return parts


def _dig(obj: Any, dotted: str) -> Any:
    cur = obj
    for part in _check_path(dotted):
        if not isinstance(cur, dict) or part not in cur:
            raise _Invalid("path not found")
        cur = cur[part]
    return cur


def _set(obj: Any, dotted: str, value: Any) -> None:
    parts = _check_path(dotted)
    cur = obj
    for part in parts[:-1]:
        if not isinstance(cur, dict) or part not in cur:
            raise _Invalid("path not found")
        cur = cur[part]
    if not isinstance(cur, dict):
        raise _Invalid("path not found")
    cur[parts[-1]] = value


class QRAHistoricalRenewalReplayAgent(BaseLocalAgent):
    attack_type = ATTACK_TYPE
    description = "Replay post-quantum migration scenarios against the historical-renewal verifier"

    def __init__(self, verifier_src: Optional[str] = None):
        # Trusted configuration only: never read from the target.
        self._verifier_src = verifier_src or os.environ.get("QRA_VERIFIER_SRC") or None
        self.summary: Dict[str, int] = {"scenarios": 0, "handled": 0, "unexpected": 0}

    # -- verifier loading ------------------------------------------------

    def _verifier(self):
        added = False
        try:
            if self._verifier_src and self._verifier_src not in sys.path:
                sys.path.insert(0, self._verifier_src)
                added = True
            module = importlib.import_module(_MODULE)
            return module.verify_renewal_package
        except Exception:
            return None
        finally:
            if added:
                try:
                    sys.path.remove(self._verifier_src)
                except ValueError:
                    pass

    # -- scenario construction -------------------------------------------

    def _build(self, root: Path, scenario: Dict[str, Any]):
        base = scenario.get("base")
        if not isinstance(base, str) or not _NAME_RE.match(base):
            raise _Invalid("invalid base")
        if base == "test_only":
            package = _load(root, _TEST_ONLY, "package.json")
        else:
            package = _load(root, "fixtures", base, "package.json")
        keys = _load(root, "fixtures", "keys", "trusted_keys.json")
        package = copy.deepcopy(package)
        keys = copy.deepcopy(keys)
        mutations = scenario.get("mutations", [])
        if not isinstance(mutations, list):
            raise _Invalid("invalid mutations")
        for m in mutations:
            if not isinstance(m, dict):
                raise _Invalid("invalid mutation")
            op = m.get("op")
            if op == "set":
                if "value_from" in m:
                    value_from = m["value_from"]
                    if not isinstance(value_from, str):
                        raise _Invalid("invalid value_from path")
                    value = copy.deepcopy(_dig(package, value_from))
                else:
                    value = copy.deepcopy(m.get("value"))
                path = m.get("path")
                if not isinstance(path, str):
                    raise _Invalid("invalid path")
                _set(package, path, value)
            elif op == "copy":
                src_name = m.get("from_fixture")
                if not isinstance(src_name, str) or not _NAME_RE.match(src_name):
                    raise _Invalid("invalid from_fixture")
                path = m.get("path")
                from_path = m.get("from_path")
                if not isinstance(path, str) or not isinstance(from_path, str):
                    raise _Invalid("invalid copy path")
                src = _load(root, "fixtures", src_name, "package.json")
                _set(package, path, copy.deepcopy(_dig(src, from_path)))
            elif op == "drop_trusted_key":
                key_id = m.get("key_id")
                if not isinstance(key_id, str) or key_id not in keys:
                    raise _Invalid("invalid key_id")
                keys.pop(key_id)
            else:
                raise _Invalid("unknown mutation op")
        policy_name = scenario.get("policy")
        if policy_name == "test_only":
            policy = _load(root, _TEST_ONLY, "policy.json")
        elif policy_name in _POLICIES:
            policy = _load(root, *_POLICIES[policy_name].split("/"))
        else:
            raise _Invalid("invalid policy")
        original = _load(root, "policies", "original-policy-v1.json")
        return package, policy, original, keys

    # -- the check -------------------------------------------------------

    def check(self, target: Dict[str, Any]) -> List[AttackResult]:
        self.summary = {"scenarios": 0, "handled": 0, "unexpected": 0}
        manifest_path = target.get("qra_manifest")
        root_value = target.get("qra_fixtures_root")
        if not isinstance(manifest_path, str) or not isinstance(root_value, str):
            return _unsupported(
                "target has no qra_manifest / qra_fixtures_root: this check replays QRA "
                "migration scenarios, not CI pipelines"
            )
        verify = self._verifier()
        if verify is None:
            return _unsupported(
                "the historical-renewal verifier is not installed (assurance-compiler); "
                "set QRA_VERIFIER_SRC or pass verifier_src. No result is not a clean result."
            )
        try:
            mpath = Path(manifest_path)
            if not mpath.is_file() or mpath.stat().st_size > _MAX_MANIFEST_BYTES:
                return _unsupported("manifest is missing or larger than the 1 MiB limit")
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
            root = Path(root_value).resolve()
            scenarios = manifest["scenarios"]
            if not isinstance(scenarios, list) or len(scenarios) > _MAX_SCENARIOS:
                return _unsupported("manifest has no usable scenarios list")
        except (OSError, ValueError, KeyError, TypeError):
            return _unsupported("manifest is unreadable or not valid JSON")

        findings: List[AttackResult] = []
        for scenario in scenarios:
            self.summary["scenarios"] += 1
            sid = str(scenario.get("id", "?")) if isinstance(scenario, dict) else "?"
            measurement = str(scenario.get("measurement", "unknown")) if isinstance(scenario, dict) else "unknown"
            atype = f"{ATTACK_TYPE}:{measurement}"
            try:
                expect = scenario["expect"]
                want_verdict = expect["verdict"]
                want_reasons = list(expect.get("reasons_include", []))
                package, policy, original, keys = self._build(root, scenario)
            except (_Invalid, KeyError, TypeError, ValueError, OSError) as exc:
                self.summary["unexpected"] += 1
                findings.append(AttackResult(
                    success=True, failure_triggered=True, attack_type=atype,
                    failure_description=f"scenario {sid} is invalid and was not replayed: {exc}",
                    mutation_applied={"scenario": sid},
                ))
                continue
            try:
                result = verify(package, policy, original, keys)
                got_verdict, got_reasons = result.verdict, list(result.reasons)
            except Exception as exc:  # a crash on adversarial input is itself a finding
                self.summary["unexpected"] += 1
                findings.append(AttackResult(
                    success=True, failure_triggered=True, attack_type=atype,
                    failure_description=f"verifier raised {type(exc).__name__} on scenario {sid}",
                    mutation_applied={"scenario": sid, "mutations": scenario.get("mutations", [])},
                ))
                continue
            if got_verdict == want_verdict and all(r in got_reasons for r in want_reasons):
                self.summary["handled"] += 1
                continue
            self.summary["unexpected"] += 1
            findings.append(AttackResult(
                success=True, failure_triggered=True, attack_type=atype,
                failure_description=(
                    f"scenario {sid}: verifier returned {got_verdict} {got_reasons}, "
                    f"expected {want_verdict} including {want_reasons}"
                ),
                mutation_applied={
                    "scenario": sid,
                    "mutations": scenario.get("mutations", []),
                    "expected": {"verdict": want_verdict, "reasons_include": want_reasons},
                    "actual": {"verdict": got_verdict, "reasons": got_reasons},
                },
            ))
        return findings
