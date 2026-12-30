"""
GitHub Actions Integration
Parses GitHub Actions workflow YAML files into Crucible's target format.
Produces attack-ready workflow representations.
"""

import yaml
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

MAX_WORKFLOW_BYTES = 2 * 1024 * 1024
MAX_LOCAL_FILE_BYTES = 1024 * 1024
MAX_NESTED_FILES = 512
MAX_NESTED_DEPTH = 20
MAX_JOBS = 1000
MAX_STEPS_PER_JOB = 5000


class GitHubActionsParser:
    """
    Converts a GitHub Actions workflow file into a structured target
    that Crucible's adversarial agents can attack.
    """

    def parse_file(self, workflow_path: str) -> Dict:
        path = Path(workflow_path).resolve()
        if not path.exists():
            raise FileNotFoundError(f"Workflow file not found: {workflow_path}")

        repo_root = self._repo_root(path)
        try:
            if path.stat().st_size > MAX_WORKFLOW_BYTES:
                target = self.parse({}, source_file=str(path), repo_root=repo_root)
                target["analysis_incomplete"].append(
                    f"Workflow file exceeds {MAX_WORKFLOW_BYTES}-byte size limit"
                )
                return target
            with path.open(encoding="utf-8") as source:
                raw = yaml.safe_load(source)
        except (OSError, RecursionError, UnicodeError, yaml.YAMLError) as exc:
            target = self.parse({}, source_file=str(path), repo_root=repo_root)
            target["analysis_incomplete"].append(
                f"Cannot safely parse workflow file ({type(exc).__name__})"
            )
            return target

        return self.parse(raw, source_file=str(path), repo_root=repo_root)

    @staticmethod
    def _repo_root(workflow_path: Path) -> Path:
        for parent in workflow_path.parents:
            if (parent / ".git").exists():
                return parent.resolve()
        for parent in workflow_path.parents:
            if parent.name == "workflows" and parent.parent.name == ".github":
                return parent.parent.parent.resolve()
        return workflow_path.parent.resolve()

    def parse(
        self, raw: Dict, source_file: str = "unknown", repo_root: Optional[Path] = None
    ) -> Dict:
        invalid_root = not isinstance(raw, dict)
        if not isinstance(raw, dict):
            raw = {}
        target = {
            "name": raw.get('name', source_file),
            "source_file": source_file,
            "triggers": list(raw.get('on', {}).keys()) if isinstance(raw.get('on'), dict) else [str(raw.get('on', ''))],
            "jobs": [],
            "steps": [],
            "env_vars": [],
            "network_calls": [],
            "dependencies": [],
            "timeout_ms": 3600000,
            "has_retry_logic": False,
            "has_timeout": False,
            "critical_order_steps": [],
            "downstream_steps": [],
            "nested_action_references": [],
            "analysis_incomplete": [],
        }
        if invalid_root:
            target["analysis_incomplete"].append("Workflow document is not a YAML object")

        jobs = raw.get('jobs', {})
        if not isinstance(jobs, dict) or not jobs:
            target["analysis_incomplete"].append(
                "Workflow has no inspectable jobs mapping"
            )
            jobs = {}
        if len(jobs) > MAX_JOBS:
            target["analysis_incomplete"].append(
                f"Workflow exceeds {MAX_JOBS}-job inspection limit"
            )
            jobs = dict(list(jobs.items())[:MAX_JOBS])
        for job_name, job_config in jobs.items():
            if not isinstance(job_config, dict):
                target["analysis_incomplete"].append(
                    f"Workflow job {job_name!r} is not an object"
                )
                continue
            job = self._parse_job(
                job_name, job_config, target["analysis_incomplete"]
            )
            target['jobs'].append(job)
            target['steps'].extend(job['steps'])
            target['env_vars'].extend(job['env_vars'])
            target['network_calls'].extend(job['network_calls'])
            target['dependencies'].extend(job['dependencies'])

            if job.get('has_timeout'):
                target['has_timeout'] = True
            if job.get('has_retry'):
                target['has_retry_logic'] = True

            timeout = job_config.get('timeout-minutes')
            if timeout:
                if isinstance(timeout, (int, float)) and not isinstance(timeout, bool):
                    target['timeout_ms'] = min(target['timeout_ms'], timeout * 60000)
                else:
                    target["analysis_incomplete"].append(
                        f"Workflow job {job_name!r} has invalid timeout-minutes"
                    )

        target['env_vars'] = list({v['name']: v for v in target['env_vars']}.values())
        target['network_calls'] = list(set(target['network_calls']))
        target['dependencies'] = list({d['name']: d for d in target['dependencies']}.values())
        target['critical_order_steps'] = self._identify_critical_order(target['steps'])
        target['downstream_steps'] = self._identify_downstream(target['steps'])

        if repo_root is not None:
            source_path = Path(source_file).resolve()
            active = {source_path}
            visited: Set[Path] = set()
            self._scan_workflow(
                raw,
                source_path,
                repo_root.resolve(),
                target["nested_action_references"],
                target["analysis_incomplete"],
                active,
                visited,
                0,
                include_external=False,
            )
        else:
            self._mark_unresolved_local_refs(raw, target["analysis_incomplete"])
        target["nested_action_references"] = self._dedupe_references(
            target["nested_action_references"]
        )
        target["analysis_incomplete"] = list(dict.fromkeys(target["analysis_incomplete"]))
        return target

    @staticmethod
    def _is_local_reference(uses: Any) -> bool:
        return isinstance(uses, str) and uses.strip().startswith("./")

    @staticmethod
    def _is_remote_reusable_workflow(uses: str) -> bool:
        return (
            isinstance(uses, str)
            and not uses.strip().startswith("./")
            and "/.github/workflows/" in uses
        )

    def _mark_unresolved_local_refs(self, workflow: Dict, incomplete: List[str]) -> None:
        jobs = workflow.get("jobs", {})
        if not isinstance(jobs, dict):
            return
        for job_name, job in list(jobs.items())[:MAX_JOBS]:
            if not isinstance(job, dict):
                continue
            refs = [job.get("uses")]
            steps = job.get("steps", [])
            if isinstance(steps, list):
                refs.extend(
                    step.get("uses")
                    for step in steps[:MAX_STEPS_PER_JOB]
                    if isinstance(step, dict)
                )
            for ref in refs:
                if self._is_local_reference(ref):
                    incomplete.append(
                        f"Cannot inspect local reference {ref!r} in job {job_name!r} "
                        "without a workflow file path"
                    )

    @staticmethod
    def _dedupe_references(references: List[Dict]) -> List[Dict]:
        unique = []
        seen = set()
        for reference in references:
            key = (reference.get("uses"), reference.get("source_file"), reference.get("step"))
            if key not in seen:
                seen.add(key)
                unique.append(reference)
        return unique

    def _scan_workflow(
        self,
        workflow: Dict,
        source_path: Path,
        repo_root: Path,
        references: List[Dict],
        incomplete: List[str],
        active: Set[Path],
        visited: Set[Path],
        depth: int,
        include_external: bool,
    ) -> None:
        jobs = workflow.get("jobs")
        if not isinstance(jobs, dict) or not jobs:
            incomplete.append(f"Workflow {source_path.name!r} has no inspectable jobs mapping")
            return
        if len(jobs) > MAX_JOBS:
            incomplete.append(
                f"Workflow {source_path.name!r} exceeds {MAX_JOBS}-job inspection limit"
            )
        for job_name, job in list(jobs.items())[:MAX_JOBS]:
            if not isinstance(job, dict):
                incomplete.append(f"Workflow job {job_name!r} is not an object")
                continue
            job_uses = job.get("uses")
            if isinstance(job_uses, str) and job_uses:
                if self._is_local_reference(job_uses):
                    self._inspect_local(
                        job_uses, "workflow", source_path, repo_root, references,
                        incomplete, active, visited, depth + 1,
                    )
                elif self._is_remote_reusable_workflow(job_uses):
                    incomplete.append(
                        f"Cannot inspect remote reusable workflow content: {job_uses!r}"
                    )
                    if include_external:
                        references.append({
                            "uses": job_uses,
                            "source_file": str(source_path),
                            "step": f"{job_name} (reusable workflow)",
                        })
                else:
                    incomplete.append(
                        f"Unsupported job-level uses reference in {job_name!r}: {job_uses!r}"
                    )
            elif "uses" in job:
                incomplete.append(f"Workflow job {job_name!r} has an invalid uses reference")
            steps = job.get("steps", [])
            if not isinstance(steps, list):
                incomplete.append(f"Workflow job {job_name!r} has invalid steps")
                continue
            if len(steps) > MAX_STEPS_PER_JOB:
                incomplete.append(
                    f"Workflow job {job_name!r} exceeds "
                    f"{MAX_STEPS_PER_JOB}-step inspection limit"
                )
            self._scan_steps(
                steps[:MAX_STEPS_PER_JOB], source_path, repo_root, references, incomplete,
                active, visited, depth, include_external,
            )

    def _scan_steps(
        self,
        steps: List[Dict],
        source_path: Path,
        repo_root: Path,
        references: List[Dict],
        incomplete: List[str],
        active: Set[Path],
        visited: Set[Path],
        depth: int,
        include_external: bool,
    ) -> None:
        for index, step in enumerate(steps):
            if not isinstance(step, dict):
                incomplete.append(f"Invalid step at index {index} in {source_path.name!r}")
                continue
            uses = step.get("uses")
            if "uses" not in step:
                continue
            if not isinstance(uses, str) or not uses.strip():
                incomplete.append(
                    f"Invalid uses reference at step {index} in {source_path.name!r}"
                )
                continue
            step_name = step.get("name", f"step_{index}")
            if self._is_local_reference(uses):
                self._inspect_local(
                    uses, "action", source_path, repo_root, references,
                    incomplete, active, visited, depth + 1,
                )
            elif include_external:
                references.append({
                    "uses": uses,
                    "source_file": str(source_path),
                    "step": str(step_name),
                })

    def _inspect_local(
        self,
        uses: str,
        kind: str,
        source_path: Path,
        repo_root: Path,
        references: List[Dict],
        incomplete: List[str],
        active: Set[Path],
        visited: Set[Path],
        depth: int,
    ) -> None:
        if depth > MAX_NESTED_DEPTH:
            incomplete.append(f"Nested reference depth limit exceeded at {uses!r}")
            return
        relative = uses.strip()[2:]
        try:
            candidate = (repo_root / relative).resolve()
        except (OSError, RuntimeError) as exc:
            incomplete.append(
                f"Cannot resolve local reference {uses!r} ({type(exc).__name__})"
            )
            return
        if candidate != repo_root and repo_root not in candidate.parents:
            incomplete.append(f"Local reference escapes repository root: {uses!r}")
            return
        if kind == "workflow":
            manifest = candidate
        elif candidate.is_dir():
            manifests = [candidate / name for name in ("action.yml", "action.yaml")]
            existing = [item for item in manifests if item.is_file()]
            if len(existing) != 1:
                incomplete.append(
                    f"Expected exactly one action.yml/action.yaml for {uses!r}"
                )
                return
            manifest = existing[0]
        else:
            manifest = candidate
        if not manifest.is_file() or manifest.suffix.lower() not in (".yml", ".yaml"):
            incomplete.append(f"Local {kind} reference is not an inspectable YAML file: {uses!r}")
            return
        try:
            manifest = manifest.resolve()
        except (OSError, RuntimeError) as exc:
            incomplete.append(
                f"Cannot resolve local manifest {uses!r} ({type(exc).__name__})"
            )
            return
        if manifest in active:
            incomplete.append(f"Cycle in local references at {uses!r}")
            return
        if manifest in visited:
            return
        if len(visited) + len(active) >= MAX_NESTED_FILES:
            incomplete.append(
                f"Nested file inspection limit ({MAX_NESTED_FILES}) exceeded at {uses!r}"
            )
            return
        visited.add(manifest)
        if manifest != repo_root and repo_root not in manifest.parents:
            incomplete.append(f"Local reference escapes repository root: {uses!r}")
            return
        try:
            if manifest.stat().st_size > MAX_LOCAL_FILE_BYTES:
                incomplete.append(
                    f"Local reference {uses!r} exceeds "
                    f"{MAX_LOCAL_FILE_BYTES}-byte size limit"
                )
                return
        except OSError as exc:
            incomplete.append(
                f"Cannot access local reference {uses!r} ({type(exc).__name__})"
            )
            return
        try:
            with manifest.open(encoding="utf-8") as source:
                content = yaml.safe_load(source)
        except (OSError, RecursionError, UnicodeError, yaml.YAMLError) as exc:
            incomplete.append(
                f"Cannot safely parse local reference {uses!r} ({type(exc).__name__})"
            )
            return
        if not isinstance(content, dict):
            incomplete.append(f"Local reference {uses!r} is not a YAML object")
            return

        active.add(manifest)
        try:
            if kind == "workflow":
                self._scan_workflow(
                    content, manifest, repo_root, references, incomplete,
                    active, visited, depth, include_external=True,
                )
            else:
                runs = content.get("runs")
                if not isinstance(runs, dict):
                    incomplete.append(f"Action manifest {uses!r} has no runs mapping")
                elif runs.get("using") == "composite":
                    steps = runs.get("steps")
                    if not isinstance(steps, list):
                        incomplete.append(f"Composite action {uses!r} has invalid runs.steps")
                    else:
                        if len(steps) > MAX_STEPS_PER_JOB:
                            incomplete.append(
                                f"Composite action {uses!r} exceeds "
                                f"{MAX_STEPS_PER_JOB}-step inspection limit"
                            )
                        self._scan_steps(
                            steps[:MAX_STEPS_PER_JOB],
                            manifest, repo_root, references, incomplete,
                            active, visited, depth, include_external=True,
                        )
                elif runs.get("using") not in {
                    "docker", "node12", "node16", "node20", "node24"
                }:
                    incomplete.append(
                        f"Action manifest {uses!r} has unsupported runs.using"
                    )
        finally:
            active.remove(manifest)

    def _parse_job(
        self, job_name: str, job_config: Dict, incomplete: List[str]
    ) -> Dict:
        job = {
            "name": job_name,
            "uses": job_config.get('uses', ''),
            "runs_on": job_config.get('runs-on', 'ubuntu-latest'),
            "steps": [],
            "env_vars": [],
            "network_calls": [],
            "dependencies": [],
            "has_timeout": False,
            "has_retry": False,
        }

        if job_config.get('timeout-minutes'):
            job['has_timeout'] = True

        env = job_config.get('env', {})
        if not isinstance(env, dict):
            incomplete.append(f"Workflow job {job_name!r} has invalid env mapping")
            env = {}
        for key, value in env.items():
            key = str(key)
            job['env_vars'].append({
                "name": key,
                "pinned": str(value) if not str(value).startswith('${{') else None,
                "is_secret": 'secret' in str(value).lower() or 'token' in key.lower()
            })

        steps = job_config.get('steps', [])
        if not isinstance(steps, list):
            incomplete.append(f"Workflow job {job_name!r} has invalid steps")
            steps = []
        elif len(steps) > MAX_STEPS_PER_JOB:
            incomplete.append(
                f"Workflow job {job_name!r} exceeds "
                f"{MAX_STEPS_PER_JOB}-step inspection limit"
            )
            steps = steps[:MAX_STEPS_PER_JOB]
        for i, step in enumerate(steps):
            if not isinstance(step, dict):
                incomplete.append(
                    f"Workflow job {job_name!r} has invalid step at index {i}"
                )
                continue
            parsed_step = self._parse_step(step, i)
            job['steps'].append(parsed_step)
            job['env_vars'].extend(parsed_step.get('env_vars', []))
            job['network_calls'].extend(parsed_step.get('network_calls', []))
            job['dependencies'].extend(parsed_step.get('dependencies', []))

            if parsed_step.get('has_retry'):
                job['has_retry'] = True

        return job

    def _parse_step(self, step: Dict, index: int) -> Dict:
        name = step.get('name', f'step_{index}')
        uses = step.get('uses', '')
        run = step.get('run', '')

        parsed = {
            "name": name,
            "index": index,
            "uses": uses,
            "run": run,
            "env_vars": [],
            "network_calls": [],
            "dependencies": [],
            "has_retry": False,
            "is_critical": False,
        }

        env = step.get('env', {})
        for key, value in env.items():
            parsed['env_vars'].append({
                "name": key,
                "pinned": None,
                "is_secret": 'secret' in str(value).lower() or 'token' in key.lower()
            })

        if uses:
            parsed['network_calls'].append(f"action_fetch:{uses}")
            self._extract_action_deps(uses, parsed)

        if run:
            self._extract_run_deps(run, parsed)

        critical_keywords = ['deploy', 'release', 'publish', 'migrate', 'build', 'test']
        if any(kw in name.lower() for kw in critical_keywords):
            parsed['is_critical'] = True

        if 'retry' in str(step).lower() or 'continue-on-error' in step:
            parsed['has_retry'] = True

        return parsed

    def _extract_action_deps(self, uses: str, parsed: Dict):
        if 'actions/checkout' in uses:
            parsed['network_calls'].append('git_checkout')
        elif 'actions/setup-node' in uses:
            parsed['network_calls'].append('npm_registry')
            parsed['dependencies'].append({"name": "node", "pinned": None})
        elif 'actions/setup-python' in uses:
            parsed['network_calls'].append('pypi_registry')
        elif 'docker' in uses.lower():
            parsed['network_calls'].append('docker_registry')
        elif 'aws' in uses.lower():
            parsed['network_calls'].append('aws_api')

    def _extract_run_deps(self, run: str, parsed: Dict):
        run_lower = run.lower()

        if 'pip install' in run_lower or 'pip3 install' in run_lower:
            parsed['network_calls'].append('pypi_registry')
            self._extract_pip_deps(run, parsed)

        if 'npm install' in run_lower or 'npm ci' in run_lower:
            parsed['network_calls'].append('npm_registry')

        if 'curl' in run_lower or 'wget' in run_lower:
            parsed['network_calls'].append('external_http_call')

        if 'docker pull' in run_lower or 'docker build' in run_lower:
            parsed['network_calls'].append('docker_registry')

        if 'pytest' in run_lower or 'jest' in run_lower or 'go test' in run_lower:
            parsed['is_critical'] = True

    def _extract_pip_deps(self, run: str, parsed: Dict):
        import re
        packages = re.findall(r'pip(?:3)? install\s+([\w\-\[\]>=<~!,\s]+?)(?:\s|$|\n|&&)', run)
        for pkg_group in packages:
            for pkg in pkg_group.split():
                clean = re.split(r'[>=<!~\[]', pkg)[0].strip()
                if clean and not clean.startswith('-'):
                    has_pin = any(op in pkg for op in ['==', '>=', '~='])
                    parsed['dependencies'].append({
                        "name": clean,
                        "pinned": pkg if has_pin else None
                    })

    def _identify_critical_order(self, steps: List[Dict]) -> List[str]:
        critical = []
        for step in steps:
            if step.get('is_critical') or any(
                kw in step['name'].lower()
                for kw in ['checkout', 'install', 'build', 'test', 'deploy']
            ):
                critical.append(step['name'])
        return critical

    def _identify_downstream(self, steps: List[Dict]) -> List[str]:
        return [s['name'] for s in steps if 'deploy' in s['name'].lower() or 'release' in s['name'].lower()]


def parse_workflow(path: str) -> Dict:
    return GitHubActionsParser().parse_file(path)


def create_demo_target() -> Dict:
    """Creates a demo target for testing without a real workflow file."""
    return {
        "name": "demo_ci_pipeline",
        "source_file": "demo",
        "triggers": ["push", "pull_request"],
        "jobs": [{"name": "build_and_test", "runs_on": "ubuntu-latest"}],
        "steps": [
            {"name": "checkout", "index": 0, "is_critical": True},
            {"name": "install_dependencies", "index": 1, "is_critical": True},
            {"name": "run_tests", "index": 2, "is_critical": True},
            {"name": "build_artifact", "index": 3, "is_critical": True},
            {"name": "deploy_staging", "index": 4, "is_critical": True},
        ],
        "env_vars": [
            {"name": "NODE_ENV", "pinned": "production", "is_secret": False},
            {"name": "DATABASE_URL", "pinned": None, "is_secret": True},
            {"name": "API_KEY", "pinned": None, "is_secret": True},
            {"name": "DEPLOY_TOKEN", "pinned": None, "is_secret": True},
        ],
        "network_calls": ["git_checkout", "npm_registry", "pypi_registry", "aws_api"],
        "dependencies": [
            {"name": "requests", "pinned": "2.28.0"},
            {"name": "numpy", "pinned": None},
            {"name": "boto3", "pinned": "1.26.0"},
        ],
        "timeout_ms": 1800000,
        "has_retry_logic": False,
        "has_timeout": True,
        "critical_order_steps": ["checkout", "install_dependencies", "run_tests", "build_artifact", "deploy_staging"],
        "downstream_steps": ["deploy_staging"],
        "supply_chain_risks": [
            {
                "finding_type": "unpinned_action",
                "action": "actions/checkout@v4",
                "step": "Checkout code",
                "ref": "v4",
                "severity": "high",
            },
            {
                "finding_type": "missing_permissions_block",
                "severity": "medium",
                "detail": "No permissions block — GITHUB_TOKEN defaults grant contents:write on push events",
            },
        ],
    }
