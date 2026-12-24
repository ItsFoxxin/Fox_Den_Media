"""#177: release-publish.yml must install pinned cryptography before running scripts that import it.

Static check (no network): for each job, follow module-level `scripts.*` imports of every
`python -m scripts.X` invocation and require an earlier secret-free pinned install step.
"""
import ast
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/release-publish.yml"
INVOKE = re.compile(r"python(?:3)?\s+(?:-\w+\s+)*-m\s+(scripts\.\w+)")
SCRIPT = re.compile(r"python(?:3)?\s+(scripts/\w+)\.py")
JOBS = ("preflight", "publish")


def module_level_imports(module: str) -> set[str]:
    tree = ast.parse((ROOT / (module.replace(".", "/") + ".py")).read_text())
    found: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            found |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            found.add(node.module)
            if node.module == "scripts":
                found |= {f"scripts.{a.name}" for a in node.names}
    return found


def needs_cryptography(module: str) -> bool:
    seen: set[str] = set()
    todo = [module]
    while todo:
        m = todo.pop()
        if m in seen:
            continue
        seen.add(m)
        if m.startswith("scripts.") and (ROOT / (m.replace(".", "/") + ".py")).is_file():
            todo.extend(module_level_imports(m))
    return any(m.split(".")[0] == "cryptography" for m in seen)


def is_install(step: dict) -> bool:
    return bool(re.search(r"pip install\b[^\n]*\bcryptography==\d", step.get("run", "")))


def steps(job: str) -> list[dict]:
    return yaml.safe_load(WORKFLOW.read_text())["jobs"][job]["steps"]


def test_release_publication_really_imports_cryptography():
    assert needs_cryptography("scripts.release_publication")


def test_install_precedes_every_script_that_needs_cryptography():
    for job in JOBS:
        sts = steps(job)
        installs = [i for i, s in enumerate(sts) if is_install(s)]
        assert len(installs) == 1, f"{job}: expected exactly one pinned install"
        invoked = []
        for i, s in enumerate(sts):
            run = s.get("run", "")
            invoked += [(i, m) for m in INVOKE.findall(run)]
            invoked += [(i, m.replace("/", ".")) for m in SCRIPT.findall(run)]
        assert invoked
        for i, module in invoked:
            if needs_cryptography(module):
                assert installs[0] < i, f"{job}: step {i} runs {module} before the pinned install"


def test_install_step_receives_no_secrets_or_protection_token():
    for job in JOBS:
        step = next(s for s in steps(job) if is_install(s))
        assert "env" not in step and "with" not in step
        dumped = yaml.safe_dump(step)
        assert not re.search(r"secrets\.|vars\.|github\.token|\$\{\{", dumped)
        assert "RELEASE_PROTECTION_CHECK_TOKEN" not in dumped
        assert "-u GH_TOKEN" in step["run"]


def test_protection_token_only_on_protection_check_and_publish_steps():
    for job in JOBS:
        for s in steps(job):
            if "RELEASE_PROTECTION_CHECK_TOKEN" in yaml.safe_dump(s):
                assert "scripts.release_publication environment" in s["run"] or \
                    "scripts.release_publication publish" in s["run"]
