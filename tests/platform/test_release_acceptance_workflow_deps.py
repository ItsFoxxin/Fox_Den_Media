"""#176: the acceptance workflow must install what the producer imports at module level.

Static check (no network): collect every `python -m scripts.X` the workflow runs, follow
module-level `scripts.*` imports transitively, and require a pinned `cryptography` install in
an earlier step whenever the closure imports it. The install step must carry no secrets.
"""
import ast
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/release-acceptance.yml"
INVOKE = re.compile(r"python(?:3)?\s+(?:-\w+\s+)*-m\s+(scripts\.\w+)")


def module_level_imports(module: str) -> set[str]:
    tree = ast.parse((ROOT / (module.replace(".", "/") + ".py")).read_text())
    found: set[str] = set()
    for node in tree.body:  # module level only; lazy imports inside functions do not count
        if isinstance(node, ast.Import):
            found |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            found.add(node.module)
            if node.module == "scripts":
                found |= {f"scripts.{a.name}" for a in node.names}
    return found


def closure(module: str) -> set[str]:
    seen: set[str] = set()
    todo = [module]
    while todo:
        m = todo.pop()
        if m in seen:
            continue
        seen.add(m)
        if m.startswith("scripts.") and (ROOT / (m.replace(".", "/") + ".py")).is_file():
            todo.extend(module_level_imports(m))
    return seen


def needs_cryptography(module: str) -> bool:
    return any(m.split(".")[0] == "cryptography" for m in closure(module))


def is_pinned_install(step: dict) -> bool:
    return bool(re.search(r"pip install\b[^\n]*\bcryptography==\d", step.get("run", "")))


def test_producer_really_imports_cryptography_at_module_level():
    # Guards the guard: if this stops being true the install below may be dropped deliberately.
    assert needs_cryptography("scripts.release_acceptance")


def test_cryptography_is_installed_before_the_first_script_that_needs_it():
    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["accept"]["steps"]
    install_at = next((i for i, s in enumerate(steps) if is_pinned_install(s)), None)
    invoked = [(i, m) for i, s in enumerate(steps) for m in INVOKE.findall(s.get("run", ""))]
    assert invoked, "workflow no longer runs a scripts.* module; update this test"
    for i, module in invoked:
        if needs_cryptography(module):
            assert install_at is not None and install_at < i, (
                f"step {i} runs {module}, which imports cryptography at module level, "
                "before any pinned `pip install cryptography==...` step")


def test_install_step_has_no_secrets_tokens_or_environment():
    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["accept"]["steps"]
    install = [s for s in steps if is_pinned_install(s)]
    assert len(install) == 1
    step = install[0]
    assert "env" not in step and "with" not in step
    assert not re.search(r"secrets\.|vars\.|github\.token|TOKEN|\$\{\{", yaml.safe_dump(step))
