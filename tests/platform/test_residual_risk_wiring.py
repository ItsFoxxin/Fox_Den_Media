"""Inactive wiring, templates and owner-coverage checks for the residual-risk path.

Nothing here creates a key, policy or acceptance. The workflow shell steps are
executed in a throwaway git repository to prove they stay inert without a policy.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest
import yaml

from scripts import verify_security_dispositions as v

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"
REVIEW = "security-disposition-review.yml"
STAGE_C = "trivy-digest-security.yml"
R4 = "ghcr-verify.yml"


def steps(name):
    data = yaml.safe_load((WORKFLOWS / name).read_text())
    return [s for job in data["jobs"].values() for s in job.get("steps", [])]


def run_of(name, needle):
    found = [s["run"] for s in steps(name) if needle in s.get("run", "")]
    assert len(found) == 1, (name, needle, len(found))
    return found[0]


# ---------------------------------------------------------------- templates

def test_policy_template_is_valid_conservative_and_not_pinned():
    template = json.loads((ROOT / "docs/templates/residual-risk-policy.template.json").read_text())
    assert v.validate_residual_policy(template) is template
    assert template["severities"] == ["HIGH"]
    assert template["max_accept_days"] <= 14 and template["max_reassess_days"] <= 7
    assert not (ROOT / v.RESIDUAL_POLICY_PATH).exists()  # nothing is pinned or active


def test_proof_template_has_exact_fields_and_cannot_validate_as_is():
    template = json.loads((ROOT / "docs/templates/residual-risk-proof.template.json").read_text())
    assert set(template) == v.RESIDUAL_PROOF_FIELDS
    with pytest.raises(v.DispositionError):
        v.validate_residual_proof(template, {"fixed_version": None, "status": "affected"})
    assert all(str(x).startswith("REPLACE") for k, x in template.items()
               if isinstance(x, str) and k not in ("kind",))


def test_codeowners_covers_the_residual_surface_without_changing_enforcement():
    text = (ROOT / ".github/CODEOWNERS").read_text()
    rules = {line.split()[0] for line in text.splitlines()
             if line.strip() and not line.startswith("#")}
    for path in ("/security/residual-risk-policy.json", "/.github/CODEOWNERS",
                 "/security/disposition-owner-keys.json",
                 "/scripts/verify_security_dispositions.py",
                 "/scripts/owner_residual_sign.py", "/scripts/owner_lifecycle_sign.py",
                 "/docs/templates/", "/.github/workflows/security-disposition-review.yml"):
        assert path in rules
    for line in text.splitlines():
        if line.strip() and not line.startswith("#"):
            assert line.split()[1:] == ["@ItsFoxxin"]


# ----------------------------------------------------------- helper isolation

def test_no_workflow_runs_the_owner_helpers_and_helper_has_no_network_or_git():
    for workflow in WORKFLOWS.glob("*.yml"):
        assert "owner_residual_sign" not in workflow.read_text()
    source = (ROOT / "scripts/owner_residual_sign.py").read_text()
    for forbidden in ("urllib", "requests", "socket", "GH_TOKEN", "subprocess", "git push"):
        assert forbidden not in source


# --------------------------------------------------------- workflow wiring

@pytest.mark.parametrize("name", [REVIEW, STAGE_C, R4])
def test_every_wired_workflow_reads_policy_from_the_source_object(name):
    text = (WORKFLOWS / name).read_text()
    assert 'git show "$GITHUB_SHA:security/residual-risk-policy.json"' in text
    assert "residual-risk-policy.json" in text
    # never taken from a downloaded artifact directory
    for bad in ("review/residual-risk-policy.json", "reviewed/review/residual-risk-policy.json",
                "review-evidence/review/residual-risk-policy.json"):
        assert bad not in text


@pytest.mark.parametrize("name,needle", [
    (REVIEW, "scripts/verify_security_dispositions.py verify"),
    (STAGE_C, "scripts/verify_security_dispositions.py verify")])
def test_verifier_calls_pass_flags_only_through_the_conditional_array(name, needle):
    run = run_of(name, needle)
    assert "residual=()" in run
    assert run.index(needle) < run.index('"${residual[@]}"')
    # the flags exist only inside the guarded block, not on the base command line
    base = run[run.index(needle):]
    assert "--residual-risk-policy" not in base
    assert run.index("residual=()") < run.index(needle)


def test_r4_passes_policy_only_for_residual_records_and_review_artifact_carries_envelope():
    run = run_of(R4, "python -m scripts.r4_release_ready")
    assert "RESIDUAL_RISK" in run
    assert run.index("python -m scripts.r4_release_ready") < run.index('"${residual[@]}"')
    assert run.index("residual=()") < run.index("python -m scripts.r4_release_ready")
    upload = [s for s in steps(REVIEW) if "upload-artifact" in s.get("uses", "")]
    assert "review/residual-risk-authorization.json" in upload[0]["with"]["path"]


def test_r4_cli_exposes_the_optional_policy_flag():
    done = subprocess.run(["python", "-m", "scripts.r4_release_ready", "--help"],
                          cwd=ROOT, capture_output=True, text=True)
    assert "--residual-policy-path" in done.stdout


# ------------------------------------------- executing the shell step safely

@pytest.fixture
def repo(tmp_path):
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.org",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.org"}
    for var in ("CI", "GITHUB_ACTIONS"):
        env.pop(var, None)
    work = tmp_path / "work"
    work.mkdir()
    subprocess.run(["git", "init", "-q", str(work)], check=True, env=env)
    (work / "README").write_text("x")
    subprocess.run(["git", "-C", str(work), "add", "."], check=True, env=env)
    subprocess.run(["git", "-C", str(work), "commit", "-qm", "base"], check=True, env=env)
    return work, env


def commit_policy(work, env, text):
    (work / "security").mkdir(exist_ok=True)
    (work / "security/residual-risk-policy.json").write_text(text)
    subprocess.run(["git", "-C", str(work), "add", "."], check=True, env=env)
    subprocess.run(["git", "-C", str(work), "commit", "-qm", "policy"], check=True, env=env)


def sha(work, env):
    return subprocess.check_output(["git", "-C", str(work), "rev-parse", "HEAD"],
                                   text=True, env=env).strip()


def run_step(work, env, script, tmp_path):
    runner = tmp_path / "runner"
    runner.mkdir(exist_ok=True)
    return subprocess.run(["bash", "-c", script], cwd=work, capture_output=True, text=True,
                          env={**env, "GITHUB_SHA": sha(work, env), "RUNNER_TEMP": str(runner)})


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash required")
def test_review_resolve_step_is_inert_without_a_pinned_policy(repo, tmp_path):
    work, env = repo
    script = run_of(REVIEW, "residual-risk-policy.json\"")  # the resolve step
    done = run_step(work, env, script, tmp_path)
    assert done.returncode == 0, done.stderr
    assert not (tmp_path / "runner/residual-risk/policy.json").exists()


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash required")
def test_review_resolve_step_blocks_an_authorization_without_a_pinned_policy(repo, tmp_path):
    work, env = repo
    (work / "review").mkdir()
    (work / "review/residual-risk-authorization.json").write_text("{}")
    script = run_of(REVIEW, "residual-risk-policy.json\"")
    assert run_step(work, env, script, tmp_path).returncode != 0


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash required")
def test_review_resolve_step_uses_the_committed_object_not_the_worktree(repo, tmp_path):
    work, env = repo
    commit_policy(work, env, '{"committed": true}\n')
    (work / "security/residual-risk-policy.json").write_text('{"tampered": true}\n')
    script = run_of(REVIEW, "residual-risk-policy.json\"")
    done = run_step(work, env, script, tmp_path)
    assert done.returncode == 0, done.stderr
    assert (tmp_path / "runner/residual-risk/policy.json").read_text() == '{"committed": true}\n'


@pytest.mark.parametrize("name", [REVIEW, STAGE_C, R4])
@pytest.mark.skipif(shutil.which("bash") is None, reason="bash required")
def test_wired_run_scripts_are_valid_bash(name, tmp_path):
    for s in steps(name):
        if "residual" in s.get("run", ""):
            done = subprocess.run(["bash", "-n", "-c", s["run"]], capture_output=True, text=True)
            assert done.returncode == 0, done.stderr
