"""Synthetic SPDX tests for the per-digest FFmpeg record (Issue #171)."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

import pytest

from scripts.ffmpeg_evidence import build, inventory
from scripts.ghcr_digest_security import FIRST_PARTY, EvidenceError, sha256

ROOT = Path(__file__).parents[2]
SOURCE = "a" * 40
DIGEST = "sha256:" + "c" * 64
VERSION = "7:7.1.6-0+deb13u1+fdm1"


def package(name, version=VERSION, source=VERSION):
    # Same fields as Trivy 0.76.2 SPDX output for a dpkg package.
    return {"name": name, "versionInfo": version,
            "sourceInfo": f"built package from: {'ffmpeg' if source else name} {source or version}"}


def spdx(*packages):
    return {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "creationInfo": {},
            "packages": [{"name": "debian", "versionInfo": "13.0"}, *packages]}


def rebuilt(*extra):
    return spdx(*(package(n) for n in ("ffmpeg", "libavformat61", "libavcodec61")), *extra)


def plan():
    return {name: {"ref": f"{repo}@{DIGEST}", "digest": DIGEST, "platform_digest": DIGEST,
                   "source_sha": SOURCE} for name, repo in FIRST_PARTY.items()}


def write_reports(directory: Path):
    for name in FIRST_PARTY:
        document = spdx() if name == "portal" else rebuilt()
        (directory / f"{name}.sbom.spdx.json").write_text(json.dumps(document))


def test_records_exact_versions_bound_to_each_digest(tmp_path):
    write_reports(tmp_path)
    images = build(plan(), tmp_path, SOURCE)["images"]
    assert set(images) == set(FIRST_PARTY)
    for name in ("music", "media"):
        assert images[name]["ffmpeg_source_versions"] == [VERSION]
        assert images[name]["packages"] == dict.fromkeys(
            ("ffmpeg", "libavformat61", "libavcodec61"), VERSION)
        assert images[name]["fdm1_suffix"] is True
        assert images[name]["excluded_packages_installed"] == []
        assert images[name]["manifest_digest"] == DIGEST
        assert images[name]["sbom_sha256"] == sha256(tmp_path / f"{name}.sbom.spdx.json")
    assert images["portal"]["ffmpeg_source_versions"] == []
    assert images["portal"]["fdm1_suffix"] is False


@pytest.mark.parametrize("document", [
    spdx(),
    spdx(package("ffmpeg"), package("libavformat61")),
    spdx(*(package(n, "7:7.1.6-0+deb13u1", "7:7.1.6-0+deb13u1")
           for n in ("ffmpeg", "libavformat61", "libavcodec61"))),
    rebuilt(package("libavutil59", "7:7.1.6-0+deb13u1", "7:7.1.6-0+deb13u1")),
    rebuilt(package("ffmpeg", "7:7.1.7-0+deb13u1+fdm1")),
    rebuilt(package("librist4", "0.2.11", None)),
    rebuilt(package("libmbedcrypto16", "3.6", None)),
    rebuilt(package("libcjson1", "1.7", None)),
])
@pytest.mark.parametrize("name", ["music", "media"])
def test_rebuilt_images_fail_closed(name, document):
    with pytest.raises(EvidenceError):
        inventory(name, document)


def test_untrusted_source_or_missing_sbom_is_rejected(tmp_path):
    write_reports(tmp_path)
    with pytest.raises(EvidenceError):
        build(plan(), tmp_path, "b" * 40)
    (tmp_path / "media.sbom.spdx.json").unlink()
    with pytest.raises(EvidenceError):
        build(plan(), tmp_path, SOURCE)


def test_cli_writes_once(tmp_path):
    write_reports(tmp_path)
    (tmp_path / "plan.json").write_text(json.dumps(plan()))
    command = [sys.executable, "-m", "scripts.ffmpeg_evidence",
               "--plan", str(tmp_path / "plan.json"), "--reports", str(tmp_path),
               "--source-sha", SOURCE, "--output", str(tmp_path / "out.json")]
    subprocess.run(command, cwd=ROOT, check=True)
    original = (tmp_path / "out.json").read_bytes()
    assert subprocess.run(command, cwd=ROOT, capture_output=True).returncode != 0
    assert (tmp_path / "out.json").read_bytes() == original


def test_stage_a_attests_and_uploads_the_record():
    workflow = (ROOT / ".github/workflows/trivy-digest-security.yml").read_text()
    stage_a = workflow.split("\n  finalize:\n")[0]
    assert "python -m scripts.ffmpeg_evidence" in stage_a
    # Output flag, attestation subject and artifact path.
    assert stage_a.count("security/ffmpeg-packages.json") == 3
    assert stage_a.index("scripts.ffmpeg_evidence") < stage_a.index("uses: actions/attest@")
