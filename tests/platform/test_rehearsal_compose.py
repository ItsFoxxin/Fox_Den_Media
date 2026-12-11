"""WP-B05-3 (K-series): effective Compose model verification against the REAL Compose CLI.

Every case renders ``deploy/compose.yaml`` (plus, for negatives, a synthetic override file) with
``docker compose ... config --format json`` and feeds the machine-resolved model to
``rehearsal_isolation.verify_compose_model``. ``config`` never contacts the Docker daemon, never
pulls or builds, and never starts a container, so only the ``docker compose`` CLI plugin is needed.
Without it (or with a Compose older than the pinned minimum) the whole module is skipped; the
static-JSON verifier cases in ``test_rehearsal_isolation.py`` still run everywhere.

All data is disposable and synthetic: temp directories, placeholder WireGuard values, no secrets,
no NAS paths, no production environment, no container is created.

Compose version notes (UNVERIFIED across versions): the shape of ``config --format json``
(string ports, ``!reset``/``!override`` support) differs between releases. The first test records
the version in use as a JUnit property so evidence can cite it.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
import warnings
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import rehearsal_compose as rc  # noqa: E402
import rehearsal_isolation as ri  # noqa: E402

COMPOSE_FILE = ROOT / "deploy" / "compose.yaml"
PROJECT = "foxden-rehearsal-ab12cd34"
MIN_COMPOSE = (2, 24)  # first release with !reset/!override; older releases are skipped, not guessed
ALL_PROFILES = ("music", "media", "browser", "jellyfin", "managed")


def _compose_version() -> tuple[int, ...] | None:
    if shutil.which("docker") is None:
        return None
    try:
        out = subprocess.run(["docker", "compose", "version", "--short"], capture_output=True, text=True,
                             timeout=30, env=_clean_env())
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.match(r"v?(\d+)\.(\d+)\.(\d+)", out.stdout.strip()) if out.returncode == 0 else None
    return tuple(int(x) for x in match.groups()) if match else None


def _clean_env() -> dict[str, str]:
    """The same allow-list environment the module uses (no ambient COMPOSE_*, QBIT_*, TZ, ...)."""
    return rc.scrubbed_environment()


COMPOSE_VERSION = _compose_version()
COMPOSE_OK = COMPOSE_VERSION is not None and COMPOSE_VERSION >= MIN_COMPOSE
# GitHub Actions sets CI=true. In CI (or when FOXDEN_REQUIRE_COMPOSE=1) a missing or too-old Compose
# FAILS test_k0 instead of silently skipping the whole K-series.
COMPOSE_REQUIRED = os.environ.get("CI") == "true" or os.environ.get("FOXDEN_REQUIRE_COMPOSE") == "1"


class Rig:
    """A disposable rehearsal tree, a baseline env file written by the real writer, and a renderer."""

    def __init__(self, tmp: Path) -> None:
        self.tmp = tmp
        self.root = tmp / "rehearsal"
        self.prod = tmp / "production"
        self.project = PROJECT
        self.env = ri.build_rehearsal_env({"FOXDEN_PORT": "8080", "QBIT_WEB_PORT": "8081"}, self.root,
                                          project_name=self.project)
        self.env_path = tmp / "rehearsal.env"
        overlap = ri.compute_overlaps(self.env.role_paths, {"production": self.prod}, {"env-file": self.env_path})
        ri.write_rehearsal_env(self.env_path, self.env, overlap, ri.classify_credentials(["portal-secret"]))
        self.values = dict(self.env.values)
        self.seq = 0

    def write_env(self, **changes: str | None) -> Path:
        values = {**self.values, **{k: v for k, v in changes.items() if v is not None}}
        for key, value in changes.items():
            if value is None:
                values.pop(key, None)
        self.seq += 1
        path = self.tmp / f"case{self.seq}.env"
        path.write_text("\n".join(f"{k}={json.dumps(v)}" for k, v in sorted(values.items())) + "\n", encoding="utf-8")
        return path

    def write_override(self, body: str) -> Path:
        self.seq += 1
        path = self.tmp / f"override{self.seq}.yaml"
        path.write_text(textwrap.dedent(body).replace("ROOT", str(self.root)).replace("PROD", str(self.prod)),
                        encoding="utf-8")
        return path

    def render(self, *, override: str | None = None, env_path: Path | None = None, project: str | None = PROJECT,
               shell_env: dict[str, str] | None = None, profiles: tuple[str, ...] = ALL_PROFILES) -> dict:
        cmd = ["docker", "compose"]
        if project is not None:
            cmd += ["--project-name", project]
        cmd += ["--env-file", str(env_path or self.env_path), "-f", str(COMPOSE_FILE)]
        if override is not None:
            cmd += ["-f", str(self.write_override(override))]
        for profile in profiles:
            cmd += ["--profile", profile]
        cmd += ["config", "--format", "json"]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120, cwd=self.tmp,
                                env={**_clean_env(), **(shell_env or {})})
        assert result.returncode == 0, f"compose config failed: {result.stderr[:800]}"
        return json.loads(result.stdout)

    def verify(self, model: dict, **kw) -> ri.ModelReport:
        kw.setdefault("production_paths", {"production": self.prod})
        return ri.verify_compose_model(model, expected_project=self.project, rehearsal_root=self.root, **kw)


def test_k0_compose_is_available_where_required():
    if not COMPOSE_REQUIRED and not COMPOSE_OK:
        pytest.skip(f"docker compose >= {'.'.join(map(str, MIN_COMPOSE))} not available (not required here)")
    assert COMPOSE_OK, f"docker compose >= {'.'.join(map(str, MIN_COMPOSE))} is required in CI; found {COMPOSE_VERSION}"
    warnings.warn(f"K-series ran with docker compose {'.'.join(map(str, COMPOSE_VERSION))}", stacklevel=1)


@pytest.fixture(scope="module")
def rig(tmp_path_factory) -> Rig:
    if not COMPOSE_OK:
        pytest.skip("docker compose unavailable or older than the minimum; test_k0 fails this in CI")
    return Rig(tmp_path_factory.mktemp("k-series"))


def codes(report: ri.ModelReport) -> set[str]:
    return {v.code for v in report.violations}


# K1: positive rehearsal model ------------------------------------------------------------------
def test_k1_compose_version_recorded(rig, record_property):
    record_property("compose_version", ".".join(map(str, COMPOSE_VERSION)))


def test_k1_real_rendered_rehearsal_model_verifies(rig):
    model = rig.render()
    report = rig.verify(model)
    assert report.verified and report.exit_status == 0, report.violations
    assert model["name"] == PROJECT
    assert set(model["services"]) >= {"ingress", "portal", "music", "media", "gluetun", "qbittorrent", "jellyfin"}
    blob = json.dumps(report.as_dict())
    assert str(rig.root) not in blob and str(rig.prod) not in blob  # relative sources only
    assert all(n.startswith(f"{PROJECT}_") for n in (v["name"] for v in model["networks"].values()))


def test_k1_default_profile_only_also_verifies(rig):
    assert rig.verify(rig.render(profiles=())).verified


def test_k1_published_ports_are_the_rehearsal_ports_on_loopback(rig):
    model = rig.render()
    published = {s: [(p["host_ip"], int(p["published"])) for p in svc.get("ports", [])]
                 for s, svc in model["services"].items() if svc.get("ports")}
    assert published["ingress"] == [("127.0.0.1", rig.env.ports["FOXDEN_PORT"])]
    assert published["gluetun"] == [("127.0.0.1", rig.env.ports["QBIT_WEB_PORT"])]
    assert not {p for plist in published.values() for _, p in plist} & {8080, 8081, 8096}


# K2: one real override per failure condition ---------------------------------------------------
PROBE = "services:\n  probe:\n    image: busybox:1\n"
NEGATIVE_OVERRIDES = {
    "privileged": ("privileged", PROBE + "    privileged: true\n"),
    "cap-add": ("cap-add", PROBE + "    cap_add: [SYS_ADMIN]\n"),
    "network-host": ("network-mode-host", PROBE + "    network_mode: host\n"),
    "network-foreign-container": ("network_mode-foreign-namespace", PROBE + "    network_mode: container:foxden-media-portal-1\n"),
    "pid-host": ("pid-host", PROBE + "    pid: host\n"),
    "ipc-host": ("ipc-host", PROBE + "    ipc: host\n"),
    "uts-host": ("uts-host", PROBE + "    uts: host\n"),
    "userns-host": ("userns_mode-host", PROBE + "    userns_mode: host\n"),
    "cgroup-host": ("cgroup-host", PROBE + "    cgroup: host\n"),
    "volumes-from": ("volumes-from", PROBE + "    volumes_from: [portal]\n"),
    "seccomp-unconfined": ("security-opt-unconfined", PROBE + "    security_opt: [seccomp=unconfined]\n"),
    "fixed-container-name": ("fixed-container-name", PROBE + "    container_name: portal\n"),
    "device-disk": ("device", PROBE + "    devices: ['/dev/sda:/dev/xvda']\n"),
    "docker-socket-short": ("docker-socket", PROBE + "    volumes: ['/var/run/docker.sock:/var/run/docker.sock']\n"),
    "docker-socket-long": ("docker-socket", PROBE + "    volumes:\n      - {type: bind, source: /run/docker.sock, target: /s}\n"),
    "bind-etc": ("source-outside-rehearsal-root", PROBE + "    volumes: ['/etc:/host-etc:ro']\n"),
    "bind-host-root": ("source-outside-rehearsal-root", PROBE + "    volumes: ['/:/host:ro']\n"),
    "bind-relative-resolves-outside": ("source-outside-rehearsal-root", PROBE + "    volumes: ['./data:/d']\n"),
    "bind-production-path": ("source-overlaps-production", PROBE + "    volumes: ['PROD/media:/d']\n"),
    "bind-production-ancestor": ("source-overlaps-production", PROBE + "    volumes: ['PROD:/d']\n"),
    "port-all-interfaces": ("non-loopback-port", PROBE + "    ports: ['28888:80']\n"),
    "port-explicit-0000": ("non-loopback-port", PROBE + "    ports: ['0.0.0.0:28888:80']\n"),
    "port-lan-ip": ("non-loopback-port", PROBE + "    ports: ['192.168.1.10:28888:80']\n"),
    "port-production-8096": ("port-production", PROBE + "    ports: ['127.0.0.1:8096:80']\n"),
    "port-unpinned": ("port-unpinned", PROBE + "    ports: ['127.0.0.1::80']\n"),
    "external-network": ("external-network", PROBE + "    networks: [shared]\nnetworks:\n  shared: {name: foxden-media_platform, external: true}\n"),
    "unprefixed-network": ("unprefixed-network", PROBE + "    networks: [shared]\nnetworks:\n  shared: {name: shared_net}\n"),
    "external-volume": ("external-volume", PROBE + "    volumes: ['prodvol:/d']\nvolumes:\n  prodvol: {name: foxden-media_data, external: true}\n"),
    "unprefixed-volume": ("unprefixed-volume", PROBE + "    volumes: ['sharedvol:/d']\nvolumes:\n  sharedvol: {name: sharedvol}\n"),
    "volume-bind-device-outside": ("source-outside-rehearsal-root",
                                   PROBE + "    volumes: ['vol:/d']\nvolumes:\n  vol: {driver_opts: {type: none, o: bind, device: /etc}}\n"),
    "volume-bind-device-production": ("source-overlaps-production",
                                      PROBE + "    volumes: ['vol:/d']\nvolumes:\n  vol: {driver_opts: {type: none, o: bind, device: PROD/media}}\n"),
    "volume-nfs-driver": ("volume-driver",
                          PROBE + "    volumes: ['vol:/d']\nvolumes:\n  vol: {driver: nfs, driver_opts: {device: ':/export'}}\n"),
    "secret-external": ("external-secret", PROBE + "    secrets: [s]\nsecrets:\n  s: {external: true, name: prod_secret}\n"),
    "secret-file-outside": ("source-outside-rehearsal-root", PROBE + "    secrets: [s]\nsecrets:\n  s: {file: /etc/hostname}\n"),
    "secret-file-production": ("source-overlaps-production",
                               PROBE + "    secrets: [s]\nsecrets:\n  s: {file: PROD/secrets/wireguard-private-key}\n"),
}


@pytest.mark.parametrize("case", sorted(NEGATIVE_OVERRIDES))
def test_k2_real_override_fails_with_named_reason(rig, case):
    code, override = NEGATIVE_OVERRIDES[case]
    report = rig.verify(rig.render(override=override))
    assert not report.ok and report.exit_status == 1
    assert code in codes(report), (code, sorted(codes(report)))
    # a failing model never reads as verified even with production paths supplied
    assert not report.verified


def test_k2_baseline_plus_benign_override_still_passes(rig):
    """Control: the override mechanism itself does not introduce violations."""
    benign = PROBE + "    volumes: ['ROOT/synthetic/music-library:/d:ro']\n    ports: ['127.0.0.1:28888:80']\n"
    report = rig.verify(rig.render(override=benign))
    assert report.verified, report.violations


# K2b: environment-derived failures from the real interpolation of defaults ----------------------
@pytest.mark.parametrize("changes,code", [
    ({"FOXDEN_BIND_IP": "0.0.0.0"}, "non-loopback-port"),
    ({"QBIT_BIND_IP": "192.168.50.10"}, "non-loopback-port"),
    ({"FOXDEN_PORT": "8080"}, "port-production"),
    ({"QBIT_WEB_PORT": "8081"}, "port-production"),
    ({"FOXDEN_SECRETS_DIR": "ROOT_PLACEHOLDER_PROD/secrets"}, "source-overlaps-production"),
    ({"MUSIC_CONFIG_PATH": "/volume1/docker/music"}, "source-outside-rehearsal-root"),
    ({"TORRENT_DATA_PATH": None}, "source-outside-rehearsal-root"),    # compose default ./.disabled/torrents
    ({"QBIT_CONFIG_PATH": None}, "source-outside-rehearsal-root"),
    ({"WIREGUARD_ADDRESSES": "10.64.0.2/32"}, "wireguard-not-placeholder"),
    ({"WIREGUARD_PUBLIC_KEY": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}, "wireguard-not-placeholder"),
    ({"WIREGUARD_ENDPOINT_IP": "203.0.113.7"}, "wireguard-not-placeholder"),
])
def test_k2b_env_derived_failure(rig, changes, code):
    changes = {k: (v.replace("ROOT_PLACEHOLDER_PROD", str(rig.prod)) if isinstance(v, str) else v)
               for k, v in changes.items()}
    report = rig.verify(rig.render(env_path=rig.write_env(**changes)))
    assert code in codes(report), (code, sorted(codes(report)))


def test_k2b_approved_staging_wireguard_value_is_accepted(rig):
    env = rig.write_env(WIREGUARD_ADDRESSES="10.64.0.2/32")
    model = rig.render(env_path=env)
    assert not rig.verify(model).ok
    assert rig.verify(model, approved_wireguard={"WIREGUARD_ADDRESSES": "10.64.0.2/32"}).verified


# K3: project identity comes from the machine-resolved name ---------------------------------------
def test_k3_explicit_project_flag_wins_over_env_file_and_shell(rig):
    env = rig.write_env(COMPOSE_PROJECT_NAME="foxden-media")
    model = rig.render(env_path=env, project=PROJECT, shell_env={"COMPOSE_PROJECT_NAME": "foxden-media"})
    assert model["name"] == PROJECT and rig.verify(model).verified


def test_k3_without_flag_the_rehearsal_env_file_name_is_used(rig):
    model = rig.render(project=None)  # env file carries COMPOSE_PROJECT_NAME
    assert model["name"] == PROJECT and rig.verify(model).verified


def test_k3_missing_name_everywhere_falls_back_to_production_name_and_is_refused(rig):
    env = rig.write_env(COMPOSE_PROJECT_NAME=None)
    model = rig.render(env_path=env, project=None)
    assert model["name"] == ri.PRODUCTION_PROJECT_NAME  # top-level `name:` in deploy/compose.yaml
    assert {"project-name-mismatch", "project-name-production"} <= codes(rig.verify(model))


def test_k3_shell_variable_cannot_silently_retarget_production(rig):
    env = rig.write_env(COMPOSE_PROJECT_NAME=None)
    model = rig.render(env_path=env, project=None, shell_env={"COMPOSE_PROJECT_NAME": "foxden-media"})
    assert model["name"] == "foxden-media"
    assert "project-name-production" in codes(rig.verify(model))


def test_k3_env_file_text_alone_is_not_trusted(rig):
    """Env says rehearsal but the resolved name differs: the verifier reads the model, not the text."""
    env = rig.write_env(COMPOSE_PROJECT_NAME=PROJECT)
    model = rig.render(env_path=env, project="foxden-rehearsal-zz99zz99")
    assert "project-name-mismatch" in codes(rig.verify(model))


def test_k3_every_resource_name_carries_the_resolved_project_prefix(rig):
    model = rig.render()
    for kind in ("networks", "volumes"):
        for key, definition in (model.get(kind) or {}).items():
            assert definition["name"].startswith(f"{PROJECT}_"), (kind, key)
    assert not [s for s, svc in model["services"].items() if svc.get("container_name")]


def test_k3_production_name_in_expected_slot_is_refused_before_any_model_check(rig):
    model = rig.render()
    report = ri.verify_compose_model(model, expected_project="foxden-media", rehearsal_root=rig.root)
    assert not report.ok and {"expected-name-invalid", "project-name-mismatch"} <= codes(report)


# K4: model evidence is sanitized and deterministic ------------------------------------------------
def test_k4_report_has_no_absolute_paths_or_secret_names_values(rig):
    report = rig.verify(rig.render()).as_dict()
    blob = json.dumps(report)
    assert str(rig.tmp) not in blob
    assert report["result"] == "pass" and report["production_input_supplied"] is True
    for svc in report["summary"]["services"].values():
        assert set(svc) == {"image", "ports", "bind_sources"}
        assert all(not s.startswith("/") for s in svc["bind_sources"])


def test_k4_verification_is_deterministic_across_renders(rig):
    first = rig.verify(rig.render()).as_dict()
    second = rig.verify(rig.render()).as_dict()
    assert first == second


def test_k4_cli_verifies_real_rendered_model_end_to_end(rig):
    model_path = rig.tmp / "rendered-model.json"
    model_path.write_text(json.dumps(rig.render()), encoding="utf-8")
    prod_path = rig.tmp / "prod-declaration.json"
    prod_path.write_text(json.dumps({"paths": {"production": str(rig.prod)}}), encoding="utf-8")
    cmd = [sys.executable, "-I", str(ROOT / "scripts" / "rehearsal_isolation.py"), "verify-model", "--model", str(model_path),
           "--project-name", PROJECT, "--rehearsal-root", str(rig.root), "--production-json", str(prod_path)]
    ok = subprocess.run(cmd, capture_output=True, text=True)
    assert ok.returncode == 0 and json.loads(ok.stdout)["result"] == "pass"
    bad = rig.render(override=PROBE + "    privileged: true\n")
    model_path.write_text(json.dumps(bad), encoding="utf-8")
    failed = subprocess.run(cmd, capture_output=True, text=True)
    assert failed.returncode == 1 and "privileged" in {v["code"] for v in json.loads(failed.stdout)["violations"]}


# K5: supplemental fail-closed layer (scripts/rehearsal_compose.py) ---------------------------------
def full(rig, model, **kw):
    kw.setdefault("production_paths", {"production": rig.prod})
    return rc.verify_rehearsal_compose(model, project_name=PROJECT, rehearsal_root=rig.root, **kw)


def full_codes(report):
    return {v["code"] for v in report["violations"]}


def test_k5_baseline_passes_both_layers_with_outbound_not_established(rig):
    report = full(rig, rig.render())
    assert report["result"] == "pass" and report["exit_status"] == 0 and report["schema"] == rc.SCHEMA
    out = report["outbound_isolation"]
    assert out["status"] == "not-established"  # loopback binds never claim egress isolation
    assert "portal" in out["services_on_non_internal_networks"] and "platform" in out["internal_networks"]
    assert str(rig.root) not in json.dumps(report)


SUPPLEMENTAL = {
    "duplicate-port-two-services": ("port-duplicate", "services:\n  ingress:\n    ports: ['127.0.0.1:28888:80']\n  portal:\n    ports: ['127.0.0.1:28888:80']\n", None),
    "duplicate-port-with-ingress": ("port-duplicate", PROBE + "    ports: ['127.0.0.1:%PORT%:80']\n", None),
    "unexpected-service": ("service-unexpected", PROBE, None),
    "unknown-service-key-sysctls": ("unknown-service-key", PROBE + "    sysctls: {net.ipv4.ip_forward: '1'}\n", "sysctls"),
    "unknown-service-key-cgroup-rules": ("unknown-service-key", PROBE + "    device_cgroup_rules: ['a *:* rwm']\n", "device_cgroup_rules"),
    "unknown-service-key-group-add": ("unknown-service-key", PROBE + "    group_add: ['0']\n", "group_add"),
    "unknown-service-key-extra-hosts": ("unknown-service-key", PROBE + "    extra_hosts: ['prod:10.0.0.5']\n", "extra_hosts"),
    "unknown-service-key-runtime": ("unknown-service-key", PROBE + "    runtime: nvidia\n", "runtime"),
    "top-level-configs": ("unknown-top-level-key", PROBE + "    configs: [c]\nconfigs:\n  c: {file: /etc/hostname}\n", None),
}


@pytest.mark.parametrize("case", sorted(SUPPLEMENTAL))
def test_k5_supplemental_refusals(rig, case):
    code, override, _ = SUPPLEMENTAL[case]
    override = override.replace("%PORT%", str(rig.env.ports["FOXDEN_PORT"]))
    report = full(rig, rig.render(override=override))
    assert report["result"] == "fail" and code in full_codes(report), sorted(full_codes(report))


def test_k5_supplemental_layer_is_needed_for_the_gaps(rig):
    """Documents the B05-1 verifier's blind spots: these pass verify_compose_model alone (see report)."""
    for case in ("duplicate-port-with-ingress", "unknown-service-key-sysctls", "top-level-configs"):
        override = SUPPLEMENTAL[case][1].replace("%PORT%", str(rig.env.ports["FOXDEN_PORT"]))
        assert rig.verify(rig.render(override=override)).verified


def test_k5_secrets_and_config_mounts_must_stay_in_rehearsal_root(rig):
    inside = PROBE + "    secrets: [s]\nsecrets:\n  s: {file: ROOT/fresh/foxden-secrets/portal-secret}\n"
    assert full(rig, rig.render(override=inside), expected_services=None)["result"] == "pass"
    outside = PROBE + "    secrets: [s]\nsecrets:\n  s: {file: /etc/hostname}\n"
    assert "source-outside-rehearsal-root" in full_codes(full(rig, rig.render(override=outside), expected_services=None))


def test_k5_read_only_and_writable_binds_inside_root_both_pass(rig):
    """bind.create_host_path is NOT checked: Compose versions differ in whether they emit `false`
    (CI's older Compose omitted it), and a host path auto-created inside the verified rehearsal root
    is not an isolation risk. Source containment is what the verifier enforces."""
    for suffix in (":ro", ""):
        override = PROBE + "    volumes: ['ROOT/synthetic/music-library:/d%s']\n" % suffix
        assert full(rig, rig.render(override=override), expected_services=None)["result"] == "pass"


def test_k5_images_are_reported_and_required(rig):
    model = rig.render()
    assert all(svc["image"] for svc in model["services"].values())
    broken = json.loads(json.dumps(model))
    broken["services"]["portal"].pop("image")
    assert "image-missing" in full_codes(full(rig, broken))


def test_k5_dependency_on_missing_service_is_refused(rig):
    model = rig.render()
    model["services"]["portal"]["depends_on"] = {"ghost": {"condition": "service_started"}}
    assert "dependency-unexpected" in full_codes(full(rig, model))


def test_k5_compose_itself_rejects_undefined_service_namespace(rig):
    with pytest.raises(AssertionError, match="undefined service"):
        rig.render(override=PROBE + "    network_mode: service:ghost\n")


# K6: fail closed when the effective model cannot be obtained -------------------------------------
def test_k6_missing_docker_is_a_hard_error(rig, monkeypatch):
    monkeypatch.setenv("PATH", str(rig.tmp / "no-such-bin"))
    with pytest.raises(rc.ComposeModelError, match="not installed"):
        rc.render_effective_model(PROJECT, rig.env_path, [COMPOSE_FILE])


def test_k6_failed_render_has_no_fallback_and_no_leakage(rig):
    broken = rig.tmp / "broken.yaml"
    broken.write_text("services: [not, a, mapping\n", encoding="utf-8")
    with pytest.raises(rc.ComposeModelError) as err:
        rc.render_effective_model(PROJECT, rig.env_path, [broken])
    assert str(rig.tmp) not in str(err.value)


def test_k6_required_variable_unset_fails_render(rig):
    env = rig.write_env(FOXDEN_PUBLIC_ORIGIN=None)  # compose.yaml uses ${FOXDEN_PUBLIC_ORIGIN:?...}
    with pytest.raises(rc.ComposeModelError):
        rc.render_effective_model(PROJECT, env, [COMPOSE_FILE], profiles=("music",))


def test_k6_production_project_name_is_refused_before_rendering(rig):
    with pytest.raises(ri.IsolationError):
        rc.render_effective_model("foxden-media", rig.env_path, [COMPOSE_FILE])


def test_k6_ambient_compose_variables_are_scrubbed(rig, monkeypatch):
    monkeypatch.setenv("COMPOSE_FILE", "/etc/hostname")
    monkeypatch.setenv("COMPOSE_PROFILES", "managed")
    monkeypatch.setenv("COMPOSE_PROJECT_NAME", "foxden-media")
    model = rc.render_effective_model(PROJECT, rig.env_path, [COMPOSE_FILE])
    assert model["name"] == PROJECT and "gluetun" not in model["services"]


def test_k6_incomplete_declaration_is_exit_3_not_pass(rig):
    report = rc.verify_rehearsal_compose(rig.render(), project_name=PROJECT, rehearsal_root=rig.root)
    assert report["result"] == "incomplete" and report["exit_status"] == 3 and report["production_input_supplied"] is False


def _cli(rig, *extra, env_path=None):
    prod = rig.tmp / "prod-decl.json"
    prod.write_text(json.dumps({"paths": {"production": str(rig.prod)}}), encoding="utf-8")
    cmd = [sys.executable, "-I", str(ROOT / "scripts" / "rehearsal_compose.py"), "--project-name", PROJECT,
           "--env-file", str(env_path or rig.env_path), "--compose-file", str(COMPOSE_FILE), "--rehearsal-root",
           str(rig.root), "--production-json", str(prod), *extra]
    return subprocess.run(cmd, capture_output=True, text=True, env=_clean_env())


def test_k6_cli_exit_codes(rig):
    ok = _cli(rig, "--profile", "music", "--profile", "managed")
    assert ok.returncode == 0, ok.stderr and json.loads(ok.stdout)["result"] == "pass"
    bad_env = rig.write_env(FOXDEN_BIND_IP="0.0.0.0")
    assert _cli(rig, env_path=bad_env).returncode == 1
    missing = rig.tmp / "nope.env"
    assert _cli(rig, env_path=missing).returncode == 4
    no_prod = subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / "rehearsal_compose.py"), "--project-name", PROJECT,
                              "--env-file", str(rig.env_path), "--compose-file", str(COMPOSE_FILE),
                              "--rehearsal-root", str(rig.root)], capture_output=True, text=True, env=_clean_env())
    assert no_prod.returncode == 3
    prod_name = subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / "rehearsal_compose.py"), "--project-name", "foxden-media",
                                "--env-file", str(rig.env_path), "--compose-file", str(COMPOSE_FILE),
                                "--rehearsal-root", str(rig.root)], capture_output=True, text=True, env=_clean_env())
    assert prod_name.returncode == 2


# K7: teardown is PLAN-ONLY and scoped to the rendered project -----------------------------------
def test_k7_teardown_plan_targets_rendered_project_only_and_executes_nothing(rig, monkeypatch):
    root = rig.root
    (root / "data").mkdir(parents=True, exist_ok=True)
    ri.write_marker(root, ri.build_marker(PROJECT, "ab12cd34ef", [str(root)], "0" * 64, "2026-12-09T00:00:00Z"))
    model = rig.render()

    def forbidden(*a, **k):
        raise AssertionError("teardown planning must not execute anything")
    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    plan = ri.teardown_plan(root, model["name"], "ab12cd34ef", {"production": rig.prod})
    assert plan.ok and plan.as_dict()["plan_only"] is True and plan.production_input_supplied
    assert plan.compose_down_command == ("docker", "compose", "-p", PROJECT, "down")
    assert not {"-v", "--volumes", "--rmi", "--remove-orphans", "prune"} & set(plan.compose_down_command)
    assert plan.resource_label_filter == f"label=com.docker.compose.project={model['name']}"


def test_k7_teardown_plan_refuses_production_named_or_mismatched_marker(rig):
    root = rig.tmp / "teardown-root"
    root.mkdir()
    ri.write_marker(root, ri.build_marker(PROJECT, "ab12cd34ef", [str(root)], "0" * 64, "2026-12-09T00:00:00Z"))
    with pytest.raises(ri.IsolationError):
        ri.teardown_plan(root, "foxden-media", "ab12cd34ef")
    other = ri.teardown_plan(root, "foxden-rehearsal-zz99zz99", "ab12cd34ef")
    assert not other.ok and "marker-belongs-to-another-rehearsal" in other.refusals
    assert not ri.teardown_plan(root, PROJECT, "ab12cd34ef", {"p": root}).ok  # overlaps production declaration


def test_k7_no_rehearsal_module_executes_teardown_or_runs_other_docker_commands():
    for path in sorted((ROOT / "scripts").glob("rehearsal_*.py")):
        source = path.read_text(encoding="utf-8")
        if path.name == "rehearsal_compose.py":
            assert "rmtree" not in source and ".unlink(" not in source and ".rmdir(" not in source
        runs = [line for line in source.splitlines() if "subprocess.run(" in line or "Popen(" in line or "os.system(" in line]
        assert len(runs) <= (1 if path.name == "rehearsal_compose.py" else 0), (path.name, runs)
    compose_src = (ROOT / "scripts" / "rehearsal_compose.py").read_text(encoding="utf-8")
    # "down" appears exactly once: as printed plan text in teardown_main, never as an executed command.
    assert compose_src.count('"down"') == 1 and "'down'" not in compose_src
    assert '"config", "--format", "json"' in compose_src
    start = compose_src.index("def render_effective_model")
    assert compose_src.index("subprocess.run(") > start and compose_src.index('"down"') > compose_src.index("def teardown_main")
    assert compose_src.count("subprocess.run(") == 1 and compose_src.index("subprocess.run(") < compose_src.index("def _published")


# K8: review F-1..F-7 -------------------------------------------------------------------------------
def test_k8_shell_variables_cannot_override_the_env_file(rig, monkeypatch):
    assert set(rc.scrubbed_environment()) <= set(rc.ENV_ALLOW_LIST)
    for name, value in {"QBIT_WEB_PORT": "8081", "QBIT_BIND_IP": "0.0.0.0", "FOXDEN_PORT": "8080",
                        "TORRENT_DATA_PATH": "/etc", "TZ": "Mars/Base", "MUSIC_CONFIG_PATH": "/etc"}.items():
        monkeypatch.setenv(name, value)
    model = rc.render_effective_model(PROJECT, rig.env_path, [COMPOSE_FILE], profiles=ALL_PROFILES)
    assert full(rig, model)["result"] == "pass"
    gluetun_ports = model["services"]["gluetun"]["ports"]
    assert (gluetun_ports[0]["host_ip"], int(gluetun_ports[0]["published"])) == ("127.0.0.1", rig.env.ports["QBIT_WEB_PORT"])


NETWORK_CASES = {
    "macvlan": "networks:\n  lan: {driver: macvlan, driver_opts: {parent: eth0}}\n",
    "host-driver": "networks:\n  lan: {driver: host}\n",
    "lan-subnet": "networks:\n  lan:\n    ipam:\n      config: [{subnet: 192.168.1.0/24}]\n",
    "bridge-opts": "networks:\n  lan: {driver: bridge, driver_opts: {com.docker.network.bridge.name: br-prod}}\n",
}


@pytest.mark.parametrize("case", sorted(NETWORK_CASES))
def test_k8_network_declarations_are_refused(rig, case):
    override = PROBE + "    networks: [lan]\n" + NETWORK_CASES[case]
    report = full(rig, rig.render(override=override), expected_services=None)
    assert report["result"] == "fail" and full_codes(report) & {"network-driver", "network-driver-opts", "network-ipam"}, full_codes(report)


@pytest.mark.parametrize("opt,code", [("label=disable", "security-opt-not-allowed"), ("no-new-privileges:false", "security-opt-not-allowed"),
                                      ("seccomp=/etc/custom.json", "security-opt-not-allowed"), ("apparmor=unconfined", "security-opt-unconfined"),
                                      ("systempaths=unconfined", "security-opt-unconfined")])
def test_k8_security_opt_variants(rig, opt, code):
    report = full(rig, rig.render(override=PROBE + "    security_opt: ['%s']\n" % opt), expected_services=None)
    assert code in full_codes(report) or "security-opt-not-allowed" in full_codes(report)
    assert report["result"] == "fail"


@pytest.mark.parametrize("opts", ["{type: nfs, o: 'addr=10.0.0.5', device: ROOT/synthetic/x}",
                                  "{type: none, o: 'bind,rw,suid', device: ROOT/synthetic/x}",
                                  "{type: none, o: bind, device: ROOT/synthetic/x, extra: y}"])
def test_k8_volume_driver_options_are_restricted(rig, opts):
    override = PROBE + "    volumes: ['vol:/d']\nvolumes:\n  vol: {driver_opts: %s}\n" % opts
    report = full(rig, rig.render(override=override), expected_services=None)
    assert report["result"] == "fail" and full_codes(report) & {"volume-driver-opts-type", "volume-driver-opts-o", "volume-driver-opts-key"}


def test_k8_bind_propagation_and_modes(rig):
    shared = PROBE + "    volumes:\n      - {type: bind, source: ROOT/synthetic/music-library, target: /d, bind: {propagation: rshared}}\n"
    assert "bind-propagation" in full_codes(full(rig, rig.render(override=shared), expected_services=None))
    private = PROBE + "    volumes:\n      - {type: bind, source: ROOT/synthetic/music-library, target: /d, bind: {propagation: rprivate}}\n"
    assert full(rig, rig.render(override=private), expected_services=None)["result"] == "pass"


def test_k8_build_context_is_constrained(rig):
    outside = "services:\n  probe:\n    build: {context: /etc}\n"
    report = full(rig, rig.render(override=outside), expected_services=None)
    assert "build-context-outside" in full_codes(report)
    inside = "services:\n  probe:\n    image: busybox:1\n    build: {context: ROOT/synthetic}\n"
    assert "build-context-outside" not in full_codes(full(rig, rig.render(override=inside), expected_services=None))


def test_k8_environment_values_overlapping_production_are_refused(rig):
    override = PROBE + "    environment: {SOME_FILE: PROD/secrets/key}\n"
    assert "environment-production-path" in full_codes(full(rig, rig.render(override=override), expected_services=None))
    benign = PROBE + "    environment: {CONFIG_DIR: /config}\n"
    assert full(rig, rig.render(override=benign), expected_services=None)["result"] == "pass"


def test_k8_result_pass_never_reads_as_isolated(rig):
    report = full(rig, rig.render())
    assert report["result"] == "pass"
    assert report["outbound_isolation_established"] is False and "NOT established" in report["verdict"]
    assert "isolation_verified" not in report


def test_k8_secret_sourced_from_environment_is_refused(rig):
    model = rig.render()
    model["secrets"] = {"s": {"environment": "SOME_VAR"}}
    assert "secret-from-environment" in full_codes(full(rig, model))


def _fake_docker(tmp: Path, body: str, code: int) -> Path:
    bin_dir = tmp / f"fakebin{code}{abs(hash(body)) % 1000}"
    bin_dir.mkdir()
    script = bin_dir / "docker"
    script.write_text("#!/bin/sh\ncat <<'EOF'\n" + body + "\nEOF\nexit %d\n" % code, encoding="utf-8")
    script.chmod(0o755)
    return bin_dir


def test_k8_nonzero_render_exit_is_refused_even_with_valid_json(rig, monkeypatch):
    monkeypatch.setenv("PATH", str(_fake_docker(rig.tmp, json.dumps({"name": PROJECT, "services": {"a": {"image": "x"}}}), 1)))
    with pytest.raises(rc.ComposeModelError, match="exit 1"):
        rc.render_effective_model(PROJECT, rig.env_path, [COMPOSE_FILE])


@pytest.mark.parametrize("body", ['{"name": "x", "services": {}}', "[]", '{"name": "x"}'])
def test_k8_model_without_services_is_refused(rig, monkeypatch, body):
    monkeypatch.setenv("PATH", str(_fake_docker(rig.tmp, body, 0)))
    with pytest.raises(rc.ComposeModelError, match="no services|valid JSON"):
        rc.render_effective_model(PROJECT, rig.env_path, [COMPOSE_FILE])


# K9: plan-only teardown CLI and hardware-device refusal ------------------------------------------
def _teardown_cli(*args):
    return subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / "rehearsal_compose.py"), "teardown-plan", *args],
                          capture_output=True, text=True, env=_clean_env())


def test_k9_teardown_plan_cli_is_plan_only(tmp_path):
    root = tmp_path / "reh"
    (root / "data").mkdir(parents=True)
    ri.write_marker(root, ri.build_marker(PROJECT, "ab12cd34ef", [str(root)], "0" * 64, "2026-12-10T00:00:00Z"))
    prod = tmp_path / "prod.json"
    prod.write_text(json.dumps({"paths": {"p": str(tmp_path / "production")}}), encoding="utf-8")
    base = ["--root", str(root), "--project-name", PROJECT, "--operation-id", "ab12cd34ef",
            "--env-file", str(tmp_path / "r.env"), "--compose-file", str(COMPOSE_FILE), "--profile", "music"]
    ok = _teardown_cli(*base, "--production-json", str(prod))
    plan = json.loads(ok.stdout)
    assert ok.returncode == 0 and plan["plan_only"] is True and plan["result"] == "ready"
    assert plan["compose_down_command"] == ["docker", "compose", "-p", PROJECT, "down"]
    assert plan["compose_down_command_full"] == ["docker", "compose", "-p", PROJECT, "--env-file", str(tmp_path / "r.env"),
                                                 "-f", str(COMPOSE_FILE), "--profile", "music", "down"]
    assert not {"-v", "--volumes", "--rmi", "--remove-orphans", "prune"} & set(plan["compose_down_command_full"])
    assert (root / "data").is_dir() and (root / ri.MARKER_NAME).exists()  # nothing removed
    assert _teardown_cli(*base).returncode == 3                          # no declaration: not verified
    tail = ["--env-file", str(tmp_path / "r.env"), "--compose-file", str(COMPOSE_FILE)]
    assert _teardown_cli("--root", str(root), "--project-name", "foxden-media", "--operation-id", "ab12cd34ef", *tail).returncode == 2
    assert _teardown_cli("--root", str(root), "--project-name", "foxden-rehearsal-zz99zz99", "--operation-id", "ab12cd34ef", *tail).returncode == 1
    assert _teardown_cli("--root", str(root), "--project-name", PROJECT, "--operation-id", "ab12cd34ef").returncode == 2  # env/file required


@pytest.mark.parametrize("device", ["/dev/dri:/dev/dri", "/dev/dri/renderD128:/dev/dri/renderD128", "/dev/sda:/dev/xvda", "/dev/kvm:/dev/kvm"])
def test_k9_hardware_devices_are_refused_without_exception(rig, device):
    report = full(rig, rig.render(override=PROBE + "    devices: ['%s']\n" % device), expected_services=None)
    assert "device" in full_codes(report) and report["result"] == "fail"
    import inspect
    assert "allowed_devices" not in inspect.signature(rc.verify_rehearsal_compose).parameters
    assert "device" not in " ".join(a for a in inspect.getsource(rc.main).split() if a.startswith('"--'))


# K10: combined evidence (closes the build_evidence gap without editing migration.py) ---------------
def _prepare_evidence(rig):
    overlap = ri.compute_overlaps(rig.env.role_paths, {"production": rig.prod}, {"env-file": rig.env_path})
    creds = ri.classify_credentials(["portal-secret", "wireguard-private-key"])
    return ri.build_evidence(rig.env, overlap, creds, None, operation_id="ab12cd34ef")


def test_k10_combined_evidence_verifies_only_when_both_layers_pass(rig):
    prep = _prepare_evidence(rig)
    assert prep["isolation_verified"] is False  # base evidence alone cannot verify (no model)
    good = rc.combine_evidence(prep, full(rig, rig.render()))
    assert good["isolation_verified"] is True and good["isolation_unverified_reasons"] == []
    assert good["outbound_isolation_established"] is False and good["operational_acceptance"] == "not-granted"
    assert good["isolation_scope"] == "path-overlap-and-effective-compose-model"
    # the supplemental violation the base layer cannot see:
    dup = PROBE + "    ports: ['127.0.0.1:%d:80']\n" % rig.env.ports["FOXDEN_PORT"]
    model = rig.render(override=dup)
    assert ri.build_evidence(rig.env, ri.compute_overlaps(rig.env.role_paths, {"production": rig.prod}, {"env-file": rig.env_path}),
                             ri.classify_credentials(["portal-secret"]), rig.verify(model), operation_id="ab12cd34ef")["isolation_verified"] is True
    bad = rc.combine_evidence(prep, full(rig, model, expected_services=None))
    assert bad["isolation_verified"] is False and "compose-report-not-pass" in bad["isolation_unverified_reasons"]


def test_k10_combined_evidence_refuses_incomplete_inputs(rig):
    prep = _prepare_evidence(rig)
    report = full(rig, rig.render())
    cases = {
        "project-mismatch": (prep, {**report, "summary": {**report["summary"], "project": "foxden-rehearsal-zz99zz99"}}),
        "compose-declaration-not-declared": (prep, {**report, "production_declaration": "missing"}),
        "production-paths-reused-or-unknown": ({**prep, "production_paths_reused": True}, report),
        "overlaps-present-or-unknown": ({k: v for k, v in prep.items() if k != "overlaps"}, report),
        "credentials-unclassified-or-missing": ({**prep, "credential_classification": [{"name": "x", "class": "unknown"}]}, report),
        "production-env-not-supplied": ({**prep, "production_env_supplied": False}, report),
        "prepare-evidence-schema": ({**prep, "schema": "other"}, report),
        "compose-report-schema": (prep, {**report, "schema": "other"}),
        "project-missing": ({k: v for k, v in prep.items() if k != "project"}, report),
    }
    for reason, (p, r) in cases.items():
        combined = rc.combine_evidence(p, r)
        assert combined["isolation_verified"] is False and reason in combined["isolation_unverified_reasons"], reason


def test_k10_combine_cli_and_prepare_report_wrapper(rig):
    prep_file, report_file = rig.tmp / "prep.json", rig.tmp / "cmp.json"
    prep_file.write_text(json.dumps({"isolation_evidence": _prepare_evidence(rig)}), encoding="utf-8")
    report_file.write_text(json.dumps(full(rig, rig.render())), encoding="utf-8")
    run = subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / "rehearsal_compose.py"), "combine-evidence",
                          "--prepare-report", str(prep_file), "--compose-report", str(report_file)], capture_output=True, text=True)
    assert run.returncode == 0 and json.loads(run.stdout)["isolation_verified"] is True and "NOT established" in run.stderr
    report_file.write_text("{}", encoding="utf-8")
    run = subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / "rehearsal_compose.py"), "combine-evidence",
                          "--prepare-report", str(prep_file), "--compose-report", str(report_file)], capture_output=True, text=True)
    assert run.returncode == 3 and json.loads(run.stdout)["isolation_verified"] is False


def test_k10_missing_project_on_either_side_is_never_verified(rig):
    prep = _prepare_evidence(rig)
    report = full(rig, rig.render())
    both_missing_prep = {k: v for k, v in prep.items() if k != "project"}
    both_missing_report = {**report, "summary": {k: v for k, v in report["summary"].items() if k != "project"}}
    for p, r in ((both_missing_prep, report), (prep, both_missing_report), (both_missing_prep, both_missing_report),
                 ({**prep, "project": ""}, report), (prep, {**report, "summary": {**report["summary"], "project": None}}),
                 ({**prep, "project": None}, {**report, "summary": {**report["summary"], "project": None}})):
        combined = rc.combine_evidence(p, r)
        assert combined["isolation_verified"] is False and "project-missing" in combined["isolation_unverified_reasons"]
        assert "project-mismatch" not in combined["isolation_unverified_reasons"]
