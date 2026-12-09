#!/usr/bin/env python3
"""WP-B05-3: obtain and verify the *effective* Compose model of a rehearsal (fail closed).

Disjoint companion to ``rehearsal_isolation.py`` (B05-1, which owns ``verify_compose_model``). This
module adds, without editing that file:

* ``render_effective_model``: runs ``docker compose ... config --format json`` with an explicit
  project name, environment file, Compose files and profiles, and a scrubbed process environment
  (no ambient ``COMPOSE_*``). ``config`` never contacts the Docker daemon and never starts anything.
  Missing Compose, a failing render or unparsable/empty output raise ``ComposeModelError``; there is
  no fallback to source YAML or to intended environment values.
* ``supplemental_violations``: checks the B05-1 verifier does not make (duplicate published ports,
  allow-list of service keys, unexpected services/dependencies, config sources, writable
  bind mounts that auto-create host paths, missing images).
* ``verify_rehearsal_compose``: both layers plus sanitized evidence, including an explicit
  ``outbound_isolation`` statement. Loopback port binds do NOT establish outbound isolation.

Nothing here starts containers, removes resources or tears anything down.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rehearsal_isolation as ri  # noqa: E402
from rehearsal_isolation import IsolationError, Violation  # noqa: E402

SCHEMA = "foxden-rehearsal-compose/1"
EXIT_PASS, EXIT_VIOLATIONS, EXIT_USAGE, EXIT_INCOMPLETE, EXIT_NO_MODEL = 0, 1, 2, 3, 4

# Service keys that are known not to widen host access. Anything else in an effective model is
# refused (fail closed): unknown keys are how new host-affecting options slip through review.
ALLOWED_SERVICE_KEYS = frozenset({
    "build", "cap_add", "cap_drop", "command", "cpus", "depends_on", "devices", "entrypoint",
    "environment", "expose", "healthcheck", "image", "init", "mem_limit", "network_mode", "networks",
    "ports", "profiles", "read_only", "restart", "security_opt", "stop_grace_period", "tmpfs", "user",
    "volumes", "working_dir", "labels", "secrets", "pids_limit", "stop_signal",
    # keys that the B05-1 verifier already checks by name and refuses when unsafe:
    "container_name", "privileged", "pid", "ipc", "uts", "userns_mode", "cgroup", "volumes_from",
})
ALLOWED_TOP_LEVEL_KEYS = frozenset({"name", "services", "networks", "volumes", "secrets"})
# The services deploy/compose.yaml defines (all profiles). A model with any other service is refused.
EXPECTED_SERVICES = frozenset({
    "ingress", "portal", "music", "music-worker", "media", "download-browser", "jellyfin",
    "gluetun", "qbittorrent",
})


class ComposeModelError(Exception):
    """The effective model could not be obtained. Never echoes paths, stderr bodies or env values."""


def scrubbed_environment(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("COMPOSE_", "DOCKER_HOST", "DOCKER_CONTEXT", "FOXDEN_", "WIREGUARD_"))}
    env.update(extra or {})
    return env


def render_effective_model(project_name: str, env_file: str | os.PathLike[str],
                           compose_files: Sequence[str | os.PathLike[str]], *,
                           profiles: Sequence[str] = (), cwd: str | os.PathLike[str] | None = None,
                           timeout: int = 120) -> dict[str, Any]:
    ri.validate_project_name(project_name)
    if not compose_files:
        raise ComposeModelError("No Compose file given.")
    cmd = ["docker", "compose", "--project-name", project_name, "--env-file", os.fspath(env_file)]
    for path in compose_files:
        cmd += ["-f", os.fspath(path)]
    for profile in profiles:
        cmd += ["--profile", profile]
    cmd += ["config", "--format", "json"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                                cwd=os.fspath(cwd) if cwd else None, env=scrubbed_environment())
    except FileNotFoundError:
        raise ComposeModelError("docker is not installed; the effective Compose model cannot be obtained.") from None
    except (OSError, subprocess.TimeoutExpired):
        raise ComposeModelError("docker compose could not be run to completion.") from None
    if result.returncode != 0:
        raise ComposeModelError(f"docker compose config failed (exit {result.returncode}); no model obtained.")
    try:
        model = json.loads(result.stdout)
    except ValueError:
        raise ComposeModelError("docker compose config output is not valid JSON.") from None
    if not isinstance(model, dict) or not model.get("services"):
        raise ComposeModelError("docker compose config produced no services.")
    return model


def _published(svc: Mapping[str, Any]) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    for port in ri._port_entries(svc.get("ports")):
        try:
            out.append((str(port["host_ip"] or ""), int(port["published"])))
        except (TypeError, ValueError):
            continue
    return out


def supplemental_violations(model: Mapping[str, Any], *, rehearsal_root: str | os.PathLike[str],
                            expected_services: frozenset[str] | None = EXPECTED_SERVICES,
                            production_paths: Mapping[str, str | os.PathLike[str]] | None = None) -> list[Violation]:
    found: list[Violation] = []
    add = lambda code, service, detail: found.append(Violation(code, service, detail))  # noqa: E731
    for key in sorted(set(model) - ALLOWED_TOP_LEVEL_KEYS):
        if not str(key).startswith("x-"):
            add("unknown-top-level-key", "-", f"Top-level key {key!r} is not allowed (configs and unknown sections are refused).")
    services = model.get("services") if isinstance(model.get("services"), Mapping) else {}
    seen_ports: dict[int, str] = {}
    for name, svc in sorted(services.items()):
        if not isinstance(svc, Mapping):
            continue
        if expected_services is not None and name not in expected_services:
            add("service-unexpected", name, "Service is not part of the approved rehearsal stack.")
        for key in sorted(set(svc) - ALLOWED_SERVICE_KEYS):
            add("unknown-service-key", name, f"Service key {key!r} is not on the allow-list.")
        if not svc.get("image"):
            add("image-missing", name, "Service has no resolved image reference.")
        for dep in (svc.get("depends_on") or {}):
            if dep not in services:
                add("dependency-unexpected", name, f"depends_on references {dep!r}, which is not in the model.")
        own = _published(svc)
        for _host_ip, published in own:
            if published in seen_ports:
                add("port-duplicate", name, f"Host port {published} is also published by {seen_ports[published]}.")
            else:
                seen_ports[published] = name
        for mount in ri._volume_entries(svc.get("volumes")):
            if mount["type"] == "bind" and not str(mount["target"] or "").startswith("/"):
                add("bind-target-relative", name, "Bind mount target is not an absolute container path.")
        for item in svc.get("volumes") or []:
            if isinstance(item, Mapping) and item.get("type") == "bind" and not item.get("read_only"):
                if (item.get("bind") or {}).get("create_host_path") is not False:
                    add("bind-auto-create", name, "Writable bind mount would create a missing host path.")
    for key, secret in sorted((model.get("secrets") or {}).items()):
        if isinstance(secret, Mapping) and secret.get("environment"):
            add("secret-from-environment", "-", f"Secret {key} is sourced from the process environment.")
    return found


def outbound_statement(model: Mapping[str, Any]) -> dict[str, Any]:
    """Evidence only. Loopback publishing restricts INBOUND exposure; it says nothing about egress."""
    networks = model.get("networks") or {}
    internal = {n for n, d in networks.items() if isinstance(d, Mapping) and d.get("internal")}
    attached: dict[str, list[str]] = {}
    for sname, svc in (model.get("services") or {}).items():
        if not isinstance(svc, Mapping):
            continue
        nets = svc.get("networks")
        names = sorted(nets) if isinstance(nets, (Mapping, list)) else []
        mode = svc.get("network_mode")
        if mode:
            attached[sname] = [f"network_mode:{mode}"]
        elif not names:
            attached[sname] = ["default"]
        else:
            attached[sname] = names
    egress = sorted(s for s, nets in attached.items()
                    if any(n not in internal and not n.startswith("network_mode:") for n in nets))
    return {"status": "not-established",
            "reason": "Compose model review cannot prove egress isolation; loopback bindings concern inbound exposure only.",
            "services_on_non_internal_networks": egress,
            "internal_networks": sorted(internal)}


def verify_rehearsal_compose(model: Mapping[str, Any], *, project_name: str, rehearsal_root: str | os.PathLike[str],
                             production_paths: Mapping[str, str | os.PathLike[str]] | None = None,
                             production_port_set=ri.DEFAULT_PRODUCTION_PORTS, production_project_names=(),
                             expected_services: frozenset[str] | None = EXPECTED_SERVICES,
                             approved_wireguard: Mapping[str, str] | None = None) -> dict[str, Any]:
    base = ri.verify_compose_model(model, expected_project=project_name, rehearsal_root=rehearsal_root,
                                   production_paths=production_paths, production_port_set=production_port_set,
                                   production_project_names=production_project_names,
                                   approved_wireguard=approved_wireguard)
    extra = supplemental_violations(model, rehearsal_root=rehearsal_root, expected_services=expected_services,
                                    production_paths=production_paths)
    report = base.as_dict()
    report["violations"] = report["violations"] + [v.as_dict() for v in extra]
    status = 1 if report["violations"] else (0 if base.verified else 3)
    report.update({"schema": SCHEMA, "exit_status": status,
                   "result": "fail" if status == 1 else ("pass" if status == 0 else "incomplete"),
                   "supplemental_checks": True, "outbound_isolation": outbound_statement(model)})
    return report


def _cli_error(message: str, status: int) -> int:
    print(json.dumps({"schema": SCHEMA, "result": "error", "exit_status": status, "error": message}, sort_keys=True))
    print("rehearsal-compose: " + message, file=sys.stderr)
    return status


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render and verify a rehearsal's effective Compose model (plan-only).")
    parser.add_argument("--project-name", required=True)
    parser.add_argument("--env-file", required=True)
    parser.add_argument("--compose-file", action="append", required=True)
    parser.add_argument("--profile", action="append", default=[])
    parser.add_argument("--rehearsal-root", required=True)
    parser.add_argument("--production-json", help="JSON: {paths:{}, ports:[], project_names:[]}")
    args = parser.parse_args(argv)
    try:
        prod: Any = {}
        if args.production_json:
            prod = ri._load_json(args.production_json, "production declaration")
        if not isinstance(prod, dict) or set(prod) - {"paths", "ports", "project_names"}:
            raise IsolationError("Production declaration must be an object with only paths, ports, project_names.")
        ports = prod.get("ports", sorted(ri.DEFAULT_PRODUCTION_PORTS))
        if not isinstance(ports, list) or not ports or not all(isinstance(p, int) and not isinstance(p, bool) for p in ports):
            raise IsolationError("'ports' must be a non-empty list of integers.")
        model = render_effective_model(args.project_name, args.env_file, args.compose_file, profiles=args.profile)
        report = verify_rehearsal_compose(model, project_name=args.project_name, rehearsal_root=args.rehearsal_root,
                                          production_paths=prod.get("paths"), production_port_set=ports,
                                          production_project_names=prod.get("project_names", []))
    except ComposeModelError as exc:
        return _cli_error(str(exc), EXIT_NO_MODEL)
    except (IsolationError, ValueError) as exc:
        return _cli_error(str(exc), EXIT_USAGE)
    print(json.dumps(report, indent=2, sort_keys=True))
    return int(report["exit_status"])


if __name__ == "__main__":
    raise SystemExit(main())
