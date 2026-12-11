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
  allow-list of service keys, unexpected services/dependencies, config sources, missing images).
* ``verify_rehearsal_compose``: both layers plus sanitized evidence, including an explicit
  ``outbound_isolation`` statement. Loopback port binds do NOT establish outbound isolation.

Bind mode policy: read-only vs writable is reported by the model but not constrained (rehearsal data
roots are writable by design); bind propagation must be unset or rprivate. Build contexts must be under
the repository or the rehearsal root. Environment: only ``ENV_ALLOW_LIST`` reaches Compose.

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


# Only these variables reach `docker compose`. Everything else (COMPOSE_*, QBIT_*, MUSIC_*, TZ, ...) is
# dropped, so the rendered model depends on the explicit --env-file and nothing in the caller's shell.
ENV_ALLOW_LIST = ("PATH", "HOME", "DOCKER_CONFIG", "LANG", "LC_ALL", "TMPDIR")


def scrubbed_environment() -> dict[str, str]:
    return {k: os.environ[k] for k in ENV_ALLOW_LIST if k in os.environ}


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


REPO_ROOT = Path(__file__).resolve().parent.parent
_ALLOWED_SECURITY_OPT = frozenset({"no-new-privileges", "no-new-privileges:true", "no-new-privileges=true"})
_ALLOWED_PROPAGATION = frozenset({"", "rprivate"})


def _under(path: str, base: str | os.PathLike[str]) -> bool:
    try:
        parts, base_parts = ri._fold_parts(path), ri._fold_parts(base)
    except IsolationError:
        return False
    return parts[:len(base_parts)] == base_parts


def supplemental_violations(model: Mapping[str, Any], *, rehearsal_root: str | os.PathLike[str],
                            expected_services: frozenset[str] | None = EXPECTED_SERVICES,
                            production_paths: Mapping[str, str | os.PathLike[str]] | None = None,
                            repo_root: str | os.PathLike[str] = REPO_ROOT) -> list[Violation]:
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
        for opt in svc.get("security_opt") or []:
            if str(opt).strip().lower() not in _ALLOWED_SECURITY_OPT:
                add("security-opt-not-allowed", name, "Only no-new-privileges:true is allowed in security_opt.")
        build = svc.get("build")
        if build:
            context = build.get("context") if isinstance(build, Mapping) else build
            if not isinstance(context, str) or not os.path.isabs(context) or not (
                    _under(context, repo_root) or _under(context, rehearsal_root)):
                add("build-context-outside", name, "Build context is not under the repository or the rehearsal root.")
        for key, value in sorted((svc.get("environment") or {}).items()) if isinstance(svc.get("environment"), Mapping) else []:
            if isinstance(value, str) and value.startswith("/") and production_paths:
                try:
                    vparts = ri._fold_parts(value)
                except IsolationError:
                    continue
                for pname, pval in production_paths.items():
                    if ri._relation(vparts, ri._fold_parts(pval)):
                        add("environment-production-path", name, f"Environment {key} holds a path overlapping production path {pname}.")
        own = _published(svc)
        for _host_ip, published in own:
            if published in seen_ports:
                add("port-duplicate", name, f"Host port {published} is also published by {seen_ports[published]}.")
            else:
                seen_ports[published] = name
        for item in svc.get("volumes") or []:
            if isinstance(item, Mapping) and item.get("type") == "bind":
                if str((item.get("bind") or {}).get("propagation") or "") not in _ALLOWED_PROPAGATION:
                    add("bind-propagation", name, "Bind propagation other than rprivate is not allowed.")
        for mount in ri._volume_entries(svc.get("volumes")):
            if mount["type"] == "bind" and not str(mount["target"] or "").startswith("/"):
                add("bind-target-relative", name, "Bind mount target is not an absolute container path.")
    for key, net in sorted((model.get("networks") or {}).items()):
        if not isinstance(net, Mapping):
            continue
        if net.get("driver") not in (None, "", "bridge"):
            add("network-driver", "-", f"Network {key} uses driver {net.get('driver')!r}; only bridge is allowed.")
        if net.get("driver_opts"):
            add("network-driver-opts", "-", f"Network {key} sets driver options.")
        if (net.get("ipam") or {}).get("config") or (net.get("ipam") or {}).get("driver") not in (None, "", "default"):
            add("network-ipam", "-", f"Network {key} declares its own IP address management (subnets/gateways).")
    for key, vol in sorted((model.get("volumes") or {}).items()):
        opts = vol.get("driver_opts") if isinstance(vol, Mapping) else None
        if isinstance(opts, Mapping) and opts:
            if opts.get("type") != "none":
                add("volume-driver-opts-type", "-", f"Volume {key} driver option type must be 'none'.")
            if set(str(opts.get("o", "")).split(",")) - {"bind", "rbind"}:
                add("volume-driver-opts-o", "-", f"Volume {key} driver option o must be bind or rbind only.")
            if set(opts) - {"type", "o", "device"}:
                add("volume-driver-opts-key", "-", f"Volume {key} has unexpected driver options.")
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
                   "supplemental_checks": True, "outbound_isolation": outbound_statement(model),
                   "outbound_isolation_established": False,
                   "verdict": ("model checks " + ("passed" if status == 0 else "did not pass")
                               + "; outbound network isolation is NOT established by this verification")})
    return report


def _cli_error(message: str, status: int) -> int:
    print(json.dumps({"schema": SCHEMA, "result": "error", "exit_status": status, "error": message}, sort_keys=True))
    print("rehearsal-compose: " + message, file=sys.stderr)
    return status


def combine_evidence(prepare_evidence: Mapping[str, Any], compose_report: Mapping[str, Any]) -> dict[str, Any]:
    """Combine ``prepare-rehearsal`` isolation evidence with a ``verify_rehearsal_compose`` report.

    ``rehearsal_isolation.build_evidence`` only sees the base verifier, so it cannot know about the
    supplemental checks. ``isolation_verified`` here is True only when the prepare record is clean AND
    the combined Compose report passed for the same project with a declared production input.
    It means "path overlap and effective Compose model verified"; it never means outbound isolation.
    """
    evidence = json.loads(json.dumps(prepare_evidence))  # deep copy, JSON types only
    problems: list[str] = []
    if evidence.get("schema") != ri.SCHEMA:
        problems.append("prepare-evidence-schema")
    if compose_report.get("schema") != SCHEMA:
        problems.append("compose-report-schema")
    if evidence.get("production_env_supplied") is not True:
        problems.append("production-env-not-supplied")
    if evidence.get("production_paths_reused") is not False:
        problems.append("production-paths-reused-or-unknown")
    if evidence.get("overlaps") != []:
        problems.append("overlaps-present-or-unknown")
    if (evidence.get("production_declaration") or {}).get("overlap") != ri.DECLARED:
        problems.append("overlap-declaration-not-declared")
    if any(row.get("class") == "unknown" for row in evidence.get("credential_classification") or []) or \
            "credential_classification" not in evidence:
        problems.append("credentials-unclassified-or-missing")
    if compose_report.get("result") != "pass" or compose_report.get("exit_status") != 0:
        problems.append("compose-report-not-pass")
    if compose_report.get("production_declaration") != ri.DECLARED:
        problems.append("compose-declaration-not-declared")
    prepare_project = evidence.get("project")
    compose_project = (compose_report.get("summary") or {}).get("project")
    if not isinstance(prepare_project, str) or not prepare_project or not isinstance(compose_project, str) or not compose_project:
        problems.append("project-missing")
    elif prepare_project != compose_project:
        problems.append("project-mismatch")
    evidence["compose_model"] = dict(compose_report)
    evidence["production_declaration"] = {"overlap": (prepare_evidence.get("production_declaration") or {}).get("overlap", ri.MISSING),
                                          "compose_model": compose_report.get("production_declaration", ri.MISSING)}
    evidence["isolation_verified"] = not problems
    evidence["isolation_scope"] = "path-overlap-and-effective-compose-model"
    evidence["isolation_unverified_reasons"] = problems
    evidence["outbound_isolation_established"] = False
    evidence["operational_acceptance"] = "not-granted"
    return evidence


def combine_main(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(prog="rehearsal_compose.py combine-evidence",
                                     description="Combine prepare-rehearsal evidence and a Compose verification report.")
    parser.add_argument("--prepare-report", required=True, help="prepare-rehearsal JSON (whole report or its isolation_evidence)")
    parser.add_argument("--compose-report", required=True, help="JSON printed by this tool's verify mode")
    args = parser.parse_args(list(argv))
    try:
        prepare = ri._load_json(args.prepare_report, "prepare report")
        report = ri._load_json(args.compose_report, "compose report")
        if not isinstance(prepare, dict) or not isinstance(report, dict):
            raise IsolationError("Inputs must be JSON objects.")
        prepare = prepare.get("isolation_evidence", prepare)
        if not isinstance(prepare, dict):
            raise IsolationError("isolation_evidence must be a JSON object.")
        combined = combine_evidence(prepare, report)
    except (IsolationError, ValueError) as exc:
        return _cli_error(str(exc), EXIT_USAGE)
    print(json.dumps(combined, indent=2, sort_keys=True))
    print("rehearsal-compose: outbound network isolation is NOT established by this record.", file=sys.stderr)
    return EXIT_PASS if combined["isolation_verified"] else EXIT_INCOMPLETE


def teardown_main(argv: Sequence[str]) -> int:
    """PLAN-ONLY teardown: prints what `ri.teardown_plan` would do. Executes nothing, ever."""
    parser = argparse.ArgumentParser(prog="rehearsal_compose.py teardown-plan",
                                     description="Print the teardown plan for a rehearsal. Plan only: nothing is removed or executed.")
    parser.add_argument("--root", required=True)
    parser.add_argument("--project-name", required=True)
    parser.add_argument("--operation-id", required=True)
    parser.add_argument("--production-json", help="JSON: {paths:{}}")
    parser.add_argument("--env-file", required=True, help="the rehearsal env file the stack was started with")
    parser.add_argument("--compose-file", action="append", required=True)
    parser.add_argument("--profile", action="append", default=[])
    args = parser.parse_args(list(argv))
    try:
        prod: Any = ri._load_json(args.production_json, "production declaration") if args.production_json else {}
        if not isinstance(prod, dict) or set(prod) - {"paths", "ports", "project_names"}:
            raise IsolationError("Production declaration must be an object with only paths, ports, project_names.")
        plan = ri.teardown_plan(args.root, args.project_name, args.operation_id, prod.get("paths"))
    except (IsolationError, ValueError) as exc:
        return _cli_error(str(exc), EXIT_USAGE)
    record = plan.as_dict()
    # `down` must see the same model as `up`: project, env file, files and profiles. -v/--rmi/prune stay absent.
    full = ["docker", "compose", "-p", plan.project_name, "--env-file", args.env_file]
    for path in args.compose_file:
        full += ["-f", path]
    for profile in args.profile:
        full += ["--profile", profile]
    record["compose_down_command_full"] = full + ["down"]
    print(json.dumps(record, indent=2, sort_keys=True))
    print("rehearsal-compose: plan only; nothing was executed or removed.", file=sys.stderr)
    if not plan.ok:
        return EXIT_VIOLATIONS
    return EXIT_PASS if plan.production_input_supplied else EXIT_INCOMPLETE


def main(argv: Sequence[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "teardown-plan":
        return teardown_main(argv[1:])
    if argv and argv[0] == "combine-evidence":
        return combine_main(argv[1:])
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
    print("rehearsal-compose: " + report["verdict"], file=sys.stderr)
    return int(report["exit_status"])


if __name__ == "__main__":
    raise SystemExit(main())
