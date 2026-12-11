# Rehearsal Compose verification (WP-B05-3)

Status: preparation. Issue number and version slot are PENDING. Nothing here starts a container, removes a resource or touches a NAS.

## What it verifies

`scripts/rehearsal_compose.py` renders the *effective* model with the real `docker compose --project-name <n> --env-file <rehearsal.env> -f deploy/compose.yaml --profile ... config --format json` and checks that resolved model, not the source YAML or the intended environment values. `config` never contacts the Docker daemon. Only an allow-list environment (`PATH`, `HOME`, `DOCKER_CONFIG`, locale, `TMPDIR`) reaches Compose, so shell variables cannot override the env file.

Two layers run: the B05-1 verifier (`rehearsal_isolation.verify_compose_model`) and the supplemental layer (duplicate published ports, service and top-level key allow-lists, unexpected services and dependencies, bridge-only networks, `security_opt`, volume driver options, bind propagation, build contexts, path-valued environment values).

## Fail closed

| Exit | Meaning |
|---|---|
| 0 | model checks passed and the production declaration was supplied |
| 1 | violations found |
| 2 | usage or input error (including a production project name) |
| 3 | no violations but the production declaration is missing or empty: NOT verified |
| 4 | the effective model could not be obtained (Compose missing, render failed, bad JSON, no services) |

There is no fallback to source YAML. Devices other than `/dev/net/tun` are refused (for example `/dev/dri`, `/dev/sda`); there is no hardware-access exception option.

## Outbound isolation is NOT established

A passing result means the model checks passed. It does not mean the rehearsal is network-isolated. Loopback port bindings limit inbound exposure only. Every report states `outbound_isolation_established: false` and lists the services on non-internal networks. Egress isolation needs separate evidence on the real host and is UNVERIFIED here.

## Plan-only teardown

`python scripts/rehearsal_compose.py teardown-plan --root <dir> --project-name <n> --operation-id <id> --production-json <file>` prints the plan from `rehearsal_isolation.teardown_plan` (marker-matched, no symlinks or mount points, no `-v`, `--rmi`, `--remove-orphans` or prune, scoped by the `com.docker.compose.project` label). It also requires `--env-file`, `--compose-file` (repeatable) and optional `--profile`, and prints `compose_down_command_full` (`docker compose -p <n> --env-file <env> -f <file> [--profile p] down`) so `down` sees the same model as `up`; the base `compose_down_command` is unchanged. It executes nothing. Exit 0 plan ready, 1 refused, 2 input error, 3 ready but no production declaration.

## Known limits

- Compose JSON shape varies by version; CI ran 2.38.2 and local checks 5.7.1. CI fails (not skips) if Compose is below 2.24. New default service keys in a newer Compose fail closed as `unknown-service-key`.
- `rehearsal_isolation.build_evidence` only sees the base verifier. `python scripts/rehearsal_compose.py combine-evidence --prepare-report <prepare-rehearsal json> --compose-report <verify json>` produces the combined record: `isolation_verified` is true only when the prepare record is clean and the combined Compose report passed for the same project with a declared production input (scope: path overlap and effective Compose model). It always states `outbound_isolation_established: false` and `operational_acceptance: not-granted`. Exit 0 verified, 3 not verified (reasons listed).
