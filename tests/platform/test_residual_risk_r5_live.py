"""R5 live-path (revalidate_current_dispositions) residual-risk tests, adapted from the independent reviewer probe (delta review of cebfb36c)."""
import copy, json, shutil
from pathlib import Path
from unittest.mock import patch
import pytest
import test_release_publication as T
R5 = T.R5; SHA = T.SHA; ROOT = T.ROOT

PINNED = b'{"schema_version":1,"pinned":true}'
ENV = b'{"schema_version":1,"authorization":{"x":1},"signature_base64":"AA=="}'
CLAIM = {"count": 1, "policy_sha256": "sha256:" + "1" * 64,
         "authorization_sha256": "sha256:" + "2" * 64,
         "earliest_reassess_by": "2099-01-01T00:00:00Z"}


class TestResidualLive(T.DispositionContractRuntimeTests):
    def go(self, *, residual=True, bundle_policy=PINNED, run_claim=CLAIM, prior_claim=CLAIM,
           reuse_nonresidual_claim=False):
        scans = self.chain_runs()
        d = self.summary["disposition"]
        if residual:
            d["document"]["records"] = [{"status": "RESIDUAL_RISK", "proof_path": "proofs/p1.json"}]
            (self.root / "integration/disposition-proof-p1.json").write_text("{}")
            (self.root / "integration/residual-risk-policy.json").write_bytes(bundle_policy)
            (self.root / "integration/residual-risk-authorization.json").write_bytes(ENV)
        prior = dict(d["result"])
        if prior_claim is not None: prior["residual_risk"] = prior_claim
        d["result"] = prior
        seen = {}
        context = {"source_sha": SHA, "r3_run_id": T.R3, "scan_run_id": self.scan_id,
                   "producer_actor": self.document["producer_actor"],
                   "release_lock_sha256": "sha256:" + self.summary["lock_sha256"]}
        def runner(command, *, output=False):
            if command[:3] == ["gh", "run", "download"]:
                dst = Path(command[command.index("--dir") + 1])
                art = command[command.index("--name") + 1]
                (dst / "context.json").write_text(json.dumps(context))
                for f in ("release-lock.json", "scanner.json"):
                    shutil.copyfile(self.root / f, dst / f)
                (dst / "vulnerability-exceptions.json").write_bytes((ROOT / "security/vulnerability-exceptions.json").read_bytes())
                shutil.copytree(self.root / "reports", dst / "reports")
                if art == "ghcr-security-contract-v2":
                    for f in ("security-contract.json", "rendered-release-compose.json"):
                        shutil.copyfile(self.root / f, dst / f)
                    (dst / "review").mkdir()
                    shutil.copyfile(self.root / "integration/disposition-verification.json", dst / "review/disposition-verification.json")
            if "-m" in command and "scripts.verify_security_dispositions" in command:
                seen["cmd"] = list(command)
                if "--residual-risk-policy" in command:
                    seen["policy"] = Path(command[command.index("--residual-risk-policy") + 1]).read_bytes()
                    seen["auth"] = Path(command[command.index("--residual-risk-authorization") + 1]).read_bytes()
                res = dict(prior, lifecycle_sha256="sha256:" + "c" * 64)
                res.pop("residual_risk", None)
                if run_claim is not None: res["residual_risk"] = run_claim
                Path(command[command.index("--output") + 1]).write_text(json.dumps(res))
                Path(command[command.index("--owner-state-output") + 1]).write_text(json.dumps(owner_state))
            return ""
        owner_state = {"schema_version": 1, "lifecycle_sequence": 7, "lifecycle_sha256": "sha256:" + "c" * 64,
                       "key_policy_sha256": "sha256:" + "d" * 64, "trust_sha256": "sha256:" + "e" * 64,
                       "owner_key_id": "owner-test", "revoked_document_sha256": [], "superseded_document_sha256": [],
                       "expires_at": "2099-01-01T00:00:00Z"}
        state = {n: b"x" + n.encode() for n in R5.OWNER_STATE_VARIABLES[:-1]}
        with patch.object(R5, "api", side_effect=lambda p, **k: scans[int(p.rsplit("/", 1)[-1])]), \
             patch.object(R5, "verify_attested_review_file"), \
             patch.object(R5, "owner_disposition_state", return_value=state), \
             patch.object(R5, "source_key_policy", return_value=b"{}"), \
             patch.object(R5, "source_residual_policy", return_value=PINNED), \
             patch.object(R5, "lifecycle_ledger_snapshot", return_value={"l": 1}), \
             patch.object(R5, "run_command", side_effect=runner):
            out = R5.revalidate_current_dispositions(self.root, self.summary, SHA, latest=True)
        return out, seen

    def test_ok_passes_pinned_bytes_and_envelope(self):
        out, seen = self.go()
        assert seen["policy"] == PINNED and seen["auth"] == ENV and out["lifecycle_sequence"] == 7

    def test_default_off_no_residual_args(self):
        out, seen = self.go(residual=False, prior_claim=None, run_claim=None)
        assert "--residual-risk-policy" not in seen["cmd"] and "--residual-risk-authorization" not in seen["cmd"]

    def test_bundle_policy_differs_from_pinned(self):
        with pytest.raises(R5.ReleaseBlocked, match="differs from the pinned"):
            self.go(bundle_policy=b'{"schema_version":1,"pinned":false}')

    def test_fresh_claim_differs(self):
        with pytest.raises(R5.ReleaseBlocked, match="does not reproduce"):
            self.go(run_claim=dict(CLAIM, policy_sha256="sha256:" + "9" * 64))

    def test_fresh_claim_missing(self):
        with pytest.raises(R5.ReleaseBlocked, match="does not reproduce"):
            self.go(run_claim=None)

    def test_fresh_claim_reassess_differs(self):
        with pytest.raises(R5.ReleaseBlocked, match="does not reproduce"):
            self.go(run_claim=dict(CLAIM, earliest_reassess_by="2098-01-01T00:00:00Z"))

    def test_inactive_but_fresh_has_claim(self):
        with pytest.raises(R5.ReleaseBlocked, match="does not reproduce"):
            self.go(residual=False, prior_claim=None, run_claim=CLAIM)
