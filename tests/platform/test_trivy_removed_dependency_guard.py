"""Synthetic fixtures for the removed-dependency guard (Issue #76)."""

import unittest
from scripts.trivy_removed_dependency_guard import findings, inventory, violations


def report(*vulns):
    return {"Results": [{"Type": "debian", "Vulnerabilities": list(vulns)}]}


def vuln(identifier, package, severity="HIGH", fixed=""):
    return {"VulnerabilityID": identifier, "PkgName": package, "InstalledVersion": "1",
            "Severity": severity, "FixedVersion": fixed}


class RemovedDependencyGuardTests(unittest.TestCase):
    def test_clean_image_passes(self):
        rows = list(findings(report(vuln("CVE-TEST-1", "libother"))))
        self.assertEqual(violations("media", rows, {"components": [{"name": "libother"}]}), [])

    def test_removed_cve_fails_for_every_component(self):
        for component in ("portal", "music", "media"):
            rows = list(findings(report(vuln("CVE-2026-6653", "x", "CRITICAL"))))
            self.assertTrue(violations(component, rows))

    def test_removed_family_in_findings_or_sbom_fails_for_ffmpeg_images(self):
        rows = list(findings(report(vuln("CVE-TEST-2", "libmbedcrypto16"))))
        self.assertTrue(violations("music", rows))
        self.assertTrue(violations("media", [], {"components": [{"name": "libxml2"}]}))
        self.assertEqual(violations("portal", [], {"components": [{"name": "libxml2"}]}), [])

    def test_ffmpeg_dependency_reduction_families_are_guarded(self):
        for name in ("libssh-4", "libpulse0", "librabbitmq4", "libopenjp2-7", "libass9", "libzmq5",
                     "libvdpau1", "libsphinxbase3t64", "libgssapi-krb5-2", "libkrb5-3"):
            self.assertTrue(violations("media", [], {"components": [{"name": name}]}), name)
        for name in ("libassuan9", "libx11-6", "libexpat1"):
            self.assertEqual(violations("media", [], {"components": [{"name": name}]}), [], name)

    def test_inventory_lists_only_critical_high_unknown_in_order(self):
        rows = list(findings(report(vuln("A", "b", "MEDIUM"), vuln("B", "b", "HIGH"),
                                    vuln("C", "a", "CRITICAL"), vuln("D", "a", "UNKNOWN"))))
        self.assertEqual([r["id"] for r in inventory(rows)], ["C", "B", "D"])

    def test_malformed_input_is_rejected(self):
        with self.assertRaises(ValueError):
            list(findings({}))


if __name__ == "__main__":
    unittest.main()
