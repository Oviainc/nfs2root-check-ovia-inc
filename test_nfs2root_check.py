#!/usr/bin/env python3
"""Offline unit tests for nfs2root_check.

Run with: python3 -m unittest test_nfs2root_check -v
Standard library only. No network access.
"""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import nfs2root_check as checker

HERE = os.path.dirname(os.path.abspath(__file__))

EXPOSED_FACTS = dict(
    kernel_version="6.1.150",
    nfsd_running=True,
    nfs_versions=["4.0", "4.1", "4.2"],
    port_reachable="untrusted",
)


def verdict_of(**kwargs):
    return checker.evaluate(**kwargs)["verdict"]


class VersionParsingTests(unittest.TestCase):
    def test_parse_plain(self):
        self.assertEqual(checker.parse_version("6.1.193"), (6, 1, 193))

    def test_parse_debian_suffix(self):
        self.assertEqual(checker.parse_version("6.1.192-3"), (6, 1, 192))

    def test_parse_debian13_package(self):
        self.assertEqual(
            checker.parse_version("6.12.117-1"), (6, 12, 117)
        )

    def test_parse_rhel_style(self):
        self.assertEqual(
            checker.parse_version("4.18.0-553.190.1.el8_10"),
            (4, 18, 0),
        )

    def test_parse_two_part(self):
        self.assertEqual(checker.parse_version("6.6"), (6, 6, 0))

    def test_parse_rc(self):
        self.assertEqual(checker.parse_version("7.4-rc1"), (7, 4, 0))

    def test_parse_generic_suffix(self):
        self.assertEqual(
            checker.parse_version("7.0.0-44-generic"), (7, 0, 0)
        )

    def test_parse_garbage_returns_none(self):
        self.assertIsNone(checker.parse_version("not-a-version"))
        self.assertIsNone(checker.parse_version(""))
        self.assertIsNone(checker.parse_version(None))

    def test_classify_branch_boundary_61(self):
        # The branch comparison the distro caveat turns on:
        # 6.1.192 sits below the upstream fix, 6.1.193 meets the fix.
        self.assertEqual(checker.classify_version("6.1.192"), "affected")
        self.assertEqual(checker.classify_version("6.1.193"), "patched")
        self.assertEqual(checker.classify_version("6.1.194"), "patched")

    def test_classify_every_listed_branch(self):
        cases = [
            ("5.10.274", "affected"), ("5.10.275", "patched"),
            ("5.15.225", "affected"), ("5.15.226", "patched"),
            ("6.1.100", "affected"),
            ("6.6.162", "affected"), ("6.6.163", "patched"),
            ("6.12.116", "affected"), ("6.12.117", "patched"),
            ("6.18.60", "affected"), ("6.18.61", "patched"),
            ("7.3.1", "affected"), ("7.3.2", "patched"),
        ]
        for raw, expected in cases:
            self.assertEqual(
                checker.classify_version(raw), expected, raw
            )

    def test_classify_mainline_74(self):
        self.assertEqual(checker.classify_version("7.4-rc1"), "patched")
        self.assertEqual(checker.classify_version("7.4.0"), "patched")
        self.assertEqual(checker.classify_version("7.5.1"), "patched")
        self.assertEqual(checker.classify_version("8.0.0"), "patched")

    def test_classify_unlisted_branch_unknown(self):
        for raw in ("6.17.9", "6.5.3", "5.19.0", "4.19.300", "7.0.0"):
            self.assertEqual(
                checker.classify_version(raw), "unknown", raw
            )

    def test_classify_before_introduction(self):
        self.assertEqual(
            checker.classify_version("3.15.9"), "not_affected"
        )
        self.assertEqual(
            checker.classify_version("2.6.32"), "not_affected"
        )
        self.assertEqual(
            checker.classify_version("3.10.0-1160.el7"), "not_affected"
        )

    def test_classify_316_boundary_unlisted_branch(self):
        # 3.16 introduced the flaw, but the 3.16 branch carries no
        # listed fixed release, so version logic returns unknown.
        self.assertEqual(checker.classify_version("3.16.0"), "unknown")

    def test_classify_unparseable_unknown(self):
        self.assertEqual(checker.classify_version("garbage"), "unknown")
        self.assertEqual(checker.classify_version(None), "unknown")


class TristateAndFactParsingTests(unittest.TestCase):
    def test_tristate_spellings(self):
        for value in (True, 1, "true", "TRUE", "yes", "enabled"):
            self.assertIs(checker.parse_tristate(value), True, repr(value))
        for value in (False, 0, "false", "no", "disabled"):
            self.assertIs(
                checker.parse_tristate(value), False, repr(value)
            )
        for value in (None, "", "unknown", "maybe"):
            self.assertIsNone(checker.parse_tristate(value), repr(value))

    def test_nfs_versions_list(self):
        self.assertEqual(
            checker.parse_nfs_versions(["4.0", "4.1", "4.2"]),
            ["4.0", "4.1", "4.2"],
        )

    def test_nfs_versions_strings(self):
        self.assertEqual(
            checker.parse_nfs_versions("4.0,4.1,4.2"),
            ["4.0", "4.1", "4.2"],
        )
        self.assertEqual(
            checker.parse_nfs_versions("4.1;4.2"), ["4.1", "4.2"]
        )
        self.assertEqual(
            checker.parse_nfs_versions("4.1 4.2"), ["4.1", "4.2"]
        )

    def test_nfs_versions_unknown(self):
        self.assertIsNone(checker.parse_nfs_versions(None))
        self.assertIsNone(checker.parse_nfs_versions("unknown"))
        self.assertIsNone(checker.parse_nfs_versions(""))
        self.assertIsNone(checker.parse_nfs_versions(["3"]))

    def test_reachability_aliases(self):
        self.assertEqual(
            checker.normalize_reachability("untrusted"), "untrusted"
        )
        self.assertEqual(
            checker.normalize_reachability("internet"), "untrusted"
        )
        self.assertEqual(
            checker.normalize_reachability("trusted-only"),
            "trusted-only",
        )
        self.assertEqual(
            checker.normalize_reachability("LAN"), "trusted-only"
        )
        self.assertEqual(
            checker.normalize_reachability("localhost"), "localhost"
        )
        self.assertEqual(
            checker.normalize_reachability(None), "unknown"
        )
        self.assertEqual(
            checker.normalize_reachability("dmz"), "unknown"
        )


class VerdictMatrixTests(unittest.TestCase):
    def test_exposed_full_chain(self):
        result = checker.evaluate(**EXPOSED_FACTS)
        self.assertEqual(result["verdict"], checker.VERDICT_EXPOSED)
        self.assertIn("nfsd4_check_resp_size", result["hunt_note"])
        self.assertIn("All four exposure conditions", " ".join(result["reasons"]))

    def test_exposed_accepts_string_facts(self):
        result = checker.evaluate(
            kernel_version="6.6.100",
            nfsd_running="true",
            nfs_versions="4.0,4.2",
            port_reachable="internet",
        )
        self.assertEqual(result["verdict"], checker.VERDICT_EXPOSED)
        self.assertEqual(result["nfsd_running"], "true")
        self.assertEqual(result["port_reachable"], "untrusted")

    def test_at_risk_trusted_only(self):
        facts = dict(EXPOSED_FACTS, port_reachable="trusted-only")
        self.assertEqual(
            verdict_of(**facts), checker.VERDICT_AT_RISK
        )

    def test_at_risk_localhost(self):
        facts = dict(EXPOSED_FACTS, port_reachable="localhost")
        self.assertEqual(
            verdict_of(**facts), checker.VERDICT_AT_RISK
        )

    def test_at_risk_reachability_unknown(self):
        facts = dict(EXPOSED_FACTS, port_reachable=None)
        result = checker.evaluate(**facts)
        self.assertEqual(result["verdict"], checker.VERDICT_AT_RISK)
        self.assertIn("nfsd4_check_resp_size", result["hunt_note"])

    def test_at_risk_never_clean_wording(self):
        facts = dict(EXPOSED_FACTS, port_reachable="trusted-only")
        result = checker.evaluate(**facts)
        self.assertIn("patching stays required", result["remediation"])

    def test_not_exposed_nfsd_not_running(self):
        facts = dict(EXPOSED_FACTS, nfsd_running=False)
        result = checker.evaluate(**facts)
        self.assertEqual(result["verdict"], checker.VERDICT_NOT_EXPOSED)
        self.assertIn("reopens the path", result["remediation"])

    def test_not_exposed_no_41_42(self):
        facts = dict(EXPOSED_FACTS, nfs_versions=["4.0", "3"])
        facts["nfs_versions"] = ["4.0"]
        self.assertEqual(
            verdict_of(**facts), checker.VERDICT_NOT_EXPOSED
        )

    def test_unknown_nfsd_unknown_on_unpatched(self):
        facts = dict(EXPOSED_FACTS, nfsd_running=None)
        self.assertEqual(
            verdict_of(**facts), checker.VERDICT_UNKNOWN
        )

    def test_unknown_versions_unknown_on_unpatched(self):
        facts = dict(EXPOSED_FACTS, nfs_versions=None)
        self.assertEqual(
            verdict_of(**facts), checker.VERDICT_UNKNOWN
        )

    def test_unknown_unlisted_branch(self):
        facts = dict(EXPOSED_FACTS, kernel_version="6.17.9")
        result = checker.evaluate(**facts)
        self.assertEqual(result["verdict"], checker.VERDICT_UNKNOWN)
        self.assertEqual(result["version_class"], "unknown")

    def test_unknown_unparseable_version(self):
        facts = dict(EXPOSED_FACTS, kernel_version="garbage")
        self.assertEqual(
            verdict_of(**facts), checker.VERDICT_UNKNOWN
        )

    def test_patched_at_branch_fix(self):
        facts = dict(EXPOSED_FACTS, kernel_version="6.1.193")
        self.assertEqual(verdict_of(**facts), checker.VERDICT_PATCHED)

    def test_patched_mainline(self):
        facts = dict(EXPOSED_FACTS, kernel_version="7.4-rc1")
        self.assertEqual(verdict_of(**facts), checker.VERDICT_PATCHED)
        facts = dict(EXPOSED_FACTS, kernel_version="7.6.0")
        self.assertEqual(verdict_of(**facts), checker.VERDICT_PATCHED)

    def test_not_affected_before_316(self):
        facts = dict(EXPOSED_FACTS, kernel_version="3.10.0")
        self.assertEqual(
            verdict_of(**facts), checker.VERDICT_NOT_AFFECTED
        )

    def test_distro_fix_overrides_below_upstream_fix(self):
        # Debian documented case: fix shipped in 6.1.192-3, below
        # the upstream 6.1.193.
        result = checker.evaluate(
            kernel_version="6.1.192-3",
            nfsd_running=True,
            nfs_versions=["4.1", "4.2"],
            port_reachable="untrusted",
            distro_fix=True,
        )
        self.assertEqual(
            result["verdict"], checker.VERDICT_PATCHED_DISTRO
        )
        self.assertIn(
            "rests on the distribution advisory",
            result["remediation"],
        )

    def test_distro_fix_overrides_rhel_418(self):
        result = checker.evaluate(
            kernel_version="4.18.0-553.190.1.el8_10",
            nfsd_running=True,
            nfs_versions=["4.1"],
            port_reachable="untrusted",
            distro_fix=True,
        )
        self.assertEqual(
            result["verdict"], checker.VERDICT_PATCHED_DISTRO
        )

    def test_distro_fix_overrides_unparseable(self):
        result = checker.evaluate(
            kernel_version="garbage",
            distro_fix=True,
        )
        self.assertEqual(
            result["verdict"], checker.VERDICT_PATCHED_DISTRO
        )

    def test_distro_fix_true_with_version_patched_stays_patched(self):
        result = checker.evaluate(
            kernel_version="6.12.117-1",
            nfsd_running=True,
            nfs_versions=["4.2"],
            port_reachable="untrusted",
            distro_fix=True,
        )
        self.assertEqual(result["verdict"], checker.VERDICT_PATCHED)

    def test_distro_fix_false_keeps_version_verdict(self):
        facts = dict(EXPOSED_FACTS, distro_fix=False)
        self.assertEqual(verdict_of(**facts), checker.VERDICT_EXPOSED)
        facts = dict(EXPOSED_FACTS, distro_fix="false")
        self.assertEqual(verdict_of(**facts), checker.VERDICT_EXPOSED)

    def test_distro_fix_unknown_keeps_version_verdict(self):
        facts = dict(EXPOSED_FACTS, distro_fix="unknown")
        self.assertEqual(verdict_of(**facts), checker.VERDICT_EXPOSED)

    def test_every_verdict_carries_remediation(self):
        cases = [
            dict(EXPOSED_FACTS),
            dict(EXPOSED_FACTS, port_reachable="trusted-only"),
            dict(EXPOSED_FACTS, nfsd_running=False),
            dict(EXPOSED_FACTS, kernel_version="3.10.0"),
            dict(EXPOSED_FACTS, kernel_version="6.1.193"),
            dict(EXPOSED_FACTS, kernel_version="6.1.192-3",
                 distro_fix=True),
            dict(EXPOSED_FACTS, kernel_version="6.17.9"),
        ]
        for kwargs in cases:
            result = checker.evaluate(**kwargs)
            self.assertTrue(result["remediation"], kwargs)
            self.assertIn("no confirmed exploitation", result["status_note"])
            self.assertIn("5.10.275", result["fixed_versions"])


class LocalModeTests(unittest.TestCase):
    def test_parse_versions_file(self):
        self.assertEqual(
            checker.parse_nfsd_versions_file("+2 +3 +4.0 +4.1 +4.2"),
            ["4.0", "4.1", "4.2"],
        )
        self.assertEqual(
            checker.parse_nfsd_versions_file("+2 +3 +4.0 -4.1 -4.2"),
            ["4.0"],
        )
        self.assertIsNone(checker.parse_nfsd_versions_file(None))
        self.assertIsNone(checker.parse_nfsd_versions_file(""))

    def _fake_proc(self, root, versions="+2 +3 +4.0 +4.1 +4.2",
                   modules="nfsd 262144 12 - Live 0xffffffff\n"):
        versions_path = os.path.join(root, "versions")
        modules_path = os.path.join(root, "modules")
        if versions is not None:
            with open(versions_path, "w", encoding="utf-8") as handle:
                handle.write(versions)
        if modules is not None:
            with open(modules_path, "w", encoding="utf-8") as handle:
                handle.write(modules)
        return dict(
            versions_path=versions_path,
            modules_path=modules_path,
            sys_module_dir=os.path.join(root, "sys-nfsd"),
            proc_fs_dir=os.path.join(root, "procfs-nfsd"),
        )

    def test_local_facts_from_files(self):
        with tempfile.TemporaryDirectory() as root:
            paths = self._fake_proc(root)
            instance, notes = checker.gather_local_facts(
                kernel_release="6.1.150", **paths
            )
        self.assertEqual(instance["kernel_version"], "6.1.150")
        self.assertIs(instance["nfsd_running"], True)
        self.assertEqual(
            instance["nfs_versions"], ["4.0", "4.1", "4.2"]
        )
        self.assertEqual(instance["port_reachable"], "unknown")
        result = checker.evaluate(fact_notes=notes, **instance)
        self.assertEqual(result["verdict"], checker.VERDICT_AT_RISK)

    def test_local_facts_nfsd_absent(self):
        with tempfile.TemporaryDirectory() as root:
            paths = self._fake_proc(
                root, versions=None,
                modules="nfnetlink 20480 0 - Live 0xffffffff\n",
            )
            instance, notes = checker.gather_local_facts(
                kernel_release="6.1.150", **paths
            )
        self.assertIs(instance["nfsd_running"], False)
        result = checker.evaluate(fact_notes=notes, **instance)
        self.assertEqual(result["verdict"], checker.VERDICT_NOT_EXPOSED)

    def test_local_degraded_without_proc_nfsd(self):
        # A machine with no /proc/fs/nfsd and no readable sources:
        # facts degrade to unknown, nothing crashes, and an
        # unpatched kernel with unknown nfsd returns UNKNOWN.
        with tempfile.TemporaryDirectory() as root:
            paths = dict(
                versions_path=os.path.join(root, "no", "versions"),
                modules_path=os.path.join(root, "no", "modules"),
                sys_module_dir=os.path.join(root, "no", "sys"),
                proc_fs_dir=os.path.join(root, "no", "procfs"),
            )
            instance, notes = checker.gather_local_facts(
                kernel_release="6.1.150", **paths
            )
            self.assertIsNone(instance["nfsd_running"])
            self.assertIsNone(instance["nfs_versions"])
            result = checker.evaluate(fact_notes=notes, **instance)
        self.assertEqual(result["verdict"], checker.VERDICT_UNKNOWN)
        joined = " ".join(result["reasons"])
        self.assertIn("degrades to unknown", joined)

    def test_local_real_machine_no_crash(self):
        instance, notes = checker.gather_local_facts()
        self.assertTrue(instance["kernel_version"])
        result = checker.evaluate(fact_notes=notes, **instance)
        self.assertIn(
            result["verdict"],
            (
                checker.VERDICT_EXPOSED, checker.VERDICT_AT_RISK,
                checker.VERDICT_NOT_EXPOSED,
                checker.VERDICT_NOT_AFFECTED, checker.VERDICT_PATCHED,
                checker.VERDICT_PATCHED_DISTRO, checker.VERDICT_UNKNOWN,
            ),
        )


class InventoryTests(unittest.TestCase):
    def test_exposed_sample_json(self):
        instances = checker.load_inventory_file(
            os.path.join(HERE, "samples", "exposed-inventory.json")
        )
        verdicts = [checker.evaluate(**row)["verdict"] for row in instances]
        self.assertEqual(len(verdicts), 3)
        self.assertTrue(
            all(v == checker.VERDICT_EXPOSED for v in verdicts)
        )

    def test_patched_sample_json_with_distro_backport(self):
        instances = checker.load_inventory_file(
            os.path.join(HERE, "samples", "patched-inventory.json")
        )
        verdicts = [checker.evaluate(**row)["verdict"] for row in instances]
        self.assertEqual(
            verdicts,
            [
                checker.VERDICT_PATCHED,
                checker.VERDICT_PATCHED_DISTRO,
                checker.VERDICT_PATCHED,
                checker.VERDICT_PATCHED_DISTRO,
            ],
        )

    def test_exposed_sample_csv_matches_json(self):
        instances = checker.load_inventory_file(
            os.path.join(HERE, "samples", "exposed-inventory.csv")
        )
        verdicts = [checker.evaluate(**row)["verdict"] for row in instances]
        self.assertEqual(len(verdicts), 3)
        self.assertTrue(
            all(v == checker.VERDICT_EXPOSED for v in verdicts)
        )

    def test_json_list_form_with_aliases(self):
        text = json.dumps([
            {"host": "a", "kernel": "6.1.193", "nfsd": "true"},
            {"host": "b", "kernel": "3.10.0", "nfsd": "true"},
        ])
        instances = checker.load_inventory_text(text)
        self.assertEqual(instances[0]["name"], "a")
        self.assertEqual(
            checker.evaluate(**instances[0])["verdict"],
            checker.VERDICT_PATCHED,
        )
        self.assertEqual(
            checker.evaluate(**instances[1])["verdict"],
            checker.VERDICT_NOT_AFFECTED,
        )

    def test_csv_text_with_aliases(self):
        text = (
            "host,kernel,nfsd,versions,reachability,distro_fix\n"
            "h-9,6.1.150,true,4.1;4.2,untrusted,unknown\n"
        )
        instances = checker.load_inventory_text(text)
        self.assertEqual(instances[0]["name"], "h-9")
        self.assertEqual(
            checker.evaluate(**instances[0])["verdict"],
            checker.VERDICT_EXPOSED,
        )

    def test_empty_inventory_rejected(self):
        with self.assertRaises(ValueError):
            checker.load_inventory_text("   ")

    def test_non_object_entry_rejected(self):
        with self.assertRaises(ValueError):
            checker.load_inventory_text(json.dumps([42]))


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = checker.main(argv)
        return code, buffer.getvalue()

    def test_cli_single_exposed_exit_1(self):
        code, out = self.run_cli([
            "--kernel", "6.1.150", "--nfsd", "true",
            "--nfs-versions", "4.0,4.1,4.2",
            "--reachability", "untrusted",
        ])
        self.assertEqual(code, 1)
        self.assertIn("VERDICT: EXPOSED", out)
        self.assertIn("nfsd4_check_resp_size", out)

    def test_cli_single_patched_exit_0(self):
        code, out = self.run_cli([
            "--kernel", "6.1.193", "--nfsd", "true",
            "--nfs-versions", "4.2", "--reachability", "untrusted",
        ])
        self.assertEqual(code, 0)
        self.assertIn("VERDICT: PATCHED", out)

    def test_cli_distro_backport_exit_0(self):
        code, out = self.run_cli([
            "--kernel", "6.1.192-3", "--nfsd", "true",
            "--nfs-versions", "4.1,4.2",
            "--reachability", "untrusted", "--distro-fix", "true",
        ])
        self.assertEqual(code, 0)
        self.assertIn("VERDICT: PATCHED-PER-DISTRO", out)

    def test_cli_at_risk_exit_0(self):
        code, out = self.run_cli([
            "--kernel", "6.1.150", "--nfsd", "true",
            "--nfs-versions", "4.1",
            "--reachability", "trusted-only",
        ])
        self.assertEqual(code, 0)
        self.assertIn("VERDICT: AT RISK", out)

    def test_cli_no_args_exit_2(self):
        code = checker.main([])
        self.assertEqual(code, 2)

    def test_cli_inventory_exposed_exit_1(self):
        code, out = self.run_cli([
            "--inventory",
            os.path.join(HERE, "samples", "exposed-inventory.json"),
        ])
        self.assertEqual(code, 1)
        self.assertIn("Summary: 3 host(s) checked.", out)
        self.assertIn("EXPOSED: 3", out)

    def test_cli_inventory_patched_exit_0(self):
        code, out = self.run_cli([
            "--inventory",
            os.path.join(HERE, "samples", "patched-inventory.json"),
        ])
        self.assertEqual(code, 0)
        self.assertIn("PATCHED: 2", out)
        self.assertIn("PATCHED-PER-DISTRO: 2", out)

    def test_cli_json_output_parseable(self):
        code, out = self.run_cli([
            "--kernel", "6.1.150", "--nfsd", "true",
            "--nfs-versions", "4.2", "--reachability", "untrusted",
            "--json",
        ])
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload[0]["verdict"], checker.VERDICT_EXPOSED)
        self.assertEqual(payload[0]["cve"], "CVE-2026-99362")

    def test_cli_local_mode_runs(self):
        code, out = self.run_cli(["--local", "--json"])
        self.assertIn(code, (0, 1))
        payload = json.loads(out)
        self.assertEqual(payload[0]["name"], "local")
        self.assertTrue(payload[0]["kernel_input"])

    def test_cli_missing_inventory_file_exit_2(self):
        code = checker.main(["--inventory", "/nonexistent/nope.json"])
        self.assertEqual(code, 2)


class LocalOnlyTests(unittest.TestCase):
    def test_no_network_or_process_modules(self):
        path = os.path.join(HERE, "nfs2root_check.py")
        with open(path, "r", encoding="utf-8") as handle:
            source = handle.read()
        for banned in ("socket", "urllib", "requests", "http.client",
                       "ftplib", "telnetlib", "subprocess"):
            self.assertNotIn("import " + banned, source, banned)
            self.assertNotIn("from " + banned, source, banned)
        self.assertNotIn("os.system", source)
        self.assertNotIn("popen", source.lower())

    def test_licensing_header_ovia_direct(self):
        path = os.path.join(HERE, "nfs2root_check.py")
        with open(path, "r", encoding="utf-8") as handle:
            head = handle.read(600)
        self.assertIn("Copyright (c) 2026 OVIA", head)
        self.assertIn("Licensed directly by OVIA", head)
        self.assertNotIn("PSICAN", head)


if __name__ == "__main__":
    unittest.main()
