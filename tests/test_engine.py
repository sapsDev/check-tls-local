"""Optional testssl.sh grading. Tests never call Git, Bash or the network."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from checktls import engine as scan


class EngineTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.config = dict(
            explicit_path=None,
            cache_dir=self.folder / "cache",
            repository="https://example.invalid/engine.git",
            branch="stable",
            update_policy="always",
            require_update=False,
        )
        run = patch.object(scan, "run_command", side_effect=AssertionError("external command"))
        self.run = run.start()
        self.addCleanup(run.stop)

    def test_native_windows_has_actionable_error_before_update(self):
        with patch.object(sys, "platform", "win32"), self.assertRaisesRegex(scan.ScanError, "WSL"):
            scan.provision_testssl(**self.config)
        self.run.assert_not_called()
        self.assertFalse(self.config["cache_dir"].exists())

    def test_lockf_only_build_unlocks_after_error(self):
        lock = Mock()
        fallback = SimpleNamespace(LOCK_EX=2, LOCK_UN=8, lockf=lock)
        with patch.object(scan, "fcntl", fallback), self.assertRaisesRegex(ValueError, "abort"):
            with scan.testssl_cache_lock(self.folder):
                raise ValueError("abort")
        self.assertEqual([call.args[1] for call in lock.call_args_list], [2, 8])

    def test_missing_git_is_a_controlled_failure(self):
        self.run.side_effect = FileNotFoundError()
        with self.assertRaisesRegex(scan.ScanError, "Git"):
            scan.remote_branch_commit(self.config["repository"], "stable")

    def test_unexpected_revision_never_runs_checkout(self):
        script = self.folder / "testssl.sh"
        script.write_text("unused", encoding="utf-8")
        with patch.object(scan, "git_output", return_value="a" * 40):
            with self.assertRaisesRegex(scan.ScanError, "revision"):
                scan.validate_testssl_checkout(self.folder, expected_commit="b" * 40)
        self.run.assert_not_called()

    def test_reject_option_injection_before_provisioning(self):
        with patch.object(sys, "platform", "linux"):
            for value in ["--upload-pack=other", "ext::other", "", "name\n"]:
                with (
                    self.subTest(value=value),
                    self.assertRaisesRegex(scan.ScanError, "repository"),
                ):
                    scan.provision_testssl(**dict(self.config, repository=value))
        self.run.assert_not_called()

    @unittest.skipUnless(os.name == "posix", "Unix-only cache")
    def test_failed_update_never_claims_a_fresh_check(self):
        baseline = scan.TestsslEngine(path="unused", source="managed-cache", commit="a" * 40)
        with (
            patch.object(scan, "cached_testssl_engine", return_value=baseline),
            patch.object(scan, "remote_branch_commit", return_value="b" * 40),
            patch.object(scan, "_install_testssl", side_effect=OSError("disk full")),
        ):
            engine = scan.provision_testssl(**self.config)
            self.assertIs(engine, baseline)
            self.assertIn("disk full", engine.update_warning)
            self.assertFalse((self.config["cache_dir"] / ".last-update-check").exists())
            with self.assertRaisesRegex(scan.ScanError, "disk full"):
                scan.provision_testssl(**dict(self.config, require_update=True))

    @unittest.skipUnless(os.name == "posix", "Unix-only cache")
    def test_cache_rejects_pointer_outside_managed_versions(self):
        script = self.folder / "testssl.sh"
        script.write_text("unused", encoding="utf-8")
        script.chmod(0o700)
        cache = self.config["cache_dir"]
        cache.mkdir()
        (cache / "current").symlink_to(self.folder)
        self.assertIsNone(scan.cached_testssl_engine(cache, "stable", self.config["repository"]))
        self.run.assert_not_called()

    def test_invalid_engine_output(self):
        def emit(args, **kwargs):
            report = Path(args[args.index("--jsonfile-pretty") + 1])
            report.write_bytes(b"\xff")
            return subprocess.CompletedProcess(args, 0, "", "")

        self.run.side_effect = emit
        result = scan.run_testssl(
            "example.invalid",
            443,
            testssl_path="unused",
            mode="rating",
            timeout=5,
            assume_http=True,
            one_address=False,
            keep_json_dir=None,
            rating_only_supported=True,
        )
        self.assertIn("Cannot parse", result.scan_error)


if __name__ == "__main__":
    unittest.main()
