"""The tests leave nothing behind in the temporary folder: each removes what it made, even when the process is stopped."""
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

from tests import support

REPO = support.REPO
# a slice of the suite that makes folders through the helper
SLICE = ("tests.test_contract_helpers", "tests.test_no_action")


def probe_class():
    """Two tests that are not collected by the runner, made here so only this file's tests run them."""
    class Probe(unittest.TestCase):
        made = None

        def test_makes_a_folder(self):
            folder = support.tmp()
            (folder / "h.json").write_text("{}", encoding="utf-8")
            Probe.made = folder
            self.assertTrue(folder.is_dir())

        def test_leaves_a_folder(self):
            tempfile.mkdtemp(dir=os.environ["TMPDIR"])

        def test_leaves_one_elsewhere(self):
            Probe.made = tempfile.mkdtemp(dir=Probe.elsewhere)

        def test_leaves_one_in_the_default_place(self):
            Probe.made = tempfile.mkdtemp()

        def test_leaves_a_file_and_a_temporary_directory_is_fine(self):
            import os as _os
            fd, Probe.made = tempfile.mkstemp(dir=Probe.elsewhere)
            _os.close(fd)
            with tempfile.TemporaryDirectory(dir=Probe.elsewhere):
                pass
    return Probe


class Private(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp(dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
        self.addCleanup(shutil.rmtree, self.work, True)
        patch = unittest.mock.patch.dict(os.environ, {"TMPDIR": self.work})
        patch.start()
        self.addCleanup(patch.stop)

    def probe(self, name):
        result = unittest.TestResult()
        self.Probe = probe_class()
        self.Probe(name).run(result)
        return result

    def test_a_folder_a_test_made_is_gone_when_the_test_ends(self):
        result = self.probe("test_makes_a_folder")
        self.assertTrue(result.wasSuccessful(), result.failures + result.errors)
        self.assertFalse(self.Probe.made.exists(), self.Probe.made)
        self.assertTrue(str(self.Probe.made).startswith(self.work), "the folder is made where TMPDIR says")
        self.assertEqual(os.listdir(self.work), [])

    def test_a_leak_outside_tmpdir_and_in_the_default_place_fails_and_is_removed(self):
        # TMPDIR is unset: the default place is the real temporary folder, which no listing of TMPDIR watches
        elsewhere = tempfile.mkdtemp(dir=self.work)
        for name in ("test_leaves_one_elsewhere", "test_leaves_one_in_the_default_place",
                     "test_leaves_a_file_and_a_temporary_directory_is_fine"):
            with self.subTest(name=name), unittest.mock.patch.dict(os.environ):
                os.environ.pop("TMPDIR", None)
                result = unittest.TestResult()
                self.Probe = probe_class()
                self.Probe.elsewhere = elsewhere
                try:
                    self.Probe(name).run(result)
                finally:
                    if self.Probe.made:
                        support._remove_leak(self.Probe.made)
                self.assertEqual(len(result.failures), 1, result.errors)
                self.assertIn("left in the temporary folder", result.failures[0][1])
                self.assertEqual(os.listdir(elsewhere), [])
                self.assertFalse(os.path.lexists(self.Probe.made))

    def test_a_test_that_leaves_an_entry_in_tmpdir_fails(self):
        result = self.probe("test_leaves_a_folder")
        self.assertEqual(len(result.failures), 1, result.errors)
        self.assertIn("left in TMPDIR", result.failures[0][1])

    def test_a_process_stopped_by_sigterm_removes_what_it_made(self):
        code = ("import os, signal\nfrom tests import support\n"
                "support.tmp()\nsupport.tmp()\nos.kill(os.getpid(), signal.SIGTERM)\n")
        done = subprocess.run([sys.executable, "-B", "-c", code], cwd=REPO, env={**os.environ, "PYTHONPATH": str(REPO)},
                              capture_output=True, timeout=60)
        self.assertEqual(done.returncode, 128 + signal.SIGTERM, done.stderr)
        self.assertEqual(os.listdir(self.work), [])

    def test_a_slice_of_the_suite_leaves_the_temporary_folder_empty(self):
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(REPO)}
        done = subprocess.run([sys.executable, "-B", "-m", "unittest", *SLICE], cwd=REPO, env=env,
                              capture_output=True, timeout=900)
        self.assertEqual(done.returncode, 0, done.stderr.decode("utf-8")[-2000:])
        self.assertEqual(os.listdir(self.work), [])

