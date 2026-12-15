"""The scheduled pipeline before the first release: ends green with a notice, builds nothing.

Runs the real run script of the "Get and verify the previous signed release" step with bash and a stub gh.
"""
import os
import re
import subprocess
import unittest

from tests.helpers import REPO, tmpdir
from tests.test_qa_fixes import SignAndReleaseBase, HAVE_SSH

WORKFLOW = os.path.join(REPO, ".github", "workflows", "pipeline.yml")
STEP = "Get and verify the previous signed release"

STUB_GH = r'''#!/bin/bash
echo "$*" >> "$STUB_GH_LOG"
case "$1 $2" in
  "release view") echo "${STUB_VIEW_ERR:-release not found}" >&2; exit 1 ;;
  "release list")
    [ -n "${STUB_LIST_FAIL:-}" ] && { echo "HTTP 502" >&2; exit 1; }
    echo "${STUB_LIST:-[]}"; exit 0 ;;
esac
echo "unexpected gh call: $*" >&2; exit 99
'''


def steps():
    with open(WORKFLOW, encoding="utf-8") as f:
        txt = f.read()
    return re.split(r"(?m)^      - ", txt)[1:]


def step_text(name):
    for p in steps():
        if ("name: " + name + "\n") in p:
            return p
    raise AssertionError("step not found: " + name)


def run_script(step):
    m = re.search(r"(?ms)^        run: \|\n(.*?)\Z", step)
    return "\n".join(l[10:] for l in m.group(1).splitlines()) + "\n"


class TestAwaitingBootstrap(unittest.TestCase):
    NOTICE = ("::notice::Awaiting bootstrap release: no signed release has been published yet; "
              "nothing to build.")

    def setUp(self):
        self.tmp = tmpdir(self)
        self.bin = os.path.join(self.tmp, "bin")
        os.makedirs(self.bin)
        gh = os.path.join(self.bin, "gh")
        with open(gh, "w") as f:
            f.write(STUB_GH)
        os.chmod(gh, 0o755)
        self.work = os.path.join(self.tmp, "w")
        os.makedirs(self.work)
        self.script = run_script(step_text(STEP))

    def run_step(self, bootstrap="", **extra):
        out_file = os.path.join(self.tmp, "out")
        open(out_file, "w").close()
        env = {"PATH": self.bin + os.pathsep + os.environ["PATH"], "HOME": self.tmp,
               "GITHUB_REPOSITORY": "o/r", "GITHUB_OUTPUT": out_file, "GH_TOKEN": "x",
               "BOOTSTRAP": bootstrap, "STUB_GH_LOG": os.path.join(self.tmp, "gh.log")}
        env.update(extra)
        p = subprocess.run(["bash", "-c", self.script], cwd=self.work, env=env,
                           capture_output=True, text=True, timeout=60)
        with open(out_file) as f:
            outputs = f.read()
        return p.returncode, p.stdout + p.stderr, outputs

    def test_scheduled_no_release_is_awaiting(self):
        rc, out, outputs = self.run_step("")
        self.assertEqual(rc, 0, out)
        self.assertIn(self.NOTICE, out)
        self.assertEqual(outputs.strip(), "mode=awaiting")

    def test_dispatch_bootstrap_false_is_awaiting(self):
        rc, out, outputs = self.run_step("false")
        self.assertEqual(rc, 0, out)
        self.assertIn(self.NOTICE, out)
        self.assertEqual(outputs.strip(), "mode=awaiting")

    def test_other_releases_without_pointer_fails(self):
        rc, out, outputs = self.run_step("", STUB_LIST='[{"tagName":"kt-20261127T000000Z"}]')
        self.assertEqual(rc, 1, out)
        self.assertNotIn("Awaiting", out)
        self.assertEqual(outputs, "")

    def test_view_network_error_fails(self):
        rc, out, outputs = self.run_step("", STUB_VIEW_ERR="HTTP 502: Bad Gateway")
        self.assertEqual(rc, 1, out)
        self.assertNotIn("Awaiting", out)
        self.assertEqual(outputs, "")

    def test_list_failure_fails(self):
        rc, out, outputs = self.run_step("", STUB_LIST_FAIL="1")
        self.assertEqual(rc, 1, out)
        self.assertNotIn("Awaiting", out)
        self.assertEqual(outputs, "")

    def test_bootstrap_true_builds_in_bootstrap_mode(self):
        rc, out, outputs = self.run_step("true")
        self.assertEqual(rc, 0, out)
        self.assertEqual(outputs.strip(), "mode=bootstrap")
        self.assertNotIn("Awaiting", out)

    def test_later_steps_are_skipped_when_awaiting(self):
        cond = "if: steps.prev.outputs.mode != 'awaiting'"
        for name in ("Build unsigned release files", "Pipeline health check"):
            with self.subTest(step=name):
                self.assertIn(cond, step_text(name))
        upload = [p for p in steps() if "actions/upload-artifact@" in p]
        self.assertEqual(len(upload), 1)
        self.assertIn(cond, upload[0])

    def test_workflow_stays_read_only_without_secrets(self):
        with open(WORKFLOW, encoding="utf-8") as f:
            txt = f.read()
        self.assertIn("permissions:\n  contents: read\n", txt)
        self.assertNotIn("secrets.", txt)


@unittest.skipUnless(HAVE_SSH, "ssh-keygen not installed")
class TestSigningStillNeedsPreviousRelease(SignAndReleaseBase):
    def test_no_live_release_without_bootstrap_refused(self):
        rc, out = self.run_script("--from-dir", self.unsigned, "--accept-breaker")
        self.assertEqual(rc, 1, out)
        self.assertIn("no live release found", out)
        with open(self.log) as f:
            self.assertNotIn("create", f.read())


if __name__ == "__main__":
    unittest.main()
