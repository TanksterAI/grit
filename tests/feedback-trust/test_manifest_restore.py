"""The action's own package.json restore is not Claude's change.

For a pull request from an author without write access, the pinned claude-code-action puts the base branch's
command fields (name, bin, directories, workspaces) into package.json before Claude starts, and keeps the
pull request's copy under .claude-pr/. Run with: python3 -m unittest discover -s tests/feedback-trust
"""

import base64
import json
import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

WORKFLOW = Path(__file__).parents[2] / ".github/workflows/shared-claude-address-feedback.yml"

FAKE_GH = """#!/bin/sh
case "$*" in
  *vnd.github.diff*) echo "diff --git a/a.py b/a.py" ;;
  *) echo "${BASE_REF}" ;;
esac
"""


def step(name):
    lines = WORKFLOW.read_text().splitlines()
    start = lines.index(f"      - name: {name}")
    run = next(i for i in range(start, len(lines)) if lines[i] == "        run: |")
    block = []
    for line in lines[run + 1:]:
        if line and not line.startswith(" " * 10):
            break
        block.append(line)
    return textwrap.dedent("\n".join(block))


def manifest(**fields):
    """A package.json as the action writes it: JSON.stringify with two spaces and a newline."""
    return json.dumps(fields, indent=2) + "\n"


BASE = manifest(name="app", version="1.0.0", bin={"app": "cli.js"})
BRANCH = manifest(name="app", version="1.1.0", bin={"other": "x.js"}, workspaces=["sub"])
# The pull request's file with the base branch's command fields.
RESTORE = manifest(name="app", version="1.1.0", bin={"app": "cli.js"})


class ManifestRestore(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.temp = Path(tmp.name)
        self.dir = self.temp / "checkout"
        self.dir.mkdir()
        (self.temp / "gh").write_text(FAKE_GH)
        (self.temp / "gh").chmod(0o755)
        (self.temp / "gitconfig").write_text("")
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_GLOBAL=str(self.temp / "gitconfig"), GIT_CONFIG_NOSYSTEM="1",
                        PATH=f"{self.temp}:{os.environ['PATH']}", RUNNER_TEMP=str(self.temp),
                        GITHUB_WORKSPACE=str(self.dir), GITHUB_OUTPUT=str(self.temp / "output"),
                        REPO="o/r", PR="1", RESTORED=".claude CLAUDE.md", BASE_REF="main", DEFAULT_BRANCH="main")
        (self.temp / "feedback").mkdir()
        (self.temp / "feedback/feedback.json").write_text("{}")
        self.git("init", "-q", "-b", "main")

    def git(self, *args):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=self.dir,
                       env=self.env, check=True, capture_output=True)

    def write(self, files):
        for name, text in files.items():
            (self.dir / name).parent.mkdir(parents=True, exist_ok=True)
            (self.dir / name).write_text(text)

    def commit(self, files):
        self.write(files)
        self.git("add", "-A")
        self.git("commit", "-qm", "c", "--allow-empty")

    def run_step(self, name):
        return subprocess.run(["bash", "-c", step(name)], cwd=self.dir, env=self.env,
                              capture_output=True, text=True)

    def start(self, base, branch):
        """Commit the base branch and the pull request's, then take the record made before the action."""
        self.commit({"a.py": "start\n", **base})
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.git("checkout", "-qb", "fix/x")
        self.commit(branch)
        done = self.run_step("Hand Claude the snapshot")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

    def action_replaces(self, path, before, after):
        self.write({f".claude-pr/{path}": before, path: after})

    def handed_over(self):
        done = self.run_step("Collect the changes")
        self.log = done.stdout + done.stderr
        self.assertEqual(done.returncode, 0, self.log)
        files = json.loads((self.temp / "handoff/changes.json").read_text())["files"]
        return {f["path"]: base64.b64decode(f["content"]).decode() for f in files}

    def assert_not_handed_over(self):
        done = self.run_step("Collect the changes")
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn("::error title=Not handed over::", done.stdout + done.stderr)
        self.assertFalse((self.temp / "handoff/changes.json").exists())

    def test_the_restore_alone_is_not_a_change(self):
        self.start({"package.json": BASE}, {"package.json": BRANCH})
        self.action_replaces("package.json", BRANCH, RESTORE)
        self.assertEqual(self.handed_over(), {})
        self.assertIn("::notice", self.log)

    def test_other_edits_are_still_handed_over(self):
        self.start({"package.json": BASE}, {"package.json": BRANCH})
        self.action_replaces("package.json", BRANCH, RESTORE)
        self.write({"a.py": "fixed\n"})
        self.assertEqual(self.handed_over(), {"a.py": "fixed\n"})

    def test_a_replaced_manifest_changed_further_stops_the_run(self):
        self.start({"package.json": BASE}, {"package.json": BRANCH})
        for text in (RESTORE.replace("1.1.0", "1.2.0"), manifest(name="app", version="1.1.0", bin="y.js")):
            with self.subTest(text=text):
                self.action_replaces("package.json", BRANCH, text)
                self.assert_not_handed_over()

    def test_the_same_content_without_a_restore_is_an_edit(self):
        self.start({"package.json": BASE}, {"package.json": BRANCH})
        self.write({"package.json": RESTORE})
        self.assertEqual(self.handed_over(), {"package.json": RESTORE})

    def test_a_manifest_in_a_folder_that_is_new_on_the_branch_keeps_its_name(self):
        added = manifest(name="extra", bin="x.js", private=True)
        self.start({"package.json": BASE}, {"sub/package.json": added})
        self.action_replaces("sub/package.json", added, manifest(name="extra", private=True))
        self.assertEqual(self.handed_over(), {})

    def test_the_restore_can_come_from_the_default_branch(self):
        self.env["BASE_REF"] = "release"
        self.commit({"a.py": "start\n", "package.json": BASE})
        self.git("update-ref", "refs/remotes/origin/main", "HEAD")
        self.commit({"package.json": manifest(name="app", version="2.0.0")})
        self.git("update-ref", "refs/remotes/origin/release", "HEAD")
        self.git("checkout", "-qb", "fix/x")
        self.commit({"package.json": BRANCH})
        self.assertEqual(self.run_step("Hand Claude the snapshot").returncode, 0)
        self.action_replaces("package.json", BRANCH, RESTORE)
        self.assertEqual(self.handed_over(), {})

    def test_text_outside_ascii_is_matched(self):
        branch = json.dumps({"name": "app", "author": "Zoë ☃", "bin": "x.js", "files": [], "config": {}})
        self.start({"package.json": BASE}, {"package.json": "\ufeff" + branch})
        restore = ('{\n  "name": "app",\n  "author": "Zoë ☃",\n  "bin": {\n    "app": "cli.js"\n  },\n'
                   '  "files": [],\n  "config": {}\n}\n')
        self.action_replaces("package.json", "\ufeff" + branch, restore)
        self.assertEqual(self.handed_over(), {})


if __name__ == "__main__":
    unittest.main()
