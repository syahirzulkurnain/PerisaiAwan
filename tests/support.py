"""Shared helpers for PerisaiAwan unit tests.

The application targets Ubuntu. These tests run on any OS: POSIX-only
modules are replaced by inert stubs when unavailable, and every privileged
operation (subprocess, ownership, systemd, apt, passwd) is mocked. Passing
tests therefore do not constitute VPS integration validation.
"""

import io
import sys
import types
import shutil
import tempfile
import unittest

from pathlib import Path
from contextlib import redirect_stdout


def _install_stub(name, **attributes):
    if name in sys.modules:
        return

    try:
        __import__(name)
        return
    except ImportError:
        module = types.ModuleType(name)
        module.__dict__.update(attributes)
        sys.modules[name] = module


def _no_such_entry(*_arguments):
    raise KeyError("stub")


_install_stub("fcntl", LOCK_EX=2, flock=lambda *a: None)
_install_stub(
    "pwd",
    getpwnam=_no_such_entry,
    getpwuid=_no_such_entry,
    getpwall=lambda: [],
)
_install_stub("grp", getgrnam=_no_such_entry, getgrgid=_no_such_entry)

ROOT = Path(__file__).resolve().parents[1]

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


class Completed:
    """Minimal subprocess.CompletedProcess replacement."""

    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class Account:
    def __init__(self, name, uid, home):
        self.pw_name = name
        self.pw_uid = uid
        self.pw_gid = uid
        self.pw_dir = str(home)


class Inputs:
    """Scripted replacement for console.input; records prompts."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.prompts = []

    def __call__(self, prompt=""):
        self.prompts.append(prompt)

        if not self.answers:
            raise AssertionError(f"Unexpected prompt: {prompt}")

        return self.answers.pop(0)


class TempDirTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="perisaiawan-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)


def quiet(function, *arguments, **keywords):
    """Run function while discarding console output; return its result."""
    with redirect_stdout(io.StringIO()):
        return function(*arguments, **keywords)
