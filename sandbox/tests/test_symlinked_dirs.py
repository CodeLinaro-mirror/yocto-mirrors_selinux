"""Check that sandbox does not follow a symbolic link to a -H, -T or -R directory.

A program of a sandbox can replace a directory that is below one it was
given, such as a -T directory below the -H directory, with a symbolic link to
another directory of the user. The next sandbox that was given the same
directories copied its files to where the link led and relabeled everything
there, before seunshare got to refuse the link.
"""
import importlib.machinery
import importlib.util
import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
CONTEXT = "user_u:object_r:sandbox_file_t:s0:c1,c2"


def load_sandbox():
    try:
        import sepolicy  # noqa: F401
    except ImportError:
        # sandbox imports it for the names of the sandbox types, which
        # nothing here asks for, and it needs setools, which may be missing
        sys.modules["sepolicy"] = types.ModuleType("sepolicy")
    path = os.path.join(HERE, "..", "sandbox")
    loader = importlib.machinery.SourceFileLoader("sandbox_script", path)
    spec = importlib.util.spec_from_loader("sandbox_script", loader)
    module = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    loader.exec_module(module)
    return module


class SymlinkedDirsTests(unittest.TestCase):
    def setUp(self):
        self.sandbox = load_sandbox()
        self.dir = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        # the directories of an earlier sandbox, its /tmp below its home
        self.home = os.path.join(self.dir, "sandbox")
        self.tmp = os.path.join(self.home, "tmp")
        # a directory of the user, and a file to copy
        self.mine = os.path.join(self.dir, "bashrc.d")
        self.src = os.path.join(self.dir, "src")
        for path in (self.home, self.tmp, self.mine, self.src):
            os.mkdir(path, 0o700)
        with open(os.path.join(self.mine, "aliases"), "w") as f:
            f.write("alias ll='ls -l'\n")
        self.file = os.path.join(self.src, "tool.sh")
        with open(self.file, "w") as f:
            f.write("echo tool\n")
        # what the program of that sandbox has done
        os.rename(self.tmp, self.tmp + ".away")
        os.symlink(self.mine, self.tmp)
        self.cwd = os.getcwd()
        self.addCleanup(os.chdir, self.cwd)

    def labeled(self):
        "What chcon() has selinux.chcon() label: the directories, by name"
        labeled = []

        def chcon(path, context, recursive=False):
            self.assertEqual((context, recursive), (CONTEXT, True))
            labeled.append(os.path.realpath(path))

        return labeled, mock.patch.object(self.sandbox.selinux, "chcon", chcon)

    def test_option(self):
        "Verify that a directory reached through a symbolic link is not accepted"
        sandbox = self.sandbox.Sandbox.__new__(self.sandbox.Sandbox)
        option = types.SimpleNamespace(dest="tmpdir")

        def validdir(value):
            parser = types.SimpleNamespace(values=types.SimpleNamespace())
            sandbox._Sandbox__validdir(option, "-T", value, parser)
            return parser.values.tmpdir

        os.chdir(self.dir)
        for value in (self.tmp, self.tmp + "/", "sandbox/tmp",
                      os.path.join(self.tmp, "..", "sandbox"),
                      os.path.join(self.dir, "link", "tmp.away")):
            if "link" in value:
                os.symlink(self.home, os.path.join(self.dir, "link"))
            with self.subTest(value=value):
                with self.assertRaisesRegex(IOError, "symbolic link"):
                    validdir(value)
        # what is not there is still not found
        with self.assertRaisesRegex(IOError, "not found"):
            validdir(os.path.join(self.dir, "missing"))
        # A directory is taken, under one name for every later use.
        for value in (self.home, self.home + "/", "sandbox", "./sandbox/../sandbox",
                      os.path.join(self.tmp + ".away", "..")):
            with self.subTest(value=value):
                self.assertEqual(validdir(value), self.home)
        self.assertEqual(validdir("sandbox/tmp.away"), self.tmp + ".away")
        self.assertEqual(validdir("/"), "/")

    def test_copy(self):
        "Verify that nothing is copied to where a symbolic link leads"
        fd = os.open(self.file, self.sandbox.O_PATH | os.O_NOFOLLOW)
        self.addCleanup(os.close, fd)
        link = os.path.join(self.dir, "link")
        os.symlink(self.home, link)
        # the directory itself, and a name on the way to it
        for dest in (self.tmp, os.path.join(link, "tmp.away")):
            with self.subTest(dest=dest):
                with self.assertRaises(OSError):
                    self.sandbox.copyfile(self.file, fd, self.src, dest)
        self.assertEqual(os.listdir(self.mine), ["aliases"])
        self.assertEqual(os.listdir(self.tmp + ".away"), [])
        # ... and it is to the directory
        self.sandbox.copyfile(self.file, fd, self.src, self.tmp + ".away")
        self.assertEqual(os.listdir(self.tmp + ".away"), ["tool.sh"])

    def test_create(self):
        "Verify that no file is made where a symbolic link leads"
        with open(os.path.join(self.mine, ".sandboxrc"), "w") as f:
            f.write("mine\n")
        with self.assertRaises(OSError):
            self.sandbox.create_file(os.path.join(self.tmp, ".sandboxrc"))
        with open(os.path.join(self.mine, ".sandboxrc")) as f:
            self.assertEqual(f.read(), "mine\n")
        # ... and one is made in the directory, in place of what is there
        name = os.path.join(self.home, ".sandboxrc")
        os.symlink(os.path.join(self.mine, ".sandboxrc"), name)
        with self.sandbox.create_file(name) as f:
            f.write("new\n")
        self.assertFalse(os.path.islink(name))
        with open(os.path.join(self.mine, ".sandboxrc")) as f:
            self.assertEqual(f.read(), "mine\n")

    def test_label(self):
        "Verify that nothing is relabeled where a symbolic link leads"
        labeled, patch = self.labeled()
        with patch:
            with self.assertRaises(OSError):
                self.sandbox.chcon(self.tmp, CONTEXT)
            self.assertEqual(labeled, [])
            self.sandbox.chcon(self.home, CONTEXT)
            self.assertEqual(labeled, [self.home])


if __name__ == "__main__":
    unittest.main()
