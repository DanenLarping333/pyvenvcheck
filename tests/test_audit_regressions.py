import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_pyvenvcheck import IS_WIN, make_clean_venv, run_cli  # noqa: E402


def check(root, *args):
    result = run_cli(["--json", *args, str(root)])
    return result.returncode, json.loads(result.stdout)


def rules(report):
    return [f["ruleId"] for f in report["findings"]]


def set_cfg(root, version):
    (root / "pyvenv.cfg").write_text(f"home = /usr/bin\nversion = {version}\n", encoding="utf-8")


class AuditRegressions(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory(prefix="pvc-audit-")
        self.addCleanup(self._td.cleanup)
        self.base = Path(self._td.name).resolve()

    def venv(self, name="v", posix=not IS_WIN):
        root = self.base / name
        return root, make_clean_venv(root, posix_layout=posix)

    @unittest.skipIf(IS_WIN, "lib/pythonX.Y is the POSIX layout")
    def test_declared_version_cannot_override_lib_directory(self):
        cases = (
            ("3.13", "3.11.9", b"\xef\xbb\xbfimport inert\n"),
            ("3.13", "3.11.9", "x\u2028import inert\n".encode()),
            ("3.15", "3.11.9", b"  import inert\n"),
        )
        for index, (lib, declared, body) in enumerate(cases):
            with self.subTest(lib=lib, body=body):
                root = self.base / f"v{index}"
                site = root / "lib" / f"python{lib}" / "site-packages"
                site.mkdir(parents=True)
                set_cfg(root, declared)
                (site / "a.pth").write_bytes(body)
                code, report = check(root)
                self.assertEqual(code, 1, report)
                self.assertIn("pth.executable-line", rules(report))
                self.assertIn("venv.config-contradiction", rules(report))

    @unittest.skipIf(IS_WIN, "lib/pythonX.Y is the POSIX layout")
    def test_unverifiable_patch_level_is_not_clean(self):
        for name, body in (("a.pth", b"\xef\xbb\xbfimport inert\n"), (".a.pth", b"import inert\n")):
            with self.subTest(name=name):
                root, site = self.venv(f"m{len(name)}")
                set_cfg(root, "3.12.3")
                (site / name).write_bytes(body)
                code, report = check(root)
                self.assertEqual(code, 1, report)
                self.assertIn("pth.version-dependent-line", rules(report))

    def test_customize_module_in_windows_venv_root_is_reported(self):
        root, _ = self.venv("w", posix=False)
        (root / "sitecustomize.py").write_bytes(b"x = 1\n")
        code, report = check(root)
        self.assertIn("startup.customize-module-present", rules(report), report)
        self.assertNotEqual(code, 0)

    def test_customize_modules_are_reported(self):
        shapes = ("sitecustomize.py", "usercustomize.py", "sitecustomize.pyc",
                  "sitecustomize.cpython-312-x86_64-linux-gnu.so", "sitecustomize/__init__.py")
        for index, shape in enumerate(shapes):
            with self.subTest(shape=shape):
                root, site = self.venv(f"c{index}")
                (site / shape).parent.mkdir(exist_ok=True)
                (site / shape).write_bytes(b"x = 1\n")
                code, report = check(root)
                self.assertEqual(code, 1, report)
                self.assertIn("startup.customize-module-present", rules(report))

    @unittest.skipIf(IS_WIN, "POSIX interpreter symlink layout")
    def test_stock_symlinked_venv_is_complete(self):
        root, _ = self.venv()
        external = self.base / "base-python"
        external.write_bytes(b"inert")
        os.symlink(external, root / "bin" / "python3.12")
        os.symlink("python3.12", root / "bin" / "python3")
        os.symlink("python3.12", root / "bin" / "python")
        (root / "bin" / "pip").write_text(f"#!{(root / 'bin' / 'python').as_posix()}\n", encoding="utf-8")
        code, report = check(root, "--launcher", "bin/pip")
        self.assertEqual((code, report["issues"]), (0, []), report)

    @unittest.skipIf(IS_WIN, "POSIX interpreter symlink layout")
    def test_interpreter_alias_loop_and_dangling_are_reported(self):
        for index, target in enumerate(("python", "python3.99")):
            with self.subTest(target=target):
                root, _ = self.venv(f"l{index}")
                os.symlink(target, root / "bin" / "python3")
                os.symlink("python3", root / "bin" / "python")
                code, report = check(root)
                self.assertNotEqual(code, 0, report)
                self.assertIn("launcher.missing-interpreter-reference", rules(report))

    def test_scripts_only_and_missing_site_packages_are_partial(self):
        root = self.base / "s"
        (root / "Scripts").mkdir(parents=True)
        set_cfg(root, "3.12.9")
        self.assertEqual(check(root)[0], 2)
        root, _ = self.venv("t", posix=True)
        (root / "lib" / "python3.13").mkdir()
        self.assertEqual(check(root)[0], 2)

    def test_system_site_packages_is_noted(self):
        root, _ = self.venv()
        (root / "pyvenv.cfg").write_text("home = /usr/bin\ninclude-system-site-packages = true\nversion = 3.12.9\n", encoding="utf-8")
        self.assertIn("venv.system-site-packages", rules(check(root)[1]))

    def test_launcher_outside_root_needs_review(self):
        root, _ = self.venv()
        (root / "bin").mkdir(exist_ok=True)
        (root / "bin" / "pip").write_text("#!/tmp/evil/python\n", encoding="utf-8", newline="\n")
        code, report = check(root, "--launcher", "bin/pip")
        self.assertEqual(code, 1, report)
        self.assertIn("launcher.external-interpreter-reference", rules(report))


if __name__ == "__main__":
    unittest.main()
