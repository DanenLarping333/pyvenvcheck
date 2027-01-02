import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from test_pyvenvcheck import IS_WIN, TOOL_PATH, make_clean_venv, run_cli

spec = importlib.util.spec_from_file_location("review_pyvenvcheck", TOOL_PATH)
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)


def match_lib_dir(site, version):
    """Rename lib/python3.12 so the POSIX fixture agrees with its declared version."""
    if IS_WIN:
        return site
    target = site.parent.with_name("python" + ".".join(version.split(".")[:2]))
    if target != site.parent:
        site.parent.rename(target)
    return target / "site-packages"


class ReviewRegressions(unittest.TestCase):
    def test_parent_swap_cannot_be_accepted_as_scanned_input(self):
        with tempfile.TemporaryDirectory(prefix="pvc-race-review-") as td:
            base = Path(td)
            root = base / "venv"
            site = make_clean_venv(root, posix_layout=not IS_WIN)
            leaf = site / "race.pth"
            leaf.write_bytes(b"import inert_review_name\n")
            parent = root / ("Lib" if IS_WIN else "lib")
            moved = base / "moved-parent"
            real_stat, real_lstat = os.stat, os.lstat
            attempted = []
            swapped = []

            def inspect_then_swap(operation, path, *args, **kwargs):
                result = operation(path, *args, **kwargs)
                if os.fspath(path).replace("\\", "/").endswith("race.pth") and not attempted:
                    attempted.append(True)
                    try:
                        parent.rename(moved)
                    except PermissionError:
                        return result  # Windows directory handles deny rename.
                    swapped.append(True)
                    if IS_WIN:
                        subprocess.run(["cmd", "/c", "mklink", "/J", str(parent), str(moved)],
                                       check=True, capture_output=True)
                    else:
                        os.symlink(moved, parent)
                return result

            output = SimpleNamespace(buffer=io.BytesIO())
            errors = SimpleNamespace(buffer=io.BytesIO())
            try:
                with patch.object(tool.os, "stat", lambda p, *a, **k: inspect_then_swap(real_stat, p, *a, **k)), \
                     patch.object(tool.os, "lstat", lambda p, *a, **k: inspect_then_swap(real_lstat, p, *a, **k)), \
                     patch.object(tool.sys, "stdout", output), patch.object(tool.sys, "stderr", errors):
                    status = tool.main(["--json", str(root)])
                self.assertTrue(attempted, "the real filesystem race must be attempted")
                if swapped:
                    self.assertEqual(status, 2, output.buffer.getvalue())
                    import json
                    report = json.loads(output.buffer.getvalue())
                    self.assertFalse(report["coverage"]["complete"])
                    self.assertFalse(any(f["ruleId"] == "pth.executable-line" for f in report["findings"]))
                else:
                    self.assertEqual(status, 1)  # Original in-root import remains observable.
                self.assertEqual(errors.buffer.getvalue(), b"")
            finally:
                if swapped:
                    parent.rmdir() if IS_WIN else parent.unlink()
                    moved.rename(parent)

    def test_pth_rules_follow_declared_target_version_not_inspector(self):
        with tempfile.TemporaryDirectory(prefix="pvc-pth-epochs-") as td:
            cases = (
                # version, executable, strips leading, dot executable, version-dependent
                ("3.11.8", 0, False, False, True),
                ("3.12.3", 0, False, False, True),
                ("3.12.4", 2, False, False, True),
                ("3.13.0", 2, False, False, False),
                ("3.14.0", 2, False, False, False),
                ("3.15.0", 3, True, False, False),
            )
            for ver, expected_exec, strips_leading, dot_included, dependent in cases:
                with self.subTest(version=ver):
                    root = Path(td) / ver
                    site = make_clean_venv(root, posix_layout=not IS_WIN)
                    site = match_lib_dir(site, ver)
                    (root / "pyvenv.cfg").write_text(f"home = /usr/bin\nversion = {ver}\n", encoding="utf-8")
                    (site / "pkg").mkdir()
                    (site / "a.pth").write_text(" pkg\npackage\u2028import inert_review_name\n import inert_review_name\n", encoding="utf-8")
                    (site / "bom.pth").write_bytes(b"\xef\xbb\xbfimport inert_review_name\n")
                    (site / ".hidden.pth").write_bytes(b"import hidden_review_name\n")
                    result = run_cli(["--json", str(root)])
                    report = json.loads(result.stdout)
                    executable = [f for f in report["findings"] if f["ruleId"] == "pth.executable-line"]
                    self.assertEqual(len(executable), expected_exec, report)
                    flagged = any(f["ruleId"] == "pth.version-dependent-line" for f in report["findings"])
                    if not IS_WIN:  # Windows cannot verify the minor version, so it may flag more.
                        self.assertEqual(flagged, dependent, report)
                    self.assertEqual(result.returncode, 1 if expected_exec or flagged else 0)
                    reference = next(r for r in report["references"] if r["kind"] == "pth-path" and r["line"] == 1)
                    self.assertEqual(reference["resolutionStatus"], "present" if strips_leading else "missing")
                    self.assertEqual(reference["relativeTarget"].split("/")[-1], "pkg" if strips_leading else " pkg")
                    self.assertEqual(any(f["path"].endswith(".hidden.pth") for f in executable), dot_included)
            root = Path(td) / "unknown"
            site = make_clean_venv(root, posix_layout=not IS_WIN)
            (root / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
            (site / "a.pth").write_bytes(b" import inert_review_name\n")
            result = run_cli(["--json", str(root)])
            self.assertEqual(result.returncode, 2, result.stdout)
            self.assertFalse(json.loads(result.stdout)["coverage"]["complete"])

    def test_skipped_in_root_references_make_coverage_partial(self):
        with tempfile.TemporaryDirectory(prefix="pvc-reference-links-") as td:
            for surface in ("pth", "launcher"):
                with self.subTest(surface=surface):
                    root = Path(td).resolve() / surface
                    site = make_clean_venv(root, posix_layout=True)
                    target = root / "package"
                    target.mkdir()
                    (target / "python").write_bytes(b"inert interpreter metadata")
                    alias = site / "alias" if surface == "pth" else root / "bin" / "alias"
                    if IS_WIN:
                        subprocess.run(["cmd", "/c", "mklink", "/J", str(alias), str(target)],
                                       check=True, capture_output=True)
                    else:
                        os.symlink(target, alias)
                    try:
                        arguments = ["--json"]
                        if surface == "pth":
                            (site / "a.pth").write_bytes(b"alias\n")
                        else:
                            (root / "bin" / "tool").write_text("#!" + (alias / "python").as_posix() + "\n", encoding="utf-8", newline="\n")
                            arguments += ["--launcher", "bin/tool"]
                        report_run = run_cli([*arguments, str(root)])
                        report = json.loads(report_run.stdout)
                        self.assertEqual(report_run.returncode, 2, report)
                        self.assertFalse(report["coverage"]["complete"])
                        self.assertIn("symlink-skipped", report["coverage"]["reasonCodes"])
                    finally:
                        alias.rmdir() if IS_WIN else alias.unlink()

    def test_broken_pipe_returns_three_without_shutdown_traceback(self):
        process = subprocess.Popen([sys.executable, "-I", "-S", "-B", str(TOOL_PATH), "--help"],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        process.stdout.close()
        try:
            errors = process.stderr.read()
            self.assertEqual(process.wait(timeout=15), 3, errors)
            self.assertEqual(errors, b"")
        finally:
            process.stderr.close()
            if process.poll() is None:
                process.kill()
                process.wait()

    def test_launcher_hardlink_alias_is_not_metadata_disagreement(self):
        with tempfile.TemporaryDirectory(prefix="pvc-launcher-identity-") as td:
            for kind in ("alias", "different", "unproven"):
                with self.subTest(kind=kind):
                    root = Path(td).resolve() / kind
                    make_clean_venv(root, posix_layout=True)
                    other = root / "other"
                    other.mkdir()
                    interpreter = root / "bin" / "python3"
                    if kind != "unproven":
                        interpreter.write_bytes(b"inert interpreter")
                    alias = other / "alias"
                    if kind == "alias":
                        os.link(interpreter, alias)
                    else:
                        alias.write_bytes(b"inert interpreter")
                    (root / "bin" / "tool").write_text("#!" + alias.as_posix() + "\n", encoding="utf-8", newline="\n")
                    result = run_cli(["--json", "--launcher", "bin/tool", str(root)])
                    report = json.loads(result.stdout)
                    self.assertEqual(result.returncode, {"alias": 0, "different": 1, "unproven": 2}[kind], report)
                    self.assertEqual(any(f["ruleId"] == "launcher.metadata-disagreement" for f in report["findings"]), kind == "different")

    def test_root_replacement_does_not_switch_to_a_new_environment(self):
        with tempfile.TemporaryDirectory(prefix="pvc-root-swap-") as td:
            base = Path(td)
            root = base / "venv"
            site = make_clean_venv(root, posix_layout=not IS_WIN)
            moved = base / "moved-root"
            attempted, swapped = [], []
            real_stat, real_lstat = os.stat, os.lstat

            def inspect_then_replace(operation, path, *args, **kwargs):
                result = operation(path, *args, **kwargs)
                if os.fspath(path).replace("\\", "/").endswith("pyvenv.cfg") and not attempted:
                    attempted.append(True)
                    try:
                        root.rename(moved)
                    except PermissionError:
                        return result
                    swapped.append(True)
                    replacement_site = make_clean_venv(root, posix_layout=not IS_WIN)
                    (replacement_site / "unexpected.pth").write_bytes(b"import inert_replacement_name\n")
                return result

            output, errors = SimpleNamespace(buffer=io.BytesIO()), SimpleNamespace(buffer=io.BytesIO())
            with patch.object(tool.os, "stat", lambda p, *a, **k: inspect_then_replace(real_stat, p, *a, **k)), \
                 patch.object(tool.os, "lstat", lambda p, *a, **k: inspect_then_replace(real_lstat, p, *a, **k)), \
                 patch.object(tool.sys, "stdout", output), patch.object(tool.sys, "stderr", errors):
                status = tool.main(["--json", str(root)])
            self.assertTrue(attempted)
            report = json.loads(output.buffer.getvalue())
            self.assertFalse(any(f["ruleId"] == "pth.executable-line" for f in report["findings"]), report)
            self.assertEqual(status, 2 if swapped else 0)

    def test_output_stream_short_writes_and_failures_without_fileno(self):
        class Buffer(io.BytesIO):
            def __init__(self, mode):
                super().__init__()
                self.mode = mode
                self.flushed = False

            def write(self, data):
                if self.mode == "raise":
                    raise OSError("inert write failure")
                if self.mode == "zero":
                    return 0
                return super().write(data[:7])

            def flush(self):
                self.flushed = True
                if self.mode == "flush":
                    raise BrokenPipeError("inert flush failure")
                return super().flush()

        with tempfile.TemporaryDirectory(prefix="pvc-short-output-") as td:
            root = Path(td) / "venv"
            make_clean_venv(root, posix_layout=not IS_WIN)
            for mode in ("short", "zero", "raise", "flush"):
                with self.subTest(mode=mode):
                    buffer = Buffer(mode)
                    with patch.object(tool.sys, "stdout", SimpleNamespace(buffer=buffer)):
                        status = tool.main(["--json", str(root)])
                    self.assertEqual(status, 0 if mode == "short" else 3)
                    if mode == "short":
                        report = json.loads(buffer.getvalue())
                        self.assertEqual(report["exitCode"], 0)
                        self.assertTrue(buffer.getvalue().endswith(b"\n"))
                    elif mode in ("zero", "raise"):
                        self.assertFalse(buffer.flushed)

    def test_delayed_reader_receives_complete_large_json(self):
        with tempfile.TemporaryDirectory(prefix="pvc-delayed-reader-") as td:
            root = Path(td) / "venv"
            site = make_clean_venv(root, posix_layout=not IS_WIN)
            payload = b"import inert_review_name\n" * 512
            source = site / "a.pth"
            source.write_bytes(payload)
            process = subprocess.Popen([sys.executable, "-I", "-S", "-B", str(TOOL_PATH), "--json", str(root)],
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                time.sleep(0.05)
                output, errors = process.communicate(timeout=30)
                self.assertEqual(process.returncode, 1, errors)
                self.assertEqual(errors, b"")
                self.assertGreater(len(output), 65536)
                self.assertNotIn(b"\r", output)
                output.decode("ascii")
                report = json.loads(output)
                self.assertEqual(report["summary"]["findingCount"], 512)
                self.assertEqual(len(report["findings"]), 512)
                self.assertEqual(source.read_bytes(), payload)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()

    def test_r2_p2_1_dotdot_crossing_symlink_never_collapses_to_present(self):
        with tempfile.TemporaryDirectory(prefix="pvc-dotdot-link-") as td:
            base = Path(td).resolve()
            outside = base / "outside"
            outside.mkdir()
            for surface in ("pth", "launcher"):
                with self.subTest(surface=surface):
                    root = base / f"venv-{surface}"
                    site = make_clean_venv(root, posix_layout=True)
                    (site / "real_pkg").mkdir()
                    (root / "bin" / "python3").write_bytes(b"inert interpreter")
                    link = (site / "escape_link") if surface == "pth" else (root / "bin" / "escape_link")
                    if IS_WIN:
                        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)],
                                       check=True, capture_output=True)
                    else:
                        os.symlink(outside, link)
                    try:
                        args = ["--json"]
                        if surface == "pth":
                            (site / "a.pth").write_text("escape_link/../real_pkg\n", encoding="utf-8")
                        else:
                            shebang = f"#!{(root / 'bin' / 'escape_link').as_posix()}/../python3\n"
                            (root / "bin" / "tool").write_text(shebang, encoding="utf-8", newline="\n")
                            args += ["--launcher", "bin/tool"]
                        res = run_cli([*args, str(root)])
                        report = json.loads(res.stdout)
                        self.assertEqual(res.returncode, 2, report)
                        self.assertFalse(report["coverage"]["complete"])
                        self.assertIn("symlink-skipped", report["coverage"]["reasonCodes"])
                        target_refs = [r for r in report["references"] if r["kind"] in ("pth-path", "launcher-shebang")]
                        self.assertEqual(len(target_refs), 1, report)
                        self.assertEqual(target_refs[0]["resolutionStatus"], "symlink-skipped")
                    finally:
                        link.rmdir() if IS_WIN else link.unlink()

    def test_r2_p2_2_bin_symlink_or_listing_failure_marks_coverage_partial(self):
        with tempfile.TemporaryDirectory(prefix="pvc-bin-link-") as td:
            base = Path(td)
            outside = base / "outside"
            outside.mkdir()
            root = base / "venv"
            make_clean_venv(root, posix_layout=not IS_WIN)
            bin_dir = root / "bin"
            if bin_dir.exists():
                bin_dir.rmdir()
            if IS_WIN:
                subprocess.run(["cmd", "/c", "mklink", "/J", str(bin_dir), str(outside)],
                               check=True, capture_output=True)
            else:
                os.symlink(outside, bin_dir)
            try:
                res = run_cli(["--json", str(root)])
                report = json.loads(res.stdout)
                self.assertEqual(res.returncode, 2, report)
                self.assertFalse(report["coverage"]["complete"])
                self.assertIn("symlink-skipped", report["coverage"]["reasonCodes"])
            finally:
                bin_dir.rmdir() if IS_WIN else bin_dir.unlink()

    def test_r2_p3_1_issue_cap_overflow_records_inspection_limit(self):
        with tempfile.TemporaryDirectory(prefix="pvc-issue-cap-") as td:
            root = Path(td) / "venv"
            make_clean_venv(root, posix_layout=not IS_WIN)
            (root / "pyvenv.cfg").write_text("malformed_line\n" * 515, encoding="utf-8")
            res = run_cli(["--json", str(root)])
            report = json.loads(res.stdout)
            self.assertEqual(res.returncode, 2)
            self.assertEqual(report["summary"]["issueCount"], 512)
            self.assertIn("inspection-limit", report["coverage"]["reasonCodes"])

    def test_r2_p3_2_dot_prefixed_start_file_is_ignored_like_cpython_315(self):
        with tempfile.TemporaryDirectory(prefix="pvc-dot-start-") as td:
            root = Path(td) / "venv"
            site = make_clean_venv(root, posix_layout=not IS_WIN)
            (site / ".hidden.start").write_text("pkg.mod:init\n", encoding="utf-8")
            res = run_cli(["--json", str(root)])
            report = json.loads(res.stdout)
            self.assertEqual(res.returncode, 0, report)
            self.assertTrue(report["coverage"]["complete"])
            self.assertEqual(report["findings"], [])


    @unittest.skipIf(IS_WIN, "POSIX lib64 symlink policy; Windows junction coverage is separate")
    def test_r3_lib64_dedup_requires_a_proven_in_root_directory(self):
        with tempfile.TemporaryDirectory(prefix="pvc-r3-lib64-") as td:
            base = Path(td)
            root = base / "venv"
            make_clean_venv(root, posix_layout=True)
            (root / "subdir").mkdir()
            outside = base / "outside"
            outside.mkdir()
            os.symlink(outside, root / "escape_link")
            alias = root / "lib64"
            for target, expected_exit in (("lib", 0), ("./lib", 0), ("subdir/../lib", 0),
                                          ("missing_dir/../lib", 2), ("escape_link/../lib", 2)):
                with self.subTest(target=target):
                    os.symlink(target, alias)
                    try:
                        result = run_cli(["--json", str(root)])
                        report = json.loads(result.stdout)
                        self.assertEqual(result.returncode, expected_exit, report)
                        self.assertEqual(report["coverage"]["complete"], expected_exit == 0)
                        self.assertEqual(len([f for f in report["files"] if f["role"] == "site-directory"]), 1)
                        if expected_exit == 2:
                            self.assertIn("symlink-skipped", report["coverage"]["reasonCodes"])
                    finally:
                        alias.unlink()

    def test_r3_launcher_dot_components_cannot_cross_a_regular_file(self):
        cases = (("python3", 0, "present"), ("./python3", 0, "present"),
                 ("subdir/../python3", 0, "present"),
                 ("python3/../python3", 1, "not-a-directory"),
                 ("python3/.", 1, "not-a-directory"),
                 ("python3/", 1, "not-a-directory"),
                 ("python3/./../python3", 1, "not-a-directory"),
                 ("missing_dir/../python3", 1, "missing"))
        surfaces = ("shebang",) if IS_WIN else ("shebang", "interpreter-symlink")
        with tempfile.TemporaryDirectory(prefix="pvc-r3-launcher-dots-") as td:
            for surface in surfaces:
                for index, (target, expected_exit, expected_status) in enumerate(cases):
                    with self.subTest(surface=surface, target=target):
                        root = Path(td).resolve() / f"{surface}-{index}"
                        make_clean_venv(root, posix_layout=True)
                        bin_dir = root / "bin"
                        (bin_dir / "python3").write_bytes(b"inert interpreter metadata")
                        (bin_dir / "subdir").mkdir()
                        arguments = ["--json"]
                        if surface == "shebang":
                            (bin_dir / "tool").write_text("#!" + bin_dir.as_posix() + "/" + target + "\n", encoding="utf-8", newline="\n")
                            arguments += ["--launcher", "bin/tool"]
                            kind = "launcher-shebang"
                        else:
                            os.symlink(target, bin_dir / "python")
                            kind = "interpreter-symlink"
                        result = run_cli([*arguments, str(root)])
                        report = json.loads(result.stdout)
                        self.assertEqual(result.returncode, expected_exit, report)
                        self.assertTrue(report["coverage"]["complete"])
                        references = [r for r in report["references"] if r["kind"] == kind]
                        self.assertEqual(len(references), 1)
                        self.assertEqual(references[0]["resolutionStatus"], expected_status)
                        self.assertEqual(report["assessment"], "mismatch" if expected_exit else "consistent-with-observed-metadata")
                        self.assertEqual(any(f["ruleId"] == "launcher.missing-interpreter-reference" for f in report["findings"]), bool(expected_exit))

    def test_r4_invalid_alias_does_not_make_identity_comparison_partial(self):
        with tempfile.TemporaryDirectory(prefix="pvc-r4-invalid-alias-") as td:
            base = Path(td).resolve()
            outside = base / "outside"
            outside.mkdir()
            (outside / "python").write_bytes(b"inert external metadata")
            capability = base / "capability-link"
            try:
                os.symlink(outside / "python", capability)
            except OSError as exc:
                if IS_WIN and (getattr(exc, "winerror", None) in (1314, 50) or exc.errno in (1, 13, 22, 38, 95)):
                    self.skipTest(f"File symlink unavailable: {exc}")
                raise
            else:
                capability.unlink()

            cases = (("none", None, 1, True),
                     ("missing", "missing_dir/../python3", 1, True),
                     ("file-dotdot", "python3/../python3", 1, True),
                     ("file-dot", "python3/.", 1, True),
                     ("file-trailing", "python3/", 1, True),
                     ("external", str(outside / "python"), 2, False),
                     ("unresolved-prefix", "unresolved/../python3", 2, False))
            for case, target, expected_exit, expected_complete in cases:
                with self.subTest(case=case):
                    root = base / case
                    make_clean_venv(root, posix_layout=True)
                    bin_dir = root / "bin"
                    (bin_dir / "python3").write_bytes(b"inert standard interpreter")
                    (root / "other").mkdir()
                    alternate = root / "other" / "alternate"
                    alternate.write_bytes(b"inert different interpreter")
                    (bin_dir / "tool").write_text("#!" + alternate.as_posix() + "\n", encoding="utf-8", newline="\n")
                    if target is not None:
                        os.symlink(target, bin_dir / "python")
                    if case == "unresolved-prefix":
                        os.symlink(outside, bin_dir / "unresolved", target_is_directory=True)
                    result = run_cli(["--json", "--launcher", "bin/tool", str(root)])
                    report = json.loads(result.stdout)
                    self.assertEqual(result.returncode, expected_exit, report)
                    self.assertEqual(report["coverage"]["complete"], expected_complete)
                    rules = [f["ruleId"] for f in report["findings"]]
                    if expected_complete:
                        self.assertEqual(report["assessment"], "mismatch")
                        self.assertIn("launcher.metadata-disagreement", rules)
                        self.assertNotIn("unsupported-launcher", report["coverage"]["reasonCodes"])
                    else:
                        self.assertNotIn("launcher.metadata-disagreement", rules)
                        self.assertIn("unsupported-launcher", report["coverage"]["reasonCodes"])


class R5ReviewRegressions(unittest.TestCase):
    def test_r5_p1_1_python_312_patch_boundary_and_ambiguous_micro(self):
        with tempfile.TemporaryDirectory(prefix="pvc-r5-312-") as td:
            # 3.12 without patch level is ambiguous across 3.12.0-3.12.3 vs 3.12.4+: partial + conservative scan
            root = Path(td) / "v312"
            site = make_clean_venv(root, posix_layout=not IS_WIN)
            (root / "pyvenv.cfg").write_text("home = /usr/bin\nversion = 3.12\n", encoding="utf-8")
            (site / "bom.pth").write_bytes(b"\xef\xbb\xbfimport inert_review_name\n")
            (site / "sep.pth").write_text("pkg\u2028import inert_review_name\n", encoding="utf-8")
            res = run_cli(["--json", str(root)])
            report = json.loads(res.stdout)
            self.assertEqual(res.returncode, 2, report)
            self.assertIn("unsupported-layout", report["coverage"]["reasonCodes"])
            exec_lines = [f for f in report["findings"] if f["ruleId"] == "pth.executable-line"]
            self.assertEqual(len(exec_lines), 2, report)

    def test_r5_p1_2_windows_venv_root_pth_and_start_are_scanned(self):
        with tempfile.TemporaryDirectory(prefix="pvc-r5-winroot-") as td:
            root = Path(td) / "winvenv"
            make_clean_venv(root, posix_layout=False)
            (root / "root_hook.pth").write_bytes(b"import inert_root_hook\n")
            res = run_cli(["--json", str(root)])
            report = json.loads(res.stdout)
            self.assertEqual(res.returncode, 1, report)
            self.assertTrue(any(f["ruleId"] == "pth.executable-line" and f["path"] == "root_hook.pth"
                                for f in report["findings"]), report)

            (root / "root_hook.start").write_bytes(b"pkg:init\n")
            res2 = run_cli(["--json", str(root)])
            report2 = json.loads(res2.stdout)
            self.assertEqual(res2.returncode, 2, report2)
            self.assertTrue(any(f["ruleId"] == "startup.start-file-present" and f["path"] == "root_hook.start"
                                for f in report2["findings"]), report2)

    @unittest.skipUnless(IS_WIN, "Windows NTFS directory handle rename blocking probe")
    def test_r5_p1_3_windows_directory_guard_blocks_parent_rename(self):
        with tempfile.TemporaryDirectory(prefix="pvc-r5-winpin-") as td:
            base = Path(td)
            root = base / "venv"
            site = make_clean_venv(root, posix_layout=False)
            (site / "a.pth").write_bytes(b"pkg\n")
            moved_site = base / "moved-site"
            moved_root = base / "moved-root"
            root_real = os.path.realpath(str(root))
            root_id = tool.file_identity(os.lstat(root_real))
            with tool.GuardedPath(root_real, ["Lib", "site-packages", "a.pth"], root_id):
                with self.assertRaises(PermissionError):
                    site.rename(moved_site)
            with tool.GuardedPath(root_real, ["pyvenv.cfg"], root_id):
                with self.assertRaises(PermissionError):
                    root.rename(moved_root)
            self.assertTrue(site.exists())
            self.assertTrue(root.exists())
            self.assertFalse(moved_site.exists())
            self.assertFalse(moved_root.exists())

    def test_r5_p2_1_free_threaded_python_lib_dir_and_interp_are_scanned(self):
        with tempfile.TemporaryDirectory(prefix="pvc-r5-freethreaded-") as td:
            root = Path(td) / "venv"
            root.mkdir()
            (root / "pyvenv.cfg").write_text("home = /usr/bin\nversion = 3.14.0\n", encoding="utf-8")
            (root / "bin").mkdir()
            sp = root / "lib" / "python3.14t" / "site-packages"
            sp.mkdir(parents=True)
            (sp / "ft.pth").write_bytes(b"import inert_ft_name\n")
            res = run_cli(["--json", str(root)])
            report = json.loads(res.stdout)
            self.assertEqual(res.returncode, 1, report)
            self.assertTrue(any(f["path"] == "lib/python3.14t/site-packages/ft.pth"
                                and f["ruleId"] == "pth.executable-line"
                                for f in report["findings"]), report)
            if not IS_WIN:
                os.symlink(str(root / "bin" / "missing_314t"), root / "bin" / "python3.14t")
                res2 = run_cli(["--json", str(root)])
                report2 = json.loads(res2.stdout)
                self.assertTrue(any(f["path"] == "bin/python3.14t"
                                    and f["ruleId"] == "launcher.missing-interpreter-reference"
                                    for f in report2["findings"]), report2)

    def test_r5_p2_2_dotfile_pth_processed_before_3118_and_3122(self):
        with tempfile.TemporaryDirectory(prefix="pvc-r5-dotpth-") as td:
            cases = (
                ("3.11.7", True, 1),
                ("3.11.8", False, 1),  # patch level is only a claim: flagged version-dependent
                ("3.12.1", True, 1),
                ("3.12.2", False, 1),
                ("3.11", True, 1),
                ("3.12", True, 2),  # 3.12 without micro also flags unsupported-layout
            )
            for ver, expect_finding, expect_exit in cases:
                with self.subTest(version=ver):
                    root = Path(td) / f"v-{ver}"
                    site = make_clean_venv(root, posix_layout=not IS_WIN)
                    site = match_lib_dir(site, ver)
                    (root / "pyvenv.cfg").write_text(f"home = /usr/bin\nversion = {ver}\n", encoding="utf-8")
                    (site / ".evil.pth").write_bytes(b"import inert_dot_name\n")
                    res = run_cli(["--json", str(root)])
                    report = json.loads(res.stdout)
                    self.assertEqual(res.returncode, expect_exit, report)
                    found_dot = any(f["path"].endswith(".evil.pth") and f["ruleId"] == "pth.executable-line"
                                    for f in report["findings"])
                    self.assertEqual(found_dot, expect_finding, report)

    def test_r5_p3_1_crlf_shebang_is_unsupported_launcher(self):
        with tempfile.TemporaryDirectory(prefix="pvc-r5-crlf-") as td:
            root = Path(td).resolve() / "venv"
            make_clean_venv(root, posix_layout=True)
            py = root / "bin" / "python3"
            py.write_bytes(b"inert interpreter")
            (root / "bin" / "tool").write_bytes(f"#!{py.as_posix()}\r\nprint(1)\r\n".encode("utf-8"))
            res = run_cli(["--json", "--launcher", "bin/tool", str(root)])
            report = json.loads(res.stdout)
            self.assertEqual(res.returncode, 2, report)
            self.assertIn("unsupported-launcher", report["coverage"]["reasonCodes"])

    def test_r5_p3_2_root_symlink_with_trailing_slash_or_dot_is_rejected(self):
        with tempfile.TemporaryDirectory(prefix="pvc-r5-rootsym-") as td:
            base = Path(td)
            real = base / "real-venv"
            make_clean_venv(real, posix_layout=not IS_WIN)
            sym = base / "sym-venv"
            if IS_WIN:
                subprocess.run(["cmd", "/c", "mklink", "/J", str(sym), str(real)],
                               check=True, capture_output=True)
            else:
                os.symlink(real, sym)
            try:
                suffixes = ["", "/", "/."] if not IS_WIN else ["", "\\", "\\."]
                for suffix in suffixes:
                    with self.subTest(suffix=suffix):
                        res = run_cli(["--json", str(sym) + suffix])
                        self.assertEqual(res.returncode, 3, res.stdout)
                        report = json.loads(res.stdout)
                        self.assertEqual(report["fatalError"]["code"], "invalid-root")
            finally:
                sym.rmdir() if IS_WIN else sym.unlink()

    @unittest.skipIf(IS_WIN, "POSIX surrogate-escaped non-UTF-8 filename test")
    def test_r5_p3_3_non_utf8_filename_in_text_mode_does_not_crash(self):
        with tempfile.TemporaryDirectory(prefix="pvc-r5-nonutf8-") as td:
            root = Path(td) / "venv"
            site = make_clean_venv(root, posix_layout=True)
            bad_path = os.fsencode(site) + b"/\xff.pth"
            with open(bad_path, "wb") as handle:
                handle.write(b"import inert_bad_name\n")
            res = run_cli([str(root)])
            self.assertEqual(res.returncode, 1, res.stderr)
            self.assertEqual(res.stderr, b"")
            self.assertIn(b"pth.executable-line", res.stdout)

    @unittest.skipIf(IS_WIN, "POSIX backslash is a literal filename character, not a path separator")
    def test_r5_p3_4_posix_pth_backslash_is_literal_not_separator(self):
        with tempfile.TemporaryDirectory(prefix="pvc-r5-posix-bs-") as td:
            root = Path(td) / "venv"
            site = make_clean_venv(root, posix_layout=True)
            (site / "a\\b").mkdir()
            (site / "bs.pth").write_bytes(b"a\\b\n")
            res = run_cli(["--json", str(root)])
            report = json.loads(res.stdout)
            self.assertEqual(res.returncode, 0, report)
            refs = [r for r in report["references"] if r["kind"] == "pth-path"]
            self.assertEqual(len(refs), 1)
            self.assertEqual(refs[0]["resolutionStatus"], "present")
            self.assertEqual(refs[0]["relativeTarget"], "lib/python3.12/site-packages/a\\b")

    def test_r5_p3_5_reference_cap_limits_output_and_marks_partial(self):
        with tempfile.TemporaryDirectory(prefix="pvc-r5-refcap-") as td:
            root = Path(td) / "venv"
            site = make_clean_venv(root, posix_layout=not IS_WIN)
            (site / "many.pth").write_bytes(b"a\n" * 1200)
            res = run_cli(["--json", str(root)])
            report = json.loads(res.stdout)
            self.assertEqual(res.returncode, 2, report)
            self.assertIn("inspection-limit", report["coverage"]["reasonCodes"])
            self.assertLessEqual(len(report["references"]), 1024)

    @unittest.skipIf(IS_WIN or (hasattr(os, "geteuid") and os.geteuid() == 0),
                     "POSIX non-root 0111 execute-only ancestor traversal test")
    def test_r5_p3_6_posix_0711_ancestor_dir_succeeds(self):
        with tempfile.TemporaryDirectory(prefix="pvc-r5-0111-") as td:
            parent = Path(td) / "xonly"
            parent.mkdir()
            root = parent / "venv"
            make_clean_venv(root, posix_layout=True)
            os.chmod(parent, 0o111)
            try:
                res = run_cli(["--json", str(root)])
                report = json.loads(res.stdout)
                self.assertEqual(res.returncode, 0, report)
                self.assertTrue(report["coverage"]["complete"])
            finally:
                os.chmod(parent, 0o755)

    def test_r5_p3_7_json_internal_error_emits_single_json_object_on_stdout(self):
        with tempfile.TemporaryDirectory(prefix="pvc-r5-interr-") as td:
            root = Path(td) / "venv"
            make_clean_venv(root, posix_layout=not IS_WIN)
            output = SimpleNamespace(buffer=io.BytesIO())
            errors = SimpleNamespace(buffer=io.BytesIO())
            with patch.object(tool.Inspector, "run", side_effect=RuntimeError("boom")), \
                 patch.object(tool.sys, "stdout", output), \
                 patch.object(tool.sys, "stderr", errors):
                rc = tool.main(["--json", str(root)])
            self.assertEqual(rc, 3)
            self.assertEqual(errors.buffer.getvalue(), b"")
            report = json.loads(output.buffer.getvalue().decode("ascii"))
            self.assertEqual(report["fatalError"]["code"], "internal-error")
            self.assertEqual(report["exitCode"], 3)

    def test_r5_budget_caps_and_unknown_layout(self):
        with tempfile.TemporaryDirectory(prefix="pvc-r5-caps-") as td:
            base = Path(td)
            # Empty pyvenv.cfg without any site-packages dir -> unsupported-layout exit 2
            empty_layout = base / "no-sp"
            empty_layout.mkdir()
            (empty_layout / "pyvenv.cfg").write_text("", encoding="utf-8")
            r_empty = run_cli(["--json", str(empty_layout)])
            self.assertEqual(r_empty.returncode, 2, r_empty.stdout)
            self.assertIn("unsupported-layout", json.loads(r_empty.stdout)["coverage"]["reasonCodes"])

            # >128 .pth files -> inspection-limit exit 2
            v_pth = base / "many-pth"
            sp_pth = make_clean_venv(v_pth, posix_layout=not IS_WIN)
            for i in range(130):
                (sp_pth / f"f{i:03d}.pth").write_bytes(b"# comment\n")
            r_pth = run_cli(["--json", str(v_pth)])
            self.assertEqual(r_pth.returncode, 2, r_pth.stdout)
            self.assertIn("inspection-limit", json.loads(r_pth.stdout)["coverage"]["reasonCodes"])

            # >16 site-packages dirs -> inspection-limit exit 2
            v_sp = base / "many-sp"
            v_sp.mkdir()
            (v_sp / "pyvenv.cfg").write_text("home = /usr/bin\nversion = 3.12.3\n", encoding="utf-8")
            for i in range(17):
                (v_sp / "lib" / f"python3.{10 + i}" / "site-packages").mkdir(parents=True)
            r_sp = run_cli(["--json", str(v_sp)])
            self.assertEqual(r_sp.returncode, 2, r_sp.stdout)
            self.assertIn("inspection-limit", json.loads(r_sp.stdout)["coverage"]["reasonCodes"])

            # >32 --launcher args -> fatal invalid-arguments exit 3
            args = ["--json"]
            for i in range(33):
                args += ["--launcher", f"bin/tool{i}"]
            args.append(str(v_pth))
            r_launch = run_cli(args)
            self.assertEqual(r_launch.returncode, 3, r_launch.stdout)
            self.assertEqual(json.loads(r_launch.stdout)["fatalError"]["code"], "invalid-arguments")

            # >2 MiB total bytes across multiple 64 KiB .pth files -> inspection-limit exit 2
            v_bytes = base / "many-bytes"
            sp_bytes = make_clean_venv(v_bytes, posix_layout=not IS_WIN)
            chunk = b"# " + b"x" * (63 * 1024) + b"\n"
            for i in range(34):
                (sp_bytes / f"b{i:02d}.pth").write_bytes(chunk)
            r_bytes = run_cli(["--json", str(v_bytes)])
            self.assertEqual(r_bytes.returncode, 2, r_bytes.stdout)
            self.assertIn("inspection-limit", json.loads(r_bytes.stdout)["coverage"]["reasonCodes"])

    def test_r6_p3_1_embedded_cr_shebang_is_unsupported_launcher(self):
        with tempfile.TemporaryDirectory(prefix="pvc-r6-cr-") as td:
            root = Path(td).resolve() / "venv"
            make_clean_venv(root, posix_layout=True)
            py = root / "bin" / "python3"
            py.write_bytes(b"inert interpreter")
            (root / "bin" / "tool").write_bytes(f"#!{py.as_posix()}\r-x\nprint(1)\n".encode("utf-8"))
            res = run_cli(["--json", "--launcher", "bin/tool", str(root)])
            report = json.loads(res.stdout)
            self.assertEqual(res.returncode, 2, report)
            self.assertIn("unsupported-launcher", report["coverage"]["reasonCodes"])

    def test_r6_p3_2_empty_lib_dir_without_site_packages_is_unsupported_layout(self):
        with tempfile.TemporaryDirectory(prefix="pvc-r6-emptylib-") as td:
            root = Path(td).resolve() / "venv"
            root.mkdir()
            (root / "pyvenv.cfg").write_text("home = /usr/bin\nversion = 3.12.3\n", encoding="utf-8", newline="\n")
            (root / "lib").mkdir()
            res = run_cli(["--json", str(root)])
            report = json.loads(res.stdout)
            self.assertEqual(res.returncode, 2, report)
            self.assertIn("unsupported-layout", report["coverage"]["reasonCodes"])

    def test_r6_p3_3_reference_cap_stops_probing_remaining_path_lines(self):
        with tempfile.TemporaryDirectory(prefix="pvc-r6-refstop-") as td:
            root = Path(td).resolve() / "venv"
            site = make_clean_venv(root, posix_layout=not IS_WIN)
            (site / "many.pth").write_bytes(b"a\n" * 2000)
            calls = []
            orig = tool.Inspector.resolve_target_reference

            def counting_resolve(self_insp, raw_ref, base_rel_parts):
                calls.append(raw_ref)
                return orig(self_insp, raw_ref, base_rel_parts)

            output = SimpleNamespace(buffer=io.BytesIO())
            errors = SimpleNamespace(buffer=io.BytesIO())
            with patch.object(tool.Inspector, "resolve_target_reference", counting_resolve), \
                 patch.object(tool.sys, "stdout", output), \
                 patch.object(tool.sys, "stderr", errors):
                rc = tool.main(["--json", str(root)])
            self.assertEqual(rc, 2)
            # 1 for pyvenv.cfg home + at most MAX_REFERENCES (1024) path probes
            self.assertLessEqual(len(calls), 1025)
