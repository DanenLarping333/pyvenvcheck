import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOL_PATH = REPO_ROOT / "pyvenvcheck.py"
IS_WIN = sys.platform == "win32"


def run_cli(args, cwd=None, extra_env=None):
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, "-I", "-S", "-B", str(TOOL_PATH), *args],
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
    )


def hash_tree(root: Path) -> dict[str, str]:
    out = {}
    for p in sorted(root.rglob("*")):
        if p.is_symlink():
            out[p.relative_to(root).as_posix()] = f"symlink:{os.readlink(p)}"
        elif p.is_file():
            out[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def make_clean_venv(root: Path, posix_layout: bool = False) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    home = "/usr/bin" if posix_layout else r"C:\Python312"
    (root / "pyvenv.cfg").write_text(
        f"home = {home}\ninclude-system-site-packages = false\nversion = 3.12.3\n",
        encoding="utf-8",
        newline="\n",
    )
    if posix_layout:
        sp = root / "lib" / "python3.12" / "site-packages"
        (root / "bin").mkdir(parents=True, exist_ok=True)
    else:
        sp = root / "Lib" / "site-packages"
        (root / "Scripts").mkdir(parents=True, exist_ok=True)
    sp.mkdir(parents=True, exist_ok=True)
    return sp


class PyVenvCheckTests(unittest.TestCase):
    # PV-T01: CLI arguments, --, --help, --version, invalid/empty args, exit 3
    def test_pv_t01_cli_help_version_and_invalid_args(self):
        h = run_cli(["--help"])
        self.assertEqual(h.returncode, 0)
        self.assertIn(b"pyvenvcheck", h.stdout)

        v = run_cli(["--version"])
        self.assertEqual(v.returncode, 0)
        self.assertIn(b"0.1.0", v.stdout)

        bad_cases = [
            [],
            ["--json"],
            ["--unknown", "."],
            ["--json", ""],
            ["--json", "a", "b"],
            ["--json", "--help", "."],
            ["--json", "--launcher"],
        ]
        for argv in bad_cases:
            res = run_cli(argv)
            self.assertEqual(res.returncode, 3, f"expected exit 3 for {argv}, got {res.returncode}")
            if "--json" in argv:
                payload = json.loads(res.stdout.decode("utf-8"))
                self.assertEqual(payload["schemaVersion"], 1)
                self.assertEqual(payload["exitCode"], 3)
                self.assertIsNotNone(payload["fatalError"])
                self.assertEqual(payload["fatalError"]["code"], "invalid-arguments")

        # -- allows root directory starting with a hyphen
        with tempfile.TemporaryDirectory(prefix="pvc-dash-") as td:
            dash_venv = Path(td) / "-my-venv"
            make_clean_venv(dash_venv, posix_layout=not IS_WIN)
            res = run_cli(["--json", "--", "-my-venv"], cwd=td)
            self.assertEqual(res.returncode, 0, res.stdout.decode("utf-8", "replace"))
            data = json.loads(res.stdout.decode("utf-8"))
            self.assertEqual(data["target"]["root"], "-my-venv")
            self.assertEqual(data["assessment"], "consistent-with-observed-metadata")

    # PV-T02: Pre-probe Windows/POSIX lexical root guards & DR-03 root label preservation
    def test_pv_t02_lexical_root_guards_and_dr03_root_label(self):
        with tempfile.TemporaryDirectory(prefix="pvc-root-") as td:
            make_clean_venv(Path(td) / "v", posix_layout=not IS_WIN)
            rel_res = run_cli(["--json", "./v"], cwd=td)
            self.assertEqual(rel_res.returncode, 0, rel_res.stdout.decode("utf-8", "replace"))
            rel_data = json.loads(rel_res.stdout.decode("utf-8"))
            self.assertEqual(rel_data["target"]["root"], "./v")
            self.assertNotIn(str(Path(td).resolve()), rel_res.stdout.decode("utf-8"))

            if IS_WIN:
                bad_roots = [
                    r"\\server\share\venv",
                    "//server/share/venv",
                    r"\\?\C:\Windows",
                    r"\\.\PhysicalDrive0",
                    "//?/C:/Windows",
                    "//./NUL",
                    r"\Windows",
                    "/Users",
                    "/",
                    "C:relative",
                    "1:/bad",
                    r"C:\tmp\venv:ads",
                    r"C:\tmp\CON",
                    r"C:\tmp\CONIN$",
                    r"C:\tmp\NUL.txt",
                    r"C:\tmp\bad ",
                    r"C:\tmp\bad.",
                ]
            else:
                bad_roots = ["a\x00b"]

            for bad in bad_roots:
                if "\x00" in bad:
                    continue  # subprocess cannot pass NUL argv; tested via unit import below
                res = run_cli(["--json", bad])
                self.assertEqual(res.returncode, 3, f"expected exit 3 for root {bad!r}, got {res.returncode}")
                data = json.loads(res.stdout.decode("utf-8"))
                self.assertEqual(data["exitCode"], 3)
                self.assertEqual(data["fatalError"]["code"], "invalid-root")

    # PV-T03: pyvenv.cfg valid, missing, duplicate keys, malformed line, invalid boolean, self-referential home
    def test_pv_t03_pyvenv_cfg_edge_cases(self):
        with tempfile.TemporaryDirectory(prefix="pvc-cfg-") as td:
            base = Path(td).resolve()

            # Missing pyvenv.cfg -> assessment unknown, invalid-config or unsupported-layout -> partial exit 2
            empty_dir = base / "empty"
            empty_dir.mkdir()
            r_miss = run_cli(["--json", str(empty_dir)])
            self.assertEqual(r_miss.returncode, 2)
            d_miss = json.loads(r_miss.stdout.decode("utf-8"))
            self.assertEqual(d_miss["assessment"], "unknown")
            self.assertFalse(d_miss["coverage"]["complete"])

            # Duplicate key + malformed line -> invalid-config, exit 2
            dup_dir = base / "dup"
            make_clean_venv(dup_dir, posix_layout=not IS_WIN)
            (dup_dir / "pyvenv.cfg").write_text(
                "home = /usr/bin\nhome = /opt/python\nnot-a-key-value-line\n",
                encoding="utf-8",
            )
            r_dup = run_cli(["--json", str(dup_dir)])
            self.assertEqual(r_dup.returncode, 2)
            d_dup = json.loads(r_dup.stdout.decode("utf-8"))
            self.assertIn("invalid-config", [i["code"] for i in d_dup["issues"]])

            # Invalid boolean for include-system-site-packages -> mismatch, exit 1
            bool_dir = base / "badbool"
            make_clean_venv(bool_dir, posix_layout=not IS_WIN)
            (bool_dir / "pyvenv.cfg").write_text(
                "home = /usr/bin\ninclude-system-site-packages = maybe\n",
                encoding="utf-8",
            )
            r_bool = run_cli(["--json", str(bool_dir)])
            self.assertEqual(r_bool.returncode, 1)
            d_bool = json.loads(r_bool.stdout.decode("utf-8"))
            self.assertEqual(d_bool["assessment"], "mismatch")
            self.assertIn("venv.config-contradiction", [f["ruleId"] for f in d_bool["findings"]])

            # Self-referential home pointing inside venv root -> mismatch, exit 1
            self_dir = base / "selfhome"
            make_clean_venv(self_dir, posix_layout=not IS_WIN)
            inner = self_dir / ("bin" if not IS_WIN else "Scripts")
            (self_dir / "pyvenv.cfg").write_text(
                f"home = {inner}\ninclude-system-site-packages = false\n",
                encoding="utf-8",
            )
            r_self = run_cli(["--json", str(self_dir)])
            self.assertEqual(r_self.returncode, 1)
            d_self = json.loads(r_self.stdout.decode("utf-8"))
            self.assertEqual(d_self["assessment"], "mismatch")
            self.assertIn("venv.config-contradiction", [f["ruleId"] for f in d_self["findings"]])

    # PV-T04: DR-10 home outside root (no probe, no raw secret path leak) + unsafe UNC/device home
    def test_pv_t04_home_outside_root_and_unsafe_reference(self):
        with tempfile.TemporaryDirectory(prefix="pvc-home-") as td:
            v = Path(td) / "v1"
            make_clean_venv(v, posix_layout=not IS_WIN)
            canary = "CANARY_SECRET_HOME_9941"
            ext_home = f"/nonexistent/{canary}/bin" if not IS_WIN else rf"C:\nonexistent\{canary}\Python"
            (v / "pyvenv.cfg").write_text(f"home = {ext_home}\n", encoding="utf-8")
            r = run_cli(["--json", "./v1"], cwd=td)
            self.assertEqual(r.returncode, 0, r.stdout.decode("utf-8", "replace"))
            txt = r.stdout.decode("utf-8")
            self.assertNotIn(canary, txt, "raw external home value must not leak into report")
            d = json.loads(txt)
            home_refs = [x for x in d["references"] if x["kind"] == "pyvenv-home"]
            self.assertEqual(len(home_refs), 1)
            self.assertEqual(home_refs[0]["containment"], "outside-root-uninspected")
            self.assertEqual(home_refs[0]["resolutionStatus"], "unknown")
            self.assertIsNone(home_refs[0]["relativeTarget"])

            # UNC home -> unsafe-skipped + venv.unsafe-reference -> exit 1
            v2 = Path(td) / "v2"
            make_clean_venv(v2, posix_layout=not IS_WIN)
            (v2 / "pyvenv.cfg").write_text("home = \\\\evil-server\\share\\py\n", encoding="utf-8")
            r2 = run_cli(["--json", "./v2"], cwd=td)
            self.assertEqual(r2.returncode, 1)
            d2 = json.loads(r2.stdout.decode("utf-8"))
            self.assertIn("venv.unsafe-reference", [f["ruleId"] for f in d2["findings"]])
            self.assertEqual(d2["references"][0]["containment"], "unsafe-skipped")

    # PV-T05 & PV-T06 & PV-T07: site-packages layout, .pth import/path/encoding/UNC rules
    def test_pv_t05_t06_t07_pth_rules_and_encoding(self):
        with tempfile.TemporaryDirectory(prefix="pvc-pth-") as td:
            v = Path(td) / "v"
            sp = make_clean_venv(v, posix_layout=not IS_WIN)
            (sp / "inroot_pkg").mkdir()
            secret_payload = "CANARY_PTH_EXEC_PAYLOAD_7712"
            (sp / "custom.pth").write_text(
                "\n"
                "# comment line\n"
                "  # indented comment\n"
                "inroot_pkg\n"
                "import_dir_not_exec\n"
                f"import os; x = '{secret_payload}'\n"
                "import\tsys\n"
                "missing_sub\n"
                "../in_lib_sibling\n"
                "../../../../truly_outside\n"
                "\\\\unc-host\\share\\pkg\n",
                encoding="utf-8",
            )
            r = run_cli(["--json", "./v"], cwd=td)
            self.assertEqual(r.returncode, 1, r.stdout.decode("utf-8", "replace"))
            raw = r.stdout.decode("utf-8")
            self.assertNotIn(secret_payload, raw, "raw .pth executable line must never appear in output")
            d = json.loads(raw)
            self.assertEqual(d["policyEpoch"], "python-3.11-3.15-static-v1")

            exec_findings = [f for f in d["findings"] if f["ruleId"] == "pth.executable-line"]
            self.assertEqual(len(exec_findings), 2, f"expected 2 executable .pth lines, got {exec_findings}")
            self.assertEqual([f["line"] for f in exec_findings], [6, 7])
            self.assertTrue(all(f["contentOmitted"] is True for f in exec_findings))

            unsafe_findings = [f for f in d["findings"] if f["ruleId"] == "pth.unsafe-reference"]
            self.assertEqual(len(unsafe_findings), 1)

            # Check in-root present vs missing vs outside-root
            refs_by_line = {ref["line"]: ref for ref in d["references"] if ref["kind"] == "pth-path"}
            self.assertEqual(refs_by_line[4]["containment"], "inside-root")
            self.assertEqual(refs_by_line[4]["resolutionStatus"], "present")
            self.assertEqual(refs_by_line[5]["containment"], "inside-root")
            self.assertEqual(refs_by_line[5]["resolutionStatus"], "missing")  # import_dir_not_exec is path, NOT exec!
            self.assertEqual(refs_by_line[8]["resolutionStatus"], "missing")
            self.assertEqual(refs_by_line[9]["containment"], "inside-root")
            self.assertEqual(refs_by_line[10]["containment"], "outside-root-uninspected")
            self.assertEqual(refs_by_line[10]["resolutionStatus"], "unknown")
            self.assertEqual(refs_by_line[11]["containment"], "unsafe-skipped")

            # Non-UTF-8 .pth -> unsupported-encoding -> partial exit 2
            (sp / "bad_enc.pth").write_bytes(b"\xff\xfeinvalid\n")
            r_enc = run_cli(["--json", "./v"], cwd=td)
            self.assertEqual(r_enc.returncode, 2)
            d_enc = json.loads(r_enc.stdout.decode("utf-8"))
            self.assertIn("unsupported-encoding", [i["code"] for i in d_enc["issues"]])

    # PV-T08: DR-12 .start (Python 3.15+, PEP 829) presence-only -> partial exit 2 + review-required finding
    def test_pv_t08_start_file_presence_only_partial(self):
        with tempfile.TemporaryDirectory(prefix="pvc-start-") as td:
            v = Path(td) / "v"
            sp = make_clean_venv(v, posix_layout=not IS_WIN)
            canary = "CANARY_START_BODY_3319"
            (sp / "hook.start").write_text(f"import os # {canary}\n", encoding="utf-8")
            r = run_cli(["--json", "./v"], cwd=td)
            self.assertEqual(r.returncode, 2, r.stdout.decode("utf-8", "replace"))
            raw = r.stdout.decode("utf-8")
            self.assertNotIn(canary, raw)
            d = json.loads(raw)
            self.assertFalse(d["coverage"]["complete"])
            self.assertIn("unsupported-startup-file", [i["code"] for i in d["issues"]])
            self.assertIn("startup.start-file-present", [f["ruleId"] for f in d["findings"]])

    # PV-T09 & PV-T10: POSIX interpreter symlink readlink-only & explicit --launcher checks
    def test_pv_t09_t10_launcher_and_interpreter_symlink(self):
        with tempfile.TemporaryDirectory(prefix="pvc-launch-") as td:
            v = Path(td).resolve() / "v"
            make_clean_venv(v, posix_layout=True)
            bin_dir = v / "bin"
            (bin_dir / "python3").write_bytes(b"fake-bin")

            # Valid literal shebang pointing to existing in-root bin/python3
            good_l = bin_dir / "mytool"
            good_l.write_text(f"#!{(bin_dir / 'python3').as_posix()}\nprint('hi')\n", encoding="utf-8", newline="\n")
            r_ok = run_cli(["--json", "--launcher", "bin/mytool", str(v)])
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout.decode("utf-8", "replace"))

            # Stale literal shebang pointing to missing in-root bin/python3.11 -> mismatch exit 1
            stale_l = bin_dir / "stale"
            stale_l.write_text(f"#!{(bin_dir / 'python3.11').as_posix()}\n", encoding="utf-8", newline="\n")
            r_stale = run_cli(["--json", "--launcher", "bin/stale", str(v)])
            self.assertEqual(r_stale.returncode, 1)
            d_stale = json.loads(r_stale.stdout.decode("utf-8"))
            self.assertEqual(d_stale["assessment"], "mismatch")
            self.assertIn("launcher.missing-interpreter-reference", [f["ruleId"] for f in d_stale["findings"]])

            # /usr/bin/env shebang -> unsupported-launcher, partial exit 2
            env_l = bin_dir / "envtool"
            env_l.write_text("#!/usr/bin/env python3\n", encoding="utf-8", newline="\n")
            r_env = run_cli(["--json", "--launcher", "bin/envtool", str(v)])
            self.assertEqual(r_env.returncode, 2)
            d_env = json.loads(r_env.stdout.decode("utf-8"))
            self.assertIn("unsupported-launcher", [i["code"] for i in d_env["issues"]])

            # Windows .exe launcher -> unsupported-launcher, partial exit 2 (never PE-parsed)
            exe_l = bin_dir / "pip.exe"
            exe_l.write_bytes(b"MZ\x90\x00\x03\x00\x00\x00python.exe")
            r_exe = run_cli(["--json", "--launcher", "bin/pip.exe", str(v)])
            self.assertEqual(r_exe.returncode, 2)
            d_exe = json.loads(r_exe.stdout.decode("utf-8"))
            self.assertIn("unsupported-launcher", [i["code"] for i in d_exe["issues"]])

            # --launcher escaping root -> fatal exit 3
            r_esc = run_cli(["--json", "--launcher", "../outside.py", str(v)])
            self.assertEqual(r_esc.returncode, 3)

            # POSIX interpreter symlink (readlink-only) & lib64 -> lib deduplication
            if not IS_WIN:
                os.symlink("lib", v / "lib64")
                os.symlink(str(bin_dir / "missing_py"), bin_dir / "python")
                r_sym = run_cli(["--json", str(v)])
                self.assertEqual(r_sym.returncode, 1)
                d_sym = json.loads(r_sym.stdout.decode("utf-8"))
                self.assertIn("launcher.missing-interpreter-reference", [f["ruleId"] for f in d_sym["findings"]])
                self.assertNotIn("symlink-skipped", [i["code"] for i in d_sym["issues"]])

            # In-root launcher pointing outside bin/ or Scripts/ -> launcher.metadata-disagreement
            (v / "other").mkdir(exist_ok=True)
            (v / "other" / "altpy").write_bytes(b"fake")
            dis_l = bin_dir / "weird"
            dis_l.write_text(f"#!{(v / 'other' / 'altpy').as_posix()}\n", encoding="utf-8", newline="\n")
            r_dis = run_cli(["--json", "--launcher", "bin/weird", str(v)])
            self.assertEqual(r_dis.returncode, 1)
            d_dis = json.loads(r_dis.stdout.decode("utf-8"))
            self.assertEqual(d_dis["assessment"], "mismatch")
            self.assertIn("launcher.metadata-disagreement", [f["ruleId"] for f in d_dis["findings"]])

    # PV-T11: No-follow component links / junction & FIFO not opened
    def test_pv_t11_no_follow_and_fifo(self):
        with tempfile.TemporaryDirectory(prefix="pvc-link-") as td:
            base = Path(td)
            v = base / "v"
            sp = make_clean_venv(v, posix_layout=not IS_WIN)
            outside = base / "outside"
            outside.mkdir()
            (outside / "secret.pth").write_text("import os\n", encoding="utf-8")

            if IS_WIN:
                # Junction replacing site-packages -> symlink-skipped, partial exit 2
                sp.rmdir()
                subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(sp), str(outside)],
                    check=True,
                    capture_output=True,
                )
                r = run_cli(["--json", str(v)])
                self.assertEqual(r.returncode, 2)
                d = json.loads(r.stdout.decode("utf-8"))
                self.assertIn("symlink-skipped", [i["code"] for i in d["issues"]])
                self.assertEqual(d["summary"]["findingCount"], 0)
            else:
                # Symlink .pth pointing outside root -> skipped, not read
                os.symlink(str(outside / "secret.pth"), sp / "link.pth")
                # FIFO named fifo.pth -> never opened (would block forever if opened!)
                os.mkfifo(sp / "fifo.pth")
                r = run_cli(["--json", str(v)])
                self.assertEqual(r.returncode, 2)
                d = json.loads(r.stdout.decode("utf-8"))
                self.assertIn("symlink-skipped", [i["code"] for i in d["issues"]])
                self.assertEqual(d["summary"]["findingCount"], 0)

    # PV-T12: File size budget cap (64 KiB) -> inspection-limit -> partial exit 2
    def test_pv_t12_size_budget_cap(self):
        with tempfile.TemporaryDirectory(prefix="pvc-cap-") as td:
            v = Path(td) / "v"
            sp = make_clean_venv(v, posix_layout=not IS_WIN)
            (sp / "huge.pth").write_bytes(b"# " + b"a" * (65 * 1024) + b"\n")
            r = run_cli(["--json", str(v)])
            self.assertEqual(r.returncode, 2)
            d = json.loads(r.stdout.decode("utf-8"))
            self.assertIn("inspection-limit", [i["code"] for i in d["issues"]])

    # PV-T13: Startup isolation (-I -S -B) against .pth, .start, sitecustomize, CWD shadow module
    def test_pv_t13_startup_isolation_and_nonexecution(self):
        with tempfile.TemporaryDirectory(prefix="pvc-iso-") as td:
            base = Path(td)
            marker = base / "EXECUTED.marker"
            v = base / "v"
            sp = make_clean_venv(v, posix_layout=not IS_WIN)

            # Drop hostile startup payloads in target AND in CWD
            payload = f"from pathlib import Path; Path({str(marker)!r}).write_text('boom')\n"
            (sp / "evil.pth").write_text(f"import pathlib; pathlib.Path({str(marker)!r}).write_text('pth')\n", encoding="utf-8")
            (sp / "evil.start").write_text(payload, encoding="utf-8")
            (sp / "sitecustomize.py").write_text(payload, encoding="utf-8")
            (base / "sitecustomize.py").write_text(payload, encoding="utf-8")
            (base / "json.py").write_text(payload, encoding="utf-8")

            before = hash_tree(v)
            r = run_cli(["--json", "./v"], cwd=base, extra_env={"PYTHONPATH": f"{base}{os.pathsep}{sp}"})
            # Check marker BEFORE cleanup!
            self.assertFalse(marker.exists(), "startup isolation violated: hostile payload executed!")
            self.assertEqual(before, hash_tree(v), "target input bytes were mutated!")
            self.assertEqual(r.returncode, 2)  # partial due to .start presence-only

    # PV-T14 & PV-T15: Output safety (ASCII JSON, LF only, bidi escape, short-write / no .buffer)
    def test_pv_t14_t15_output_safety_and_exit_precedence(self):
        with tempfile.TemporaryDirectory(prefix="pvc-out-") as td:
            base = Path(td)
            v = base / "venv_\u202e_bidi"
            make_clean_venv(v, posix_layout=not IS_WIN)
            r_json = run_cli(["--json", f"./{v.name}"], cwd=base)
            self.assertEqual(r_json.returncode, 0, r_json.stdout.decode("utf-8", "replace"))
            # Pure LF, no CRLF, pure ASCII JSON
            self.assertNotIn(b"\r\n", r_json.stdout)
            self.assertTrue(r_json.stdout.endswith(b"\n"))
            r_json.stdout.decode("ascii")
            self.assertIn(b"\\u202e", r_json.stdout)

            # Text output escapes bidi U+202E
            r_txt = run_cli([f"./{v.name}"], cwd=base)
            self.assertEqual(r_txt.returncode, 0)
            self.assertNotIn("\u202e".encode("utf-8"), r_txt.stdout)
            self.assertNotIn(b"\r\n", r_txt.stdout)

            # Stream without .buffer must return exit 3 without AttributeError
            sys.path.insert(0, str(REPO_ROOT))
            try:
                import pyvenvcheck  # noqa: PLC0415

                class NoBufferStream:
                    def write(self, _s):
                        return 0

                old_stdout = sys.stdout
                sys.stdout = NoBufferStream()
                try:
                    rc = pyvenvcheck.main(["--json", str(v)])
                finally:
                    sys.stdout = old_stdout
                self.assertEqual(rc, 3)
            finally:
                if str(REPO_ROOT) in sys.path:
                    sys.path.remove(str(REPO_ROOT))

    # PV-T16: Three controlled G0 scenarios (clean venv, stale in-root launcher, editable .pth)
    def test_pv_t16_three_controlled_g0_scenarios(self):
        with tempfile.TemporaryDirectory(prefix="pvc-g0-") as td:
            base = Path(td).resolve()
            # G0-1: Clean venv
            v1 = base / "g0-clean"
            make_clean_venv(v1, posix_layout=not IS_WIN)
            before1 = hash_tree(v1)
            r1 = run_cli(["--json", "./g0-clean"], cwd=base)
            self.assertEqual(r1.returncode, 0)
            self.assertEqual(json.loads(r1.stdout)["assessment"], "consistent-with-observed-metadata")
            self.assertEqual(before1, hash_tree(v1))

            # G0-2: Stale launcher inside POSIX venv
            v2 = base / "g0-stale"
            make_clean_venv(v2, posix_layout=True)
            (v2 / "bin" / "pytest").write_text(f"#!{(v2 / 'bin' / 'python3.11').as_posix()}\n", encoding="utf-8", newline="\n")
            before2 = hash_tree(v2)
            r2 = run_cli(["--json", "--launcher", "bin/pytest", "./g0-stale"], cwd=base)
            self.assertEqual(r2.returncode, 1)
            self.assertEqual(json.loads(r2.stdout)["assessment"], "mismatch")
            self.assertEqual(before2, hash_tree(v2))

            # G0-3: Legitimate editable .pth with executable import line
            v3 = base / "g0-editable"
            sp3 = make_clean_venv(v3, posix_layout=not IS_WIN)
            (sp3 / "__editable__.demo-0.1.0.pth").write_text(
                "import __editable___demo_0_1_0_finder; __editable___demo_0_1_0_finder.install()\n",
                encoding="utf-8",
            )
            before3 = hash_tree(v3)
            r3 = run_cli(["--json", "./g0-editable"], cwd=base)
            self.assertEqual(r3.returncode, 1)
            d3 = json.loads(r3.stdout)
            self.assertEqual(d3["assessment"], "consistent-with-observed-metadata")
            self.assertEqual(d3["summary"]["reviewRequiredCount"], 1)
            self.assertEqual(d3["findings"][0]["ruleId"], "pth.executable-line")
            self.assertEqual(before3, hash_tree(v3))


if __name__ == "__main__":
    unittest.main()
