# pyvenvcheck

Read-only single-file Python 3.11+ standard-library CLI for statically inspecting a Python virtual environment without executing target interpreters, scripts, `.pth`, or `.start` files.

## What It Checks (v0.1)

- **`pyvenv.cfg`**: UTF-8 key/value parsing, duplicate or malformed line detection, `include-system-site-packages` validation, and `home` path classification (never probes outside the target root; rejects UNC/device/extended-length paths lexically).
- **`site-packages` layout, `.pth`, and `.start`** (`policyEpoch: "python-3.11-3.15-static-v1"`):
  - Non-recursive discovery of standard PEP 405 `Lib/site-packages` plus the venv root (`prefix`, per Windows `site.getsitepackages()`) for Windows layouts, and `lib`/`lib64` `pythonX.Y[t]/site-packages` for POSIX layouts (including free-threaded `t` ABI directories and deduplicating in-root `lib64 -> lib`).
  - `.pth` text parsing selected from the target `version` (`minor`, `micro`) in `pyvenv.cfg`, not the inspector runtime. Raw executable lines are never echoed (`contentOmitted: true`).
  - Python 3.15+ `.start` startup files (PEP 829) reported presence-only (`unsupported-startup-file`, exit `2`, plus `review-required` finding) so Python 3.15+ startup files never produce a false-clean pass.
- **POSIX interpreter symlinks**: `lstat` + `readlink` only under `bin/python*` (including free-threaded `python3.Xt`, never executed). In-root `bin/python* -> bin/python*` aliases are resolved by reading at most 8 links, so a stock `venv` interpreter chain is not reported as partial; loops and dangling aliases are reported as a missing interpreter.
- **Startup customization modules**: `sitecustomize` / `usercustomize` source, bytecode, extension, or package entries in an inspected `site-packages` are reported presence-only (`startup.customize-module-present`, `review-required`). Their content is not analyzed.
- **Notices**: `include-system-site-packages = true` reports `venv.system-site-packages`, because system packages are not inspected.
- **Explicit text launchers (`--launcher <rel-path>`)**: literal LF shebang checks; a shebang pointing outside the root reports `launcher.external-interpreter-reference`; CRLF shebangs, `/usr/bin/env`, shell wrappers, and Windows `.exe` binaries report `unsupported-launcher` (exit `2`).

## Scope Boundaries and Non-Goals

- Never runs `python`, `pip`, `pytest`, activation scripts, `.pth`, or `.start` files, and never imports target modules.
- Never probes filesystem paths outside `<venv-root>`; external `home`, `.pth`, and symlink targets are reported as `outside-root-uninspected` (`unknown`).
- In-root references that cross symlinks or reparse points are uninspected and make coverage partial. A `lib64` alias is deduplicated only when its reference is proven to reach the in-root `lib` directory without skipping a missing, non-directory, or reparse component.
- A `lib/pythonX.Y` directory without `site-packages`, or a Windows layout without `Lib/site-packages`, is `unsupported-layout` (exit `2`).
- No auto-repair, no global `PATH` scanning, no Conda/Poetry/uv support, and no PE `.exe` launcher parsing in v0.1.
- Exit `0` means consistent within static scope, not proof that the environment is runnable or malware-free.

## Usage

Run with a trusted external interpreter and isolated startup flags (`-I -S -B`):

```bash
python -I -S -B pyvenvcheck.py /path/to/venv
python -I -S -B pyvenvcheck.py --json ./my-venv
python -I -S -B pyvenvcheck.py --json --launcher bin/pytest ./my-venv
python -I -S -B pyvenvcheck.py --help
python -I -S -B pyvenvcheck.py --version
```

### Exit Codes (`3 > 2 > 1 > 0`)

| Exit code | Meaning |
|---:|---|
| `0` | Complete within static scope; no mismatch or `review-required` findings |
| `1` | Complete within static scope; mismatch or `review-required` findings present |
| `2` | Partial coverage (unsupported surface, `.start` presence-only, invalid config, unreadable, symlink skipped, or budget limit) |
| `3` | Fatal application error (`invalid-arguments`, `invalid-root`, `internal-error`, or output write/flush failure) |

## Resource Budgets

- `64 KiB` per inspected text file (`pyvenv.cfg`, `.pth`, launcher)
- `2 MiB` cumulative bytes read
- `16` `site-packages` directories, `128` `.pth`/`.start` files, `32` `--launcher` arguments
- `512` findings, `512` issues, `1024` references

## Filesystem and Output Safety

- POSIX traversal pins directory descriptors (using `O_PATH` on Linux for strict ancestors so execute-only `0711` parents work for non-root users) and uses relative, no-follow metadata, readlink, directory listing, and file opens. Directory identities are checked again before accepting results.
- Windows traversal pins directory handles with `FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES` (`0x81`) and `FILE_SHARE_READ` (`1`), blocking rename and reparse mutation while open, rejects reparse points using handle attributes, and opens file leaves without following reparse points. A busy directory that cannot be pinned is reported as partial.
- Trailing separators and `/.` on the CLI root argument are stripped before `lstat` so a symlinked root with a trailing slash is still rejected (`invalid-root`, exit `3`). The root identity is fixed at invocation start. Replacing the root cannot switch inspection to a different environment. Root ancestors are trusted bootstrap directory anchors; target references never authorize external content probes.
- Regular files are checked before and after reading. These checks do not prove an atomic snapshot of a concurrently modified environment, nor defend against a privileged kernel or filesystem adversary.
- Dot and dotdot components are validated as directory operations before being removed. A trailing separator also requires a directory. Proven non-directory components in interpreter references produce `launcher.missing-interpreter-reference` and mismatch (exit `1` when coverage is complete). On POSIX, backslashes in relative `.pth` lines are treated as literal filename characters rather than path separators.
- Launcher targets outside the standard interpreter directories are compared with observed in-root interpreter file identities. Hard-link aliases are accepted; a different identity is a mismatch. Missing comparison evidence is partial, not a guessed mismatch. Aliases proven `missing`, directory, non-regular, or `not-a-directory` do not make comparison evidence incomplete; external or unresolved aliases still do.
- JSON is ASCII-escaped and LF-terminated; fatal errors in `--json` mode (including `internal-error`) emit a single JSON object on stdout. Text output escapes control/bidi/surrogate characters cleanly without crashing on non-UTF-8 POSIX filenames. Short writes are drained; write/flush failures return `3`. Failed output descriptors are redirected to the null sink to prevent an interpreter shutdown flush from changing the exit code.

## Static .pth Version Policy

On POSIX layouts the `lib/pythonX.Y` directory name decides the minor version, because only that Python reads it. A declared minor that disagrees reports `venv.config-contradiction`. The declared patch level and the Windows layout's version cannot be verified statically, so a line that executes under any plausible variant (BOM removal, `splitlines()`, or processed dotfiles) but not under the selected one reports `pth.version-dependent-line` (`review-required`).

`policyEpoch: "python-3.11-3.15-static-v1"` contains version-specific policies:

| Declared target version | Line splitting | Leading whitespace | UTF-8 BOM | Dotfile `.pth` |
|---|---|---|---|---|
| 3.11.0-3.11.7 | CRLF, CR, LF | Preserved | Preserved | Scanned |
| 3.11.8+ | CRLF, CR, LF | Preserved | Preserved | Ignored (`gh-113659`) |
| 3.12.0-3.12.1 | CRLF, CR, LF | Preserved | Preserved | Scanned |
| 3.12.2-3.12.3 | CRLF, CR, LF | Preserved | Preserved | Ignored (`gh-113659`) |
| 3.12.4+ | `str.splitlines()` | Preserved | Removed (`gh-117802`) | Ignored |
| 3.13 / 3.14 | `str.splitlines()` | Preserved | Removed | Ignored |
| 3.15 | `str.splitlines()` | Stripped before classification | Removed | Ignored |

For supported versions, executable lines start with `import ` or `import\t` after that version's preprocessing. Non-matching extension case is not a startup candidate. For 3.11 through 3.14, only a column-zero `#` starts a comment; 3.15 strips leading whitespace first.

A missing, malformed, unsupported, or ambiguous config version (such as bare `3.12` without patch level) makes `.pth` semantics partial (`unsupported-layout`, exit `2`) and scans conservatively (including dotfile `.pth` when the patch level is below `3.11.8`/`3.12.2` or omitted). Version metadata is evidence supplied by the target, not proof of its actual interpreter. UTF-8 is the only supported file encoding; no locale fallback is attempted. `.start` stays presence-only under the locked v0.1 policy.

The 3.13 and 3.14 rules were checked against pinned CPython source, not by executing those target runtimes:
- [CPython 3.13.0 site.py](https://github.com/python/cpython/blob/v3.13.0/Lib/site.py)
- [CPython 3.14.0 site.py](https://github.com/python/cpython/blob/v3.14.0/Lib/site.py)

## Running Tests

```bash
python -I -S -B -m unittest discover -s tests -v
```

## License

MIT License. See [LICENSE](LICENSE).
