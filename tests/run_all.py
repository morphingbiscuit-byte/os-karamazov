#!/usr/bin/env python3
"""Unified verification harness for Karamazov NGFW (os-karamazov)."""

from __future__ import annotations

import argparse
import ast
from dataclasses import dataclass
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
from hygiene import LOCAL_PATTERNS_FILE, load_local_patterns  # noqa: E402

PLUGIN_ROOT = REPO_ROOT / "opnsense-plugin"
TEMPLATES_DIR = PLUGIN_ROOT / "src" / "opnsense" / "service" / "templates" / "OPNsense" / "Karamazov"

BINARY_SUFFIXES = {
    ".pyc",
    ".pyo",
    ".so",
    ".o",
    ".a",
    ".bin",
    ".exe",
    ".dll",
    ".karamazovml",
    ".yarc",
    ".gz",
    ".tgz",
    ".tar",
    ".zip",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".woff",
    ".woff2",
}

SKIP_DIR_NAMES = {".git", "__pycache__", "build", "dist", ".venv", "venv"}

LOCAL_PATTERNS = load_local_patterns(REPO_ROOT)
PRIVATE_KEY_PAT = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")

XSS_PATTERNS = [
    (re.compile(r"\binnerHTML\b"), "innerHTML"),
    (re.compile(r"\bouterHTML\b"), "outerHTML"),
    (re.compile(r"\binsertAdjacentHTML\b"), "insertAdjacentHTML"),
    (re.compile(r"\bdocument\.write\b"), "document.write"),
    (re.compile(r"\beval\s*\("), "eval("),
    (re.compile(r"\bnew\s+Function\b"), "new Function"),
    (re.compile(r"\.\s*html\s*\("), ".html("),
]
VOLT_INLINE_EVENT_RE = re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE)
JS_JQ_HTML_RE = re.compile(r"(?:jQuery|\$)\s*\(\s*['\"]<")


@dataclass
class CheckResult:
    name: str
    status: str  # PASS, FAIL, SKIP
    detail: str

    @property
    def ok(self) -> bool:
        return self.status in {"PASS", "SKIP"}


def find_php_binary() -> str | None:
    win_php = Path(r"C:\tools\php85\php.exe")
    if win_php.is_file():
        return str(win_php)
    return shutil.which("php")


def find_bash_binary() -> str | None:
    candidates: list[str] = []
    git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
    if git_bash.is_file():
        candidates.append(str(git_bash))
    path_bash = shutil.which("bash")
    if path_bash and path_bash not in candidates:
        candidates.append(path_bash)
    for cand in candidates:
        proc = subprocess.run(
            [cand, "-c", "echo KARAMAZOV_BASH_OK"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0 and "KARAMAZOV_BASH_OK" in proc.stdout:
            return cand
    return None


def find_c_compiler() -> str | None:
    for cand in ("clang", "cc"):
        found = shutil.which(cand)
        if found:
            return found
    return None


def _iter_repo_files() -> list[Path]:
    files: list[Path] = []
    for path in sorted(REPO_ROOT.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIR_NAMES for part in path.parts):
            continue
        if path.name.endswith(".local.env") or path.name == LOCAL_PATTERNS_FILE:
            continue
        if path.suffix.lower() in BINARY_SUFFIXES:
            continue
        files.append(path)
    return files


def check_hygiene() -> CheckResult:
    errors: list[str] = []

    if (REPO_ROOT / ".git").exists():
        tracked_proc = subprocess.run(
            ["git", "ls-files"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        if tracked_proc.returncode == 0:
            for rel in tracked_proc.stdout.splitlines():
                if rel.endswith(".local.env") or rel == LOCAL_PATTERNS_FILE:
                    errors.append(f"Local-only file tracked in git: {rel}")

    files = _iter_repo_files()
    for path in files:
        rel = str(path.relative_to(REPO_ROOT))
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

        if "\u2014" in text:
            errors.append(f"Em-dash found in {rel}")
        if PRIVATE_KEY_PAT.search(text):
            errors.append(f"Private key header found in {rel}")
        for pat in LOCAL_PATTERNS:
            if pat.search(text):
                errors.append(f"Local hygiene pattern matched in {rel}")

        if path.suffix in {".js", ".volt"}:
            for pat, label in XSS_PATTERNS:
                if pat.search(text):
                    errors.append(f"DOM XSS sink {label} in {rel}")
            if path.suffix == ".volt" and VOLT_INLINE_EVENT_RE.search(text):
                errors.append(f"Inline event handler in {rel}")
            if path.suffix == ".js" and JS_JQ_HTML_RE.search(text):
                errors.append(f"jQuery HTML construction in {rel}")

        if path.suffix == ".py" and (
            path.is_relative_to(REPO_ROOT / "daemon")
            or path.is_relative_to(PLUGIN_ROOT)
        ):
            try:
                tree = ast.parse(text, filename=rel)
            except SyntaxError as exc:
                errors.append(f"Python syntax error in {rel}: {exc}")
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.keyword) and node.arg == "shell":
                    if isinstance(node.value, ast.Constant) and node.value.value is True:
                        errors.append(f"shell=True forbidden in {rel}")

    if TEMPLATES_DIR.is_dir():
        for tpl in sorted(TEMPLATES_DIR.rglob("*")):
            if tpl.is_file() and "AlertMacros" in tpl.read_text(encoding="utf-8", errors="ignore"):
                errors.append(f"Forbidden AlertMacros in {tpl.relative_to(REPO_ROOT)}")

    if errors:
        return CheckResult("hygiene", "FAIL", "; ".join(errors[:10]))
    return CheckResult("hygiene", "PASS", f"Checked {len(files)} files cleanly")


def check_xml() -> CheckResult:
    xml_files = sorted(PLUGIN_ROOT.rglob("*.xml"))
    if not xml_files:
        return CheckResult("xml", "FAIL", "No XML files found under opnsense-plugin/")
    errors: list[str] = []
    for path in xml_files:
        try:
            ET.parse(path)
        except ET.ParseError as exc:
            errors.append(f"{path.relative_to(REPO_ROOT)}: {exc}")
    if errors:
        return CheckResult("xml", "FAIL", "; ".join(errors))
    return CheckResult("xml", "PASS", f"Parsed {len(xml_files)} XML files")


def check_php() -> CheckResult:
    php_bin = find_php_binary()
    if not php_bin:
        return CheckResult("php", "FAIL", "PHP CLI binary not found")
    php_files = sorted(list(PLUGIN_ROOT.rglob("*.php")) + list(PLUGIN_ROOT.rglob("*.inc")))
    if not php_files:
        return CheckResult("php", "FAIL", "No PHP/INC files found")
    errors: list[str] = []
    for path in php_files:
        proc = subprocess.run(
            [php_bin, "-l", str(path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            errors.append(f"{path.relative_to(REPO_ROOT)}: {proc.stderr or proc.stdout}")
    if errors:
        return CheckResult("php", "FAIL", "; ".join(errors))
    return CheckResult("php", "PASS", f"Linted {len(php_files)} PHP/INC files ({php_bin})")


def check_bash() -> CheckResult:
    bash_bin = find_bash_binary()
    if not bash_bin:
        return CheckResult("bash", "FAIL", "Usable Bash binary not found")
    sh_files = sorted(
        list((REPO_ROOT / "deploy").glob("*.sh")) + list((REPO_ROOT / "tests").glob("*.sh"))
    )
    if not sh_files:
        return CheckResult("bash", "FAIL", "No shell scripts found in deploy/ or tests/")
    errors: list[str] = []
    for path in sh_files:
        proc = subprocess.run(
            [bash_bin, "-n", str(path)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            errors.append(f"{path.relative_to(REPO_ROOT)}: {proc.stderr.strip()}")
    if errors:
        return CheckResult("bash", "FAIL", "; ".join(errors))
    return CheckResult("bash", "PASS", f"Checked {len(sh_files)} shell scripts ({bash_bin})")


def check_c11(require_c: bool = False) -> CheckResult:
    cc_bin = find_c_compiler()
    if not cc_bin:
        msg = "No clang or cc toolchain found on host"
        return CheckResult("c11", "FAIL" if require_c else "SKIP", msg)

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        policy_bin = tmp / "test_policy"
        policy_srcs = [
            REPO_ROOT / "tests" / "test_policy.c",
            REPO_ROOT / "daemon" / "karamazov-dpid" / "flow_table.c",
            REPO_ROOT / "daemon" / "karamazov-dpid" / "packet_parse.c",
            REPO_ROOT / "daemon" / "karamazov-dpid" / "dpi_engine.c",
            REPO_ROOT / "daemon" / "karamazov-dpid" / "policy.c",
            REPO_ROOT / "daemon" / "karamazov-dpid" / "rst_inject.c",
        ]
        cmd_policy = [
            cc_bin,
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            f"-I{REPO_ROOT / 'daemon' / 'karamazov-dpid'}",
            *[str(p) for p in policy_srcs],
            "-lm",
            "-o",
            str(policy_bin),
        ]
        p_compile = subprocess.run(cmd_policy, capture_output=True, text=True, check=False)
        if p_compile.returncode != 0:
            return CheckResult("c11", "FAIL", f"test_policy compile failed: {p_compile.stderr}")
        p_run = subprocess.run([str(policy_bin)], capture_output=True, text=True, check=False)
        if p_run.returncode != 0:
            return CheckResult("c11", "FAIL", f"test_policy failed: {p_run.stderr or p_run.stdout}")

        if sys.platform.startswith("linux"):
            box_bin = tmp / "test_sandbox"
            dpid = REPO_ROOT / "daemon" / "karamazov-dpid"
            p_compile = subprocess.run(
                [cc_bin, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", f"-I{dpid}",
                 str(REPO_ROOT / "tests" / "test_sandbox.c"), str(dpid / "sandbox_linux.c"),
                 "-o", str(box_bin)], capture_output=True, text=True, check=False)
            if p_compile.returncode != 0:
                return CheckResult("c11", "FAIL", f"test_sandbox compile failed: {p_compile.stderr}")
            p_run = subprocess.run([str(box_bin)], capture_output=True, text=True, check=False)
            if p_run.returncode != 0:
                return CheckResult("c11", "FAIL", f"test_sandbox failed: {p_run.stdout}{p_run.stderr}")

            rst_bin = tmp / "test_rst_helper"
            p_compile = subprocess.run(
                [cc_bin, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", f"-I{dpid}",
                 str(REPO_ROOT / "tests" / "test_rst_helper.c"), str(dpid / "rst_helper.c"), str(dpid / "rst_inject.c"),
                 "-o", str(rst_bin)], capture_output=True, text=True, check=False)
            if p_compile.returncode != 0:
                return CheckResult("c11", "FAIL", f"test_rst_helper compile failed: {p_compile.stderr}")
            p_run = subprocess.run([str(rst_bin)], capture_output=True, text=True, check=False)
            if p_run.returncode != 0:
                return CheckResult("c11", "FAIL", f"test_rst_helper failed: {p_run.stdout}{p_run.stderr}")

            cap_bin = tmp / "test_capture"
            p_compile = subprocess.run(
                [cc_bin, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined", "-DHAVE_PCAP",
                 f"-I{REPO_ROOT / 'tests' / 'fake_pcap'}", f"-I{dpid}", str(REPO_ROOT / "tests" / "test_capture.c"),
                 str(dpid / "capture.c"), "-o", str(cap_bin)], capture_output=True, text=True, check=False)
            if p_compile.returncode != 0:
                return CheckResult("c11", "FAIL", f"test_capture compile failed: {p_compile.stderr}")
            p_run = subprocess.run([str(cap_bin)], capture_output=True, text=True, check=False)
            if p_run.returncode != 0:
                return CheckResult("c11", "FAIL", f"test_capture failed: {p_run.stdout}{p_run.stderr}")

        ml_bin = tmp / "test_ml"
        cmd_ml = [
            cc_bin,
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-omit-frame-pointer",
            f"-I{REPO_ROOT / 'daemon' / 'karamazov-ml'}",
            str(REPO_ROOT / "tests" / "test_ml.c"),
            str(REPO_ROOT / "daemon" / "karamazov-ml" / "karamazov_ml.c"),
            "-lm",
            "-o",
            str(ml_bin),
        ]
        m_compile = subprocess.run(cmd_ml, capture_output=True, text=True, check=False)
        if m_compile.returncode != 0:
            return CheckResult("c11", "FAIL", f"test_ml compile failed: {m_compile.stderr}")
        m_run = subprocess.run([str(ml_bin)], capture_output=True, text=True, check=False)
        if m_run.returncode != 0:
            return CheckResult("c11", "FAIL", f"test_ml failed: {m_run.stderr or m_run.stdout}")

    return CheckResult("c11", "PASS", f"Compiled & passed test_policy + test_sandbox + test_rst_helper + test_capture + test_ml ({cc_bin} ASan/UBSan)")


def check_js(require_node: bool = False) -> CheckResult:
    """Syntax-check every tracked JavaScript file and run the policy page snapshot test."""
    node_bin = shutil.which("node")
    if not node_bin:
        return CheckResult("js", "FAIL" if require_node else "SKIP", "Node.js not found")
    js_files = sorted(p for p in PLUGIN_ROOT.rglob("*.js") if not any(part in SKIP_DIR_NAMES for part in p.parts))
    if not js_files:
        return CheckResult("js", "FAIL", "No JavaScript files found under opnsense-plugin/")
    errors = []
    for path in js_files:
        # ES modules (the dashboard widget) need --input-type; node --check reads them as modules by extension.
        proc = subprocess.run([node_bin, "--check", str(path)], capture_output=True, text=True, check=False)
        if proc.returncode != 0 and "Cannot use import statement" not in proc.stderr:
            errors.append(f"{path.relative_to(REPO_ROOT)}: {proc.stderr.strip()[:200]}")
    views = PLUGIN_ROOT / "src" / "opnsense" / "mvc" / "app" / "views" / "OPNsense" / "Karamazov"
    ui_js = PLUGIN_ROOT / "src" / "opnsense" / "www" / "js" / "karamazov" / "karamazov-ui.js"
    snap = subprocess.run(
        [node_bin, str(REPO_ROOT / "tests" / "policy_snapshots.js"), str(views / "policy.volt"), str(ui_js)],
        capture_output=True, text=True, check=False,
    )
    if snap.returncode != 0:
        errors.append(f"policy_snapshots.js: {(snap.stderr or snap.stdout).strip()[:300]}")
    if errors:
        return CheckResult("js", "FAIL", "; ".join(errors))
    return CheckResult("js", "PASS", f"Checked {len(js_files)} JavaScript files and the policy snapshot test")


def check_unittest(test_pattern: str = "test_*.py", start_dir: Path | None = None) -> CheckResult:
    """Run the Python suite and accept only a clean, non-empty run (exit 0, no skips, no failures)."""
    start = start_dir or (REPO_ROOT / "tests")
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "unittest", "discover", "-s", str(start), "-t", str(start),
         "-p", test_pattern, "-v"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    combined = (proc.stdout + "\n" + proc.stderr).strip()
    if proc.returncode != 0:
        tail = "\n".join(combined.splitlines()[-20:])
        return CheckResult("unittest", "FAIL", tail)
    if re.search(r"\bskipped=\d+", combined):
        return CheckResult("unittest", "FAIL", "Skipped unittest assertions are forbidden")
    ran_match = re.search(r"^Ran (\d+) tests? in ", combined, re.M)
    if not ran_match or int(ran_match.group(1)) <= 0:
        return CheckResult("unittest", "FAIL", f"Expected > 0 Python unit tests, got: {combined[-500:]!r}")
    if not re.search(r"^OK$", combined, re.M) or re.search(r"^FAILED \(", combined, re.M):
        return CheckResult("unittest", "FAIL", "The run did not end with a plain OK summary")
    count_str = ran_match.group(1)
    return CheckResult("unittest", "PASS", f"Ran {count_str} Python unit tests with 0 skips/failures")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Unified verification harness for os-karamazov")
    parser.add_argument(
        "--require-c",
        action="store_true",
        help="Fail if no C compiler (clang/cc) is installed for C11 ASan/UBSan tests",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="CI mode: every check must run (C compiler and Node.js required); nothing may be skipped",
    )
    args = parser.parse_args(argv)
    strict = bool(args.strict)

    results = [
        check_hygiene(),
        check_xml(),
        check_php(),
        check_bash(),
        check_c11(require_c=bool(args.require_c) or strict),
        check_js(require_node=strict),
        check_unittest(),
    ]

    print("=== Karamazov NGFW Verification Report ===")
    failed = False
    for res in results:
        print(f"[{res.status}] {res.name}: {res.detail}")
        if res.status == "FAIL":
            failed = True

    if failed:
        print("RESULT: FAILED")
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
