#!/usr/bin/env python3
"""Regression test suite for linter_nco_consistency_bash_summary.py.

Release Version: pillar_1_5_ci_1203_0951
Located in .github/workflows/tools/regression_test/ to stay colocated with
the Option 1 CI helper tools. Validates clean passes, zero-target runs,
balanced Checkstyle XML findings, XSS/Markdown/control-character sanitization,
untrusted exclude-file rule classes (DIR, EXT, FILE, GLOB), untrusted regular
and symlink target file-type security failures, dev-mode warning auditing,
10 MiB cap tail-recovery, 65k truncation with guaranteed <details> closure,
and fail-closed CLI error handling.
"""

# Decision: use strictly Python standard-library test and I/O modules.
# Justification: runs cleanly under both pytest and direct unittest execution
# with zero external dependencies.
import contextlib
import importlib.util
import io
import os
import tempfile
import unittest
from unittest.mock import patch


def _load_bash_helper():
    """Dynamically load Pillar 1 Bash summary helper from parent tools dir."""
    # Logic: resolve .github/workflows/tools/ as parent of regression_test/.
    # Justification: avoids hardcoding repo root so tests work anywhere the
    # tools/ subtree is checked out (including isolated temp checkouts).
    tools_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    helper_path = os.path.join(
        tools_dir, "linter_nco_consistency_bash_summary.py"
    )
    # Decision: load via importlib.util so hidden '.github' dir is importable.
    spec = importlib.util.spec_from_file_location(
        "linter_nco_consistency_bash_summary", helper_path
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Logic: load helper module once at import time for fast test execution.
MOD = _load_bash_helper()

# Logic: reusable empty Checkstyle v4.3 XML header for synthetic fixtures.
EMPTY_XML = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<checkstyle version="4.3"></checkstyle>\n'
)


def _write_file(directory, name, content):
    """Write UTF-8 fixture file inside temporary test artifact directory."""
    # Logic: join artifact directory and fixture filename safely.
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return path


class TestBashSummaryHelper(unittest.TestCase):
    """Comprehensive regression tests for Pillar 1 Bash summary helper."""

    def test_clean_pass_and_cli_stdout(self):
        """Verify clean run outputs '0', exit 0, and pass headline."""
        with tempfile.TemporaryDirectory() as tmp:
            # Logic: stage valid empty XMLs and clean central log.
            _write_file(tmp, "shellcheck.checkstyle.xml", EMPTY_XML)
            _write_file(tmp, "nco_conventions.checkstyle.xml", EMPTY_XML)
            _write_file(
                tmp,
                "ci_artifact_bash.log",
                "EVENT_CONTEXT: event=push | workflow=NCO | sha=abc\n"
                "POLICY_SOURCE: workspace (.github/workflows/excl.lst)\n"
                "CHECKED_FILE: ush/run.sh | CHECKS: bash_shellcheck\n"
                "SUMMARY: bash-check exiting with status 0\n",
            )
            out_md = os.path.join(tmp, "summary.md")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = MOD.main([tmp, out_md])
            # Justification: clean run must exit 0 and print '0' for callers.
            self.assertEqual(rc, 0)
            self.assertEqual(buf.getvalue().strip(), "0")
            with open(out_md, "r", encoding="utf-8") as fh:
                md = fh.read()
            self.assertIn(":white_check_mark:", md)
            self.assertIn("across **1** checked file(s)", md)
            self.assertNotIn("Audit Alert", md)

    def test_no_targets_informational_banner(self):
        """Verify NO_TARGETS renders informational notice without failure."""
        with tempfile.TemporaryDirectory() as tmp:
            # Logic: stage empty XMLs and a NO_TARGETS exit-0 central log.
            _write_file(tmp, "shellcheck.checkstyle.xml", EMPTY_XML)
            _write_file(tmp, "nco_conventions.checkstyle.xml", EMPTY_XML)
            _write_file(
                tmp,
                "ci_artifact_bash.log",
                "NO_TARGETS: No eligible Bash target files remained\n"
                "SUMMARY: bash-check exiting with status 0\n",
            )
            body, has_findings = MOD.build_summary(tmp)
            # Justification: zero eligible targets is not a lint failure.
            self.assertFalse(has_findings)
            self.assertIn(":information_source:", body)

    def test_sanitization_blocks_xss_markdown_and_control_chars(self):
        """Verify md_cell and md_code neutralize HTML, Markdown, and CTRL."""
        # Logic: embed script tag, Markdown link/table tokens, and control bytes.
        payload = "<script>alert('x')</script>|*[bad](http://x)`\x00\x1b\r\n\t"
        cell = MOD.md_cell(payload)
        code = MOD.md_code(payload)
        # Justification: raw HTML tags, pipes, and control chars must not survive.
        self.assertNotIn("<script>", cell)
        self.assertNotIn("|", cell)
        self.assertNotIn("\x00", cell)
        self.assertNotIn("\x1b", cell)
        self.assertNotIn("\n", cell)
        self.assertIn("&lt;script&gt;", cell)
        self.assertTrue(code.startswith("<code>") and code.endswith("</code>"))

    def test_balanced_findings_and_spillover(self):
        """Verify 50-row balanced cap with spillover between NCO and SC."""
        # Logic: create 40 NCO rows and 60 SC rows -> expect 25 + 25 = 50.
        nco = [{"source": f"NCO.r{i}"} for i in range(40)]
        sc = [{"source": f"ShellCheck.SC{i}"} for i in range(60)]
        balanced = MOD.select_balanced_findings(nco, sc, limit=50)
        self.assertEqual(len(balanced), 50)
        nco_cnt = sum(1 for r in balanced if r["source"].startswith("NCO."))
        self.assertEqual(nco_cnt, 25)
        # Logic: create 5 NCO rows and 60 SC rows -> expect 5 + 45 spillover.
        spill = MOD.select_balanced_findings(nco[:5], sc, limit=50)
        self.assertEqual(len(spill), 50)
        self.assertEqual(
            sum(1 for r in spill if r["source"].startswith("NCO.")), 5
        )

    def test_audit_alert_warnings_and_exec_failures(self):
        """Verify dev_mode warnings, exec failures, and colon-path skips."""
        with tempfile.TemporaryDirectory() as tmp:
            # Logic: populate XML finding, excluded manifest, and inline skip.
            _write_file(
                tmp,
                "shellcheck.checkstyle.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<checkstyle version="4.3">'
                '<file name="./ush/a.sh"><error line="4" severity="warning" '
                'source="ShellCheck.SC2086" message="Quote var"/></file>'
                "</checkstyle>\n",
            )
            _write_file(tmp, "nco_conventions.checkstyle.xml", EMPTY_XML)
            _write_file(
                tmp,
                "excluded_files_from_list.txt",
                "./ecf/*\nMATCHED_FILE: ecf/job.ecf (pattern: ./ecf/*)\n",
            )
            # Decision: include colon in path to test INLINE_SKIP_RE anchoring.
            _write_file(
                tmp,
                "inline_skipped_directives.txt",
                "dir:1/a.sh:12:# ci-skip: bash_setx\n",
            )
            _write_file(
                tmp,
                "ci_artifact_bash.log",
                "WARNING (dev_mode): development_mode_sha_bypass=YES\n"
                "WARNING (tool_stderr): source=ShellCheck | note\n"
                "GLOBAL_SKIP: bash_setx | REASON: label\n"
                "SKIPPED_FILE: ecf/job.ecf | REASON: exclude_file_list\n"
                "SKIPPED_CHECK: ush/a.sh | CHECK: bash_setx\n"
                "FAIL (missing_exclude_file): test operational failure\n"
                "SUMMARY: bash-check exiting with status 1\n",
            )
            body, has_findings = MOD.build_summary(tmp)
            # Justification: findings, warnings, and skips must all be reported.
            self.assertTrue(has_findings)
            self.assertIn("Audit Alert", body)
            self.assertIn("### Execution Failures", body)
            self.assertIn("### Tool Warnings", body)
            self.assertIn("dev&#95;mode", body)
            self.assertIn("### Findings", body)
            self.assertIn("dir&#58;1&#47;a&#46;sh", body)

    def test_untrusted_exclude_rule_classes_and_grammar_failure(self):
        """Verify DIR/EXT/FILE exclude counters and invalid_exclude_rule."""
        with tempfile.TemporaryDirectory() as tmp:
            # Logic: stage DIR, EXT, and FILE rules plus invalid_exclude_rule.
            _write_file(tmp, "shellcheck.checkstyle.xml", EMPTY_XML)
            _write_file(tmp, "nco_conventions.checkstyle.xml", EMPTY_XML)
            _write_file(
                tmp,
                "excluded_files_from_list.txt",
                "./ecf/*\n*.env\n./ush/setup.sh\n",
            )
            _write_file(
                tmp,
                "ci_artifact_bash.log",
                "EXCLUDED_RULE: type=DIR | pattern=./ecf/*\n"
                "EXCLUDED_RULE: type=EXT | pattern=*.env\n"
                "EXCLUDED_RULE: type=FILE | pattern=./ush/setup.sh\n"
                "EXCLUDED_RULE: type=GLOB | pattern=./parm/[ab]*.inc\n"
                "FAIL (invalid_exclude_rule): traversal ../etc in .lst\n"
                "SUMMARY: bash-check exiting with status 1\n",
            )
            body, has_findings = MOD.build_summary(tmp)
            # Justification: rule counters and grammar failures must surface.
            self.assertTrue(has_findings)
            self.assertIn("DIR=1, EXT=1, FILE=1, GLOB=1", body)
            self.assertIn("invalid&#95;exclude&#95;rule", body)

    def test_untrusted_target_and_symlink_filetype_failures(self):
        """Verify disguised binary/shebang and mismatched symlink failures."""
        with tempfile.TemporaryDirectory() as tmp:
            # Logic: stage NCO file-type finding and symlink/target failures.
            _write_file(tmp, "shellcheck.checkstyle.xml", EMPTY_XML)
            _write_file(
                tmp,
                "nco_conventions.checkstyle.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<checkstyle version="4.3">'
                '<file name="ush/elf.sh"><error line="1" column="1" '
                'severity="error" source="NCO.Bash.FileType" '
                'message="Binary NUL byte in candidate"/></file>'
                "</checkstyle>\n",
            )
            _write_file(
                tmp,
                "ci_artifact_bash.log",
                "FAIL (invalid_target_filetype): ush/elf.sh has NUL bytes\n"
                "FAIL (invalid_symlink_target_type): jobs/j.sh -> run.py\n"
                "SUMMARY: bash-check exiting with status 1\n",
            )
            body, has_findings = MOD.build_summary(tmp)
            # Justification: untrusted file/symlink type checks must fail closed.
            self.assertTrue(has_findings)
            self.assertIn("invalid&#95;target&#95;filetype", body)
            self.assertIn("invalid&#95;symlink&#95;target&#95;type", body)
            self.assertIn("NCO&#46;Bash&#46;FileType", body)

    def test_missing_summary_line_fails_closed_as_incomplete(self):
        """Verify central log without SUMMARY synthesizes incomplete_run."""
        with tempfile.TemporaryDirectory() as tmp:
            # Logic: omit final SUMMARY line to simulate truncated runner log.
            _write_file(tmp, "shellcheck.checkstyle.xml", EMPTY_XML)
            _write_file(tmp, "nco_conventions.checkstyle.xml", EMPTY_XML)
            _write_file(
                tmp,
                "ci_artifact_bash.log",
                "CHECKED_FILE: ush/run.sh | CHECKS: bash_shellcheck\n",
            )
            body, has_findings = MOD.build_summary(tmp)
            # Justification: aborted run without SUMMARY must never pass.
            self.assertTrue(has_findings)
            self.assertIn("incomplete&#95;run", body)

    def test_oversized_cap_degrades_gracefully_and_reads_tail(self):
        """Verify 10 MiB cap emits notice and recovers tail SUMMARY status."""
        with tempfile.TemporaryDirectory() as tmp:
            _write_file(tmp, "shellcheck.checkstyle.xml", EMPTY_XML)
            _write_file(tmp, "nco_conventions.checkstyle.xml", EMPTY_XML)
            # Logic: pad log beyond patched 256-byte cap with SUMMARY at tail.
            padding = "CHECKED_FILE: ush/pad.sh | CHECKS: sc\n" * 15
            log_text = padding + "SUMMARY: bash-check exiting with status 1\n"
            _write_file(tmp, "ci_artifact_bash.log", log_text)
            with patch.object(MOD, "MAX_ARTIFACT_BYTES", 256), patch.object(
                MOD, "LOG_TAIL_BYTES", 128
            ):
                body, has_findings = MOD.build_summary(tmp)
            # Justification: oversized log must still detect exit status 1.
            self.assertTrue(has_findings)
            self.assertIn("Artifact Size Cap Notice", body)

    def test_summary_truncation_always_closes_details(self):
        """Verify tight MAX_SUMMARY_CHARS always closes <details> cleanly."""
        with tempfile.TemporaryDirectory() as tmp:
            _write_file(tmp, "shellcheck.checkstyle.xml", EMPTY_XML)
            _write_file(tmp, "nco_conventions.checkstyle.xml", EMPTY_XML)
            # Logic: emit 40 checked files to force summary truncation.
            lines = [
                f"CHECKED_FILE: ush/script_{i}.sh | CHECKS: sc\n"
                for i in range(40)
            ]
            lines.append("SUMMARY: bash-check exiting with status 0\n")
            _write_file(tmp, "ci_artifact_bash.log", "".join(lines))
            with patch.object(MOD, "MAX_SUMMARY_CHARS", 650):
                body, _ = MOD.build_summary(tmp)
            # Justification: every opened <details> must have matching close.
            self.assertEqual(body.count("<details>"), body.count("</details>"))
            self.assertIn("Summary truncated to fit GitHub limit", body)

    def test_cli_fail_closed_errors(self):
        """Verify invalid argv exits 2 and malformed/missing artifacts exit 1."""
        # Logic: wrong argument count returns exit code 2.
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            self.assertEqual(MOD.main(["only_one_arg"]), 2)
        with tempfile.TemporaryDirectory() as tmp:
            # Logic: malformed XML triggers ET.ParseError -> exit code 1.
            _write_file(tmp, "shellcheck.checkstyle.xml", "<broken")
            _write_file(tmp, "nco_conventions.checkstyle.xml", EMPTY_XML)
            _write_file(
                tmp,
                "ci_artifact_bash.log",
                "SUMMARY: bash-check exiting with status 0\n",
            )
            out_md = os.path.join(tmp, "err.md")
            with contextlib.redirect_stderr(io.StringIO()):
                rc = MOD.main([tmp, out_md])
            # Justification: malformed XML must fail closed with exit 1.
            self.assertEqual(rc, 1)
            with open(out_md, "r", encoding="utf-8") as fh:
                self.assertIn("Summary Generation Failure", fh.read())


if __name__ == "__main__":
    # Logic: execute full unittest suite when run directly via python3.
    unittest.main()