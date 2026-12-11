#!/usr/bin/env python3
"""Regression test suite for hpc_standard_bash_summary.py.

Canonical Location: https://github.com/NOAA-EMC/omd-ci-workflow

Covers --emit-log XML streaming, Step Summary rendering, --pr-comment
sticky comment generation, balanced finding spillover, XSS/Markdown/
control-byte sanitization, symlink rejection, 10 MiB tail recovery,
65,000-char <details>-safe truncation, and CLI error codes using
strictly Python standard-library modules.
"""

import contextlib
import importlib.util
import io
import os
import tempfile
import unittest
from unittest.mock import patch


def _load_helper_module():
    """Load parent .github/workflows/tools/hpc_standard_bash_summary.py."""
    tools_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    helper_path = os.path.join(tools_dir, "hpc_standard_bash_summary.py")
    spec = importlib.util.spec_from_file_location(
        "hpc_standard_bash_summary", helper_path
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


HELPER = _load_helper_module()


def _write_file(directory, name, content):
    """Write UTF-8 fixture file inside temporary test artifact directory."""
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(content)
    return path


def _read_file(path):
    """Read UTF-8 text file cleanly with deterministic handle closure."""
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read()


class TestHpcStandardBashSummary(unittest.TestCase):
    """Regression tests for Pillar 1 HPC Standard Bash CI helper."""

    def test_emit_log_streams_xml_findings_and_sanitizes(self):
        """Verify --emit-log streams every XML error as sanitized FAIL."""
        xml_body = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<checkstyle version="4.3">\n'
            '  <file name="./ush/run_fcst.sh">\n'
            '    <error line="12" column="5" severity="warning" '
            'message="Quote &quot;$var&quot;\tnow" '
            'source="ShellCheck.SC2086"/>\n'
            '    <error line="19" column="1" severity="error" '
            'message="Syntax error" source="ShellCheck.SC1073"/>\n'
            "  </file>\n"
            "</checkstyle>\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = _write_file(tmp, "shellcheck.checkstyle.xml", xml_body)
            stdout_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf):
                rc = HELPER.main(["--emit-log", xml_path])
            self.assertEqual(rc, 0)
            lines = stdout_buf.getvalue().splitlines()
            self.assertEqual(len(lines), 2)
            self.assertEqual(
                lines[0],
                'FAIL (bash_shellcheck): ush/run_fcst.sh:12:5 '
                '[warning] [ShellCheck.SC2086] Quote "$var" now',
            )
            self.assertEqual(
                lines[1],
                "FAIL (bash_shellcheck): ush/run_fcst.sh:19:1 "
                "[error] [ShellCheck.SC1073] Syntax error",
            )

    def test_emit_log_oversized_xml_and_symlink_rejection(self):
        """Verify --emit-log warns on oversized XML and rejects symlinks."""
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = _write_file(
                tmp,
                "shellcheck.checkstyle.xml",
                '<?xml version="1.0"?><checkstyle version="4.3"/>\n',
            )
            stdout_buf = io.StringIO()
            with patch.object(HELPER, "MAX_ARTIFACT_BYTES", 10):
                with contextlib.redirect_stdout(stdout_buf):
                    rc = HELPER.main(["--emit-log", xml_path])
            self.assertEqual(rc, 0)
            self.assertIn("WARNING (xml_oversized):", stdout_buf.getvalue())

            sym_path = os.path.join(tmp, "link.xml")
            os.symlink(xml_path, sym_path)
            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc_sym = HELPER.main(["--emit-log", sym_path])
            self.assertEqual(rc_sym, 1)
            self.assertIn("symlink", stderr_buf.getvalue())

    def test_clean_pass_and_no_targets_step_summary(self):
        """Verify clean pass and NO_TARGETS rendering and CLI exit codes."""
        with tempfile.TemporaryDirectory() as tmp:
            _write_file(
                tmp,
                "ci_artifact_bash.log",
                "EVENT_CONTEXT: event=push | workflow=hpc_standard_bash\n"
                "POLICY_SOURCE: workspace (.github/workflows/"
                "exclude_file_list_Bash.lst)\n"
                "CHECKED_FILE: ush/clean.sh | CHECKS: bash_shellcheck\n"
                "SUMMARY: bash-check exiting with status 0\n",
            )
            out_md = os.path.join(tmp, "summary.md")
            stdout_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf):
                rc = HELPER.main([tmp, out_md])
            self.assertEqual(rc, 0)
            self.assertEqual(stdout_buf.getvalue().strip(), "0")
            body = _read_file(out_md)
            self.assertTrue(body.startswith(HELPER.SUMMARY_MARKER))
            self.assertIn("## HPC Standard Bash CI", body)
            self.assertIn("No Bash syntax or convention issues found", body)

            _write_file(
                tmp,
                "ci_artifact_bash.log",
                "NO_TARGETS: No eligible Bash target files remained\n"
                "SUMMARY: bash-check exiting with status 0\n",
            )
            md_nt, has_f = HELPER.build_summary(tmp)
            self.assertFalse(has_f)
            self.assertIn("No eligible Bash target files remained", md_nt)

    def test_shellcheck_fail_lines_do_not_inflate_exec_failures(self):
        """Verify FAIL (bash_shellcheck) lines stay out of exec_failures."""
        with tempfile.TemporaryDirectory() as tmp:
            _write_file(
                tmp,
                "ci_artifact_bash.log",
                "CHECKED_FILE: ush/bad.sh | CHECKS: bash_shellcheck\n"
                "FAIL (bash_shellcheck): ush/bad.sh:4:1 [error] "
                "[ShellCheck.SC1073] Parse error\n"
                "FAIL (bash_shellcheck): shellcheck exited with code 1\n"
                "SUMMARY: bash-check exiting with status 1\n",
            )
            _write_file(
                tmp,
                "shellcheck.checkstyle.xml",
                '<?xml version="1.0"?><checkstyle version="4.3">'
                '<file name="./ush/bad.sh"><error line="4" column="1" '
                'severity="error" message="Parse error" '
                'source="ShellCheck.SC1073"/></file></checkstyle>\n',
            )
            md_text, has_f = HELPER.build_summary(tmp)
            self.assertTrue(has_f)
            self.assertIn("**0** execution/security failure(s)", md_text)
            self.assertNotIn("### Execution Failures", md_text)
            self.assertIn("### Findings", md_text)

    def test_balanced_findings_spillover_and_omitted_notice(self):
        """Verify 50/50 split with spillover and omitted findings notice."""
        nco_items = [
            f'<file name="a.sh"><error line="{i}" column="1" '
            f'severity="error" message="NCO {i}" source="NCO.setx"/></file>'
            for i in range(1, 5)
        ]
        sc_items = [
            f'<file name="b.sh"><error line="{i}" column="1" '
            f'severity="warning" message="SC {i}" '
            f'source="ShellCheck.SC2000"/></file>'
            for i in range(1, 60)
        ]
        with tempfile.TemporaryDirectory() as tmp:
            _write_file(
                tmp,
                "nco_conventions.checkstyle.xml",
                '<?xml version="1.0"?><checkstyle version="4.3">'
                + "".join(nco_items)
                + "</checkstyle>\n",
            )
            _write_file(
                tmp,
                "shellcheck.checkstyle.xml",
                '<?xml version="1.0"?><checkstyle version="4.3">'
                + "".join(sc_items)
                + "</checkstyle>\n",
            )
            _write_file(
                tmp,
                "ci_artifact_bash.log",
                "SUMMARY: bash-check exiting with status 1\n",
            )
            md_text, has_f = HELPER.build_summary(tmp)
            self.assertTrue(has_f)
            self.assertIn("Showing 50 of 63 findings", md_text)
            self.assertIn("13 additional finding(s)", md_text)

    def test_xss_markdown_and_colon_skip_sanitization(self):
        """Verify HTML/Markdown injection and colon-path skip parsing."""
        with tempfile.TemporaryDirectory() as tmp:
            _write_file(
                tmp,
                "ci_artifact_bash.log",
                "WARNING (dev_mode): bypass active <script>alert(1)</script>"
                "\n"
                "EXCLUDED_RULE: type=DIR | pattern=./sorc/*\n"
                "EXCLUDED_RULE: type=GLOB | pattern=./ush/t?.sh\n"
                "FAIL (invalid_exclude_rule): bad | rule `cmd`\n"
                "SUMMARY: bash-check exiting with status 1\n",
            )
            _write_file(
                tmp,
                "excluded_files_from_list.txt",
                "./sorc/*\nMATCHED_FILE: sorc/x.sh (pattern: ./sorc/*)\n",
            )
            _write_file(
                tmp,
                "inline_skipped_directives.txt",
                "dir:1/sub:2/test.sh:42:# shellcheck disable=SC2086 | <b>x</b>"
                "\n",
            )
            md_text, has_f = HELPER.build_summary(tmp)
            self.assertTrue(has_f)
            self.assertNotIn("<script>", md_text)
            self.assertIn("&lt;script&gt;", md_text)
            self.assertIn("DIR=1, EXT=0, FILE=0, GLOB=1", md_text)
            self.assertIn("### Execution Failures", md_text)
            self.assertIn("### Tool Warnings", md_text)
            self.assertIn("dir&#58;1&#47;sub&#58;2&#47;test&#46;sh", md_text)

    def test_missing_summary_and_tail_recovery(self):
        """Verify fail-closed incomplete_run and 10 MiB tail recovery."""
        with tempfile.TemporaryDirectory() as tmp:
            _write_file(
                tmp,
                "ci_artifact_bash.log",
                "CHECKED_FILE: a.sh | CHECKS: bash_shellcheck\n",
            )
            state = HELPER.parse_central_log(
                os.path.join(tmp, "ci_artifact_bash.log")
            )
            self.assertEqual(state["summary_rc"], 1)
            self.assertTrue(
                any(
                    tag == "incomplete_run"
                    for tag, _ in state["exec_failures"]
                )
            )

            big_log = (
                "CHECKED_FILE: a.sh | CHECKS: bash_shellcheck\n"
                + ("INFO: padding line 0123456789\n" * 40)
                + "FAIL (security_symlink): bad link\n"
                + "SUMMARY: bash-check exiting with status 1\n"
            )
            log_path = _write_file(tmp, "ci_artifact_bash.log", big_log)
            with patch.object(HELPER, "MAX_ARTIFACT_BYTES", 200):
                with patch.object(HELPER, "LOG_TAIL_BYTES", 150):
                    recovered = HELPER.parse_central_log(log_path)
            self.assertTrue(recovered["oversized"])
            self.assertEqual(recovered["checked_count"], 1)
            self.assertEqual(recovered["summary_rc"], 1)
            self.assertTrue(
                any(
                    tag == "security_symlink"
                    for tag, _ in recovered["exec_failures"]
                )
            )

    def test_truncate_preserving_details_tags(self):
        """Verify truncation closes open <details> block cleanly."""
        long_md = (
            "## Header\n\n<details>\n<summary>Log</summary>\n"
            + ("- item line\n" * 100)
            + "</details>\n"
        )
        truncated = HELPER._truncate_preserving_details(long_md, 260)
        self.assertLessEqual(len(truncated), 260)
        self.assertEqual(
            truncated.count("<details>"), truncated.count("</details>")
        )
        self.assertIn("</details>", truncated)

    def test_pr_comment_mode_valid_and_unsafe_run_url(self):
        """Verify --pr-comment marker, run URL safety, and log excerpt."""
        with tempfile.TemporaryDirectory() as tmp:
            _write_file(
                tmp,
                "ci_artifact_bash.log",
                "CHECKED_FILE: ush/test.sh | CHECKS: bash_shellcheck\n"
                "WARNING (dev_mode): bypass active\n"
                "FAIL (bash_shellcheck): ush/test.sh:7:2 [error] "
                "[ShellCheck.SC1073] Bad syntax\n"
                "SUMMARY: bash-check exiting with status 1\n",
            )
            out_md = os.path.join(tmp, "pr_comment.md")
            valid_url = (
                "https://github.com/LinGan-NOAA/rrfs-workflow/"
                "actions/runs/123456789"
            )
            stdout_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf):
                rc = HELPER.main(
                    ["--pr-comment", tmp, out_md, "--run-url", valid_url]
                )
            self.assertEqual(rc, 0)
            self.assertEqual(stdout_buf.getvalue().strip(), "1")
            body = _read_file(out_md)
            self.assertTrue(body.startswith(HELPER.PR_COMMENT_MARKER))
            self.assertIn(valid_url, body)
            self.assertIn("ci_artifact_bash.log", body)
            self.assertIn("Bad syntax", body)

            # Unsafe javascript: or whitespace-injected URL must be dropped.
            unsafe_md, _ = HELPER.build_pr_comment(
                tmp, run_url="javascript:alert(1)"
            )
            self.assertNotIn("javascript:", unsafe_md)
            self.assertNotIn("View Workflow Run", unsafe_md)

    def test_pr_comment_excerpt_overflow_and_cli_error_codes(self):
        """Verify PR excerpt line cap, fallback on error, and CLI exit 2."""
        with tempfile.TemporaryDirectory() as tmp:
            log_lines = [
                f"FAIL (bash_shellcheck): f.sh:{i}:1 [error] [SC] msg {i}"
                for i in range(1, 12)
            ]
            log_lines.append("SUMMARY: bash-check exiting with status 1")
            _write_file(
                tmp, "ci_artifact_bash.log", "\n".join(log_lines) + "\n"
            )
            with patch.object(HELPER, "MAX_LOG_EXCERPT_LINES", 5):
                body, has_f = HELPER.build_pr_comment(tmp)
            self.assertTrue(has_f)
            self.assertIn("+7 more line(s)", body)

            # Missing log triggers exit 1 and writes PR fallback marker.
            empty_dir = os.path.join(tmp, "empty")
            os.makedirs(empty_dir)
            fallback_md = os.path.join(tmp, "fallback.md")
            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                rc_err = HELPER.main(
                    ["--pr-comment", empty_dir, fallback_md]
                )
            self.assertEqual(rc_err, 1)
            fb_body = _read_file(fallback_md)
            self.assertTrue(fb_body.startswith(HELPER.PR_COMMENT_MARKER))
            self.assertIn("Summary Generation Failure", fb_body)

            # Invalid CLI arguments must exit 2.
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(HELPER.main([]), 2)
                self.assertEqual(HELPER.main(["--emit-log"]), 2)
                self.assertEqual(
                    HELPER.main(
                        ["--pr-comment", tmp, fallback_md, "--bad", "x"]
                    ),
                    2,
                )


if __name__ == "__main__":
    unittest.main()