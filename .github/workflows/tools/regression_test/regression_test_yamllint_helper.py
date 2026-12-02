#!/usr/bin/env python3
"""Regression test suite for linter_nco_consistency_yamllint_summary.py.

Located in .github/workflows/tools/regression_test/ to stay colocated with
the Option 1 CI helper tools. Validates clean passes, zero-target runs,
NCO.* vs yamllint.* Checkstyle XML splitting and balanced 50-row spillover,
XSS/Markdown/control-char escaping, operational failure isolation, dev-mode
warning auditing, 10 MiB cap recovery, 65k truncation with guaranteed
<details> closure, and fail-closed CLI errors.
"""

# Decision: use strictly Python standard-library test and I/O modules.
# Justification: runs cleanly under both pytest and direct unittest execution.
import contextlib
import importlib.util
import io
import os
import tempfile
import unittest
from unittest.mock import patch


def _load_yamllint_helper():
    """Dynamically load Pillar 5 Yamllint helper from parent tools dir."""
    # Logic: resolve .github/workflows/tools/ as parent of regression_test/.
    # Justification: avoids hardcoding repo root so tests work anywhere the
    # tools/ subtree is checked out (including isolated temp checkouts).
    tools_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    helper_path = os.path.join(
        tools_dir, "linter_nco_consistency_yamllint_summary.py"
    )
    # Decision: load via importlib.util so hidden '.github' dir is importable.
    spec = importlib.util.spec_from_file_location(
        "linter_nco_consistency_yamllint_summary", helper_path
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# Logic: load module once at import time for fast test execution.
MOD = _load_yamllint_helper()
# Logic: reusable empty Checkstyle v4.3 XML header for synthetic fixtures.
EMPTY_XML = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<checkstyle version="4.3"></checkstyle>\n'
)


def _write_file(directory, name, content):
    """Write UTF-8 fixture file inside temporary test artifact directory."""
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)
    return path


class TestYamllintSummaryHelper(unittest.TestCase):
    """Comprehensive regression tests for Pillar 5 Yamllint summary helper."""

    def test_clean_pass_and_cli_stdout(self):
        """Verify clean run outputs '0', exit 0, and pass headline."""
        with tempfile.TemporaryDirectory() as tmp:
            # Logic: stage valid empty XML and clean central log.
            _write_file(tmp, "yamllint.checkstyle.xml", EMPTY_XML)
            _write_file(
                tmp,
                "ci_artifact_yamllint.log",
                "EVENT_CONTEXT: event=push | workflow=NCO | sha=abc\n"
                "POLICY_SOURCE: workspace (.github/workflows/excl.lst)\n"
                "CHECKED_FILE: config/app.yml | CHECKS: yamllint\n"
                "SUMMARY: yamllint-check exiting with status 0\n",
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
            _write_file(tmp, "yamllint.checkstyle.xml", EMPTY_XML)
            _write_file(
                tmp,
                "ci_artifact_yamllint.log",
                "NO_TARGETS: No eligible YAML target files remained\n"
                "SUMMARY: yamllint-check exiting with status 0\n",
            )
            body, has_findings = MOD.build_summary(tmp)
            # Justification: zero eligible YAML files is not a lint failure.
            self.assertFalse(has_findings)
            self.assertIn(":information_source:", body)

    def test_sanitization_blocks_xss_markdown_and_control_chars(self):
        """Verify md_cell and md_code neutralize HTML, Markdown, and CTRL."""
        payload = "<img src=x onerror=alert(1)>|_[x](y)`\x00\x07\r\n\t"
        cell = MOD.md_cell(payload)
        code = MOD.md_code(payload)
        # Justification: raw HTML tags and Markdown syntax must never survive.
        self.assertNotIn("<img", cell)
        self.assertNotIn("|", cell)
        self.assertNotIn("\x00", cell)
        self.assertNotIn("\x07", cell)
        self.assertNotIn("\n", cell)
        self.assertIn("&lt;img", cell)
        self.assertTrue(code.startswith("<code>") and code.endswith("</code>"))

    def test_checkstyle_splits_nco_and_yamllint_buckets(self):
        """Verify single XML splits NCO.* and yamllint.* findings cleanly."""
        with tempfile.TemporaryDirectory() as tmp:
            xml_path = _write_file(
                tmp,
                "yamllint.checkstyle.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<checkstyle version="4.3">'
                '<file name="./bad_link.yml"><error line="1" column="1" '
                'severity="error" source="NCO.security_symlink" '
                'message="Escapes workspace"/></file>'
                '<file name="./cfg.yaml"><error line="9" column="3" '
                'severity="error" source="yamllint.truthy" '
                'message="truthy value"/></file>'
                "</checkstyle>\n",
            )
            nco_r, yl_r, nco_t, yl_t, over = MOD.parse_checkstyle(xml_path)
            self.assertFalse(over)
            self.assertEqual((nco_t, yl_t), (1, 1))
            self.assertEqual(nco_r[0]["file"], "bad_link.yml")
            self.assertEqual(yl_r[0]["source"], "yamllint.truthy")

    def test_balanced_findings_and_spillover(self):
        """Verify 50-row balanced cap with spillover between NCO and YL."""
        nco = [{"source": f"NCO.s{i}"} for i in range(40)]
        yl = [{"source": f"yamllint.r{i}"} for i in range(40)]
        balanced = MOD.select_balanced_findings(nco, yl, limit=50)
        self.assertEqual(len(balanced), 50)
        self.assertEqual(
            sum(1 for r in balanced if r["source"].startswith("NCO.")), 25
        )
        spill = MOD.select_balanced_findings(nco[:4], yl, limit=50)
        self.assertEqual(len(spill), 50)
        self.assertEqual(
            sum(1 for r in spill if r["source"].startswith("NCO.")), 4
        )

    def test_audit_alert_warnings_and_exec_failures(self):
        """Verify dev_mode warnings, exec failures, and colon-path skips."""
        with tempfile.TemporaryDirectory() as tmp:
            _write_file(
                tmp,
                "yamllint.checkstyle.xml",
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<checkstyle version="4.3">'
                '<file name="./parm/a.yaml"><error line="5" column="2" '
                'severity="error" source="yamllint.octal-values" '
                'message="forbidden octal value"/></file>'
                "</checkstyle>\n",
            )
            _write_file(
                tmp,
                "excluded_files_from_list.txt",
                "./parm/jedi/*\nMATCHED_FILE: parm/jedi/x.yaml (rule)\n",
            )
            # Decision: include colon in path to verify INLINE_SKIP_RE regex.
            _write_file(
                tmp,
                "inline_skipped_directives.txt",
                "cfg:v1/a.yaml:7:# yamllint disable-line rule:truthy\n",
            )
            _write_file(
                tmp,
                "ci_artifact_yamllint.log",
                "WARNING (dev_mode): development_mode_sha_bypass=YES\n"
                "WARNING (tool_stderr): source=yamllint | note\n"
                "GLOBAL_SKIP: yamllint | REASON: maintainer label\n"
                "SKIPPED_FILE: parm/jedi/x.yaml | REASON: exclude_file_list\n"
                "SKIPPED_CHECK: parm/a.yaml | CHECK: yamllint\n"
                "FAIL (missing_exclude_file): test operational failure\n"
                "SUMMARY: yamllint-check exiting with status 1\n",
            )
            body, has_findings = MOD.build_summary(tmp)
            self.assertTrue(has_findings)
            self.assertIn("Audit Alert", body)
            self.assertIn("### Execution Failures", body)
            self.assertIn("### Tool Warnings", body)
            self.assertIn("dev&#95;mode", body)
            self.assertIn("### Findings", body)
            self.assertIn("cfg&#58;v1&#47;a&#46;yaml", body)

    def test_missing_summary_line_fails_closed_as_incomplete(self):
        """Verify central log without SUMMARY synthesizes incomplete_run."""
        with tempfile.TemporaryDirectory() as tmp:
            _write_file(tmp, "yamllint.checkstyle.xml", EMPTY_XML)
            _write_file(
                tmp,
                "ci_artifact_yamllint.log",
                "CHECKED_FILE: cfg.yml | CHECKS: yamllint\n",
            )
            body, has_findings = MOD.build_summary(tmp)
            # Justification: aborted run without SUMMARY must never pass.
            self.assertTrue(has_findings)
            self.assertIn("incomplete&#95;run", body)

    def test_oversized_cap_degrades_gracefully_and_reads_tail(self):
        """Verify 10 MiB cap emits notice and recovers tail SUMMARY status."""
        with tempfile.TemporaryDirectory() as tmp:
            _write_file(tmp, "yamllint.checkstyle.xml", EMPTY_XML)
            padding = "CHECKED_FILE: parm/pad.yml | CHECKS: yamllint\n" * 15
            log_text = (
                padding + "SUMMARY: yamllint-check exiting with status 1\n"
            )
            _write_file(tmp, "ci_artifact_yamllint.log", log_text)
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
            _write_file(tmp, "yamllint.checkstyle.xml", EMPTY_XML)
            lines = [
                f"CHECKED_FILE: parm/file_{i}.yaml | CHECKS: yamllint\n"
                for i in range(40)
            ]
            lines.append("SUMMARY: yamllint-check exiting with status 0\n")
            _write_file(tmp, "ci_artifact_yamllint.log", "".join(lines))
            with patch.object(MOD, "MAX_SUMMARY_CHARS", 650):
                body, _ = MOD.build_summary(tmp)
            # Justification: every opened <details> must have matching close.
            self.assertEqual(body.count("<details>"), body.count("</details>"))
            self.assertIn("Summary truncated to fit GitHub limit", body)

    def test_cli_fail_closed_errors(self):
        """Verify invalid argv exits 2 and malformed/missing artifacts exit 1."""
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            self.assertEqual(MOD.main(["only_one_arg"]), 2)
        with tempfile.TemporaryDirectory() as tmp:
            _write_file(tmp, "yamllint.checkstyle.xml", "<broken")
            _write_file(
                tmp,
                "ci_artifact_yamllint.log",
                "SUMMARY: yamllint-check exiting with status 0\n",
            )
            out_md = os.path.join(tmp, "err.md")
            with contextlib.redirect_stderr(io.StringIO()):
                rc = MOD.main([tmp, out_md])
            self.assertEqual(rc, 1)
            with open(out_md, "r", encoding="utf-8") as fh:
                self.assertIn("Summary Generation Failure", fh.read())


if __name__ == "__main__":
    # Logic: execute full unittest suite when run directly via python3.
    unittest.main()