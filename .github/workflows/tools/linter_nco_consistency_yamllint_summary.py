#!/usr/bin/env python3
"""Render sanitized GitHub Step Summary Markdown from ci_artifact_yamllint.

Release Version: pillar_1_5_ci_1203_0951
Canonical Location: https://github.com/NOAA-EMC/omd-ci-workflow

Parses ci_artifact_yamllint.log, excluded_files_from_list.txt,
inline_skipped_directives.txt, and yamllint.checkstyle.xml under strict
10 MiB streaming caps, splits NCO.* security/policy findings from
yamllint.* defect findings with balanced 50-row spillover, neutralizes
HTML/Markdown/control-character injection, surfaces execution/security
failures independently, and writes a bounded (<65,000 char) Markdown
report for GITHUB_STEP_SUMMARY.
"""

# Decision: import strictly Python standard-library modules.
# Justification: guarantees zero third-party supply-chain exposure and
# full compatibility with python3 -I isolated mode on ephemeral runners.
import os
import re
import sys
import xml.etree.ElementTree as ET

# Decision: embed stable HTML marker comment at top of generated summary.
# Justification: enables deterministic identification in automated tests.
SUMMARY_MARKER = "<!-- yamllint-code-analysis-summary -->"

# Decision: enforce a hard 10 MiB per-file byte ceiling during parsing.
# Justification: blocks CWE-770 memory exhaustion from huge logs or XMLs.
MAX_ARTIFACT_BYTES = 10 * 1024 * 1024

# Decision: read the final 64 KiB when ci_artifact_yamllint.log > 10 MiB.
# Justification: recovers trailing SUMMARY and FAIL lines without OOM.
LOG_TAIL_BYTES = 64 * 1024

# Decision: cap rendered Checkstyle findings table at 50 balanced rows.
# Justification: keeps Step Summary readable while full XML stays in zip.
MAX_FINDING_ROWS = 50

# Decision: cap Step Summary output at 65,000 characters.
# Justification: stays safely below GitHub's 65,536-char summary ceiling.
MAX_SUMMARY_CHARS = 65000

# Decision: cap Audit Trail per-list items so massive repos stay readable.
# Justification: prevents hundreds of checked files from crowding tables.
MAX_AUDIT_LIST_ITEMS = 200

# Decision: encode all ASCII Markdown punctuation characters via &#ord;.
# Justification: prevents table pipe breakouts, spoofed links, emphasis,
# or inline HTML injection from untrusted filenames and skip comments.
MARKDOWN_PUNCTUATION = frozenset("!#$%()*+,-./:;=?@[\]^_`{|}~")

# Logic: lint failure tags represented in Checkstyle XML findings table;
# operational/security failures are surfaced under ### Execution Failures.
LINT_FAIL_TAGS = frozenset({"yamllint"})

# Logic: anchor inline skip parser on rightmost numeric ':line:#directive'.
# Justification: file paths containing colons still split accurately
# without corrupting the file path or 1-based line number.
INLINE_SKIP_RE = re.compile(r"^(.*):([0-9]+):(#.*)$")

# Logic: parse structured FAIL (<code_tag>): <message> central log records.
FAIL_LINE_RE = re.compile(r"^FAIL \(([^)]+)\):\s*(.*)$")

# Logic: parse structured WARNING (<warn_tag>): <message> log records.
WARN_LINE_RE = re.compile(r"^WARNING \(([^)]+)\):\s*(.*)$")

# Logic: parse EXCLUDED_RULE: type=<DIR|EXT|FILE> | pattern=<pat> records.
EXCL_RULE_RE = re.compile(
    r"^EXCLUDED_RULE:\s*type=(DIR|EXT|FILE)\s*\|\s*pattern=(.+)$"
)

# Logic: parse final SUMMARY exit status emitted by yamllint-check step.
SUMMARY_RE = re.compile(
    r"^SUMMARY:\s*yamllint-check exiting with status\s+([0-9]+)\s*$"
)


def _strip_ctrl(text):
    """Remove forbidden ASCII control characters and normalize whitespace."""
    # Decision: coerce None to empty string and convert CR/LF/TAB to space.
    # Justification: prevents multi-line table breakouts and terminal/log
    # control-sequence injection (CWE-117 / ANSI escape sequences).
    if text is None:
        return ""
    raw = str(text).replace("\r", " ").replace("\n", " ").replace("\t", " ")
    out = []
    for ch in raw:
        code = ord(ch)
        if code < 32 or code == 127:
            continue
        out.append(ch)
    return "".join(out)


def _escape_markdown_text(text):
    """HTML- and Markdown-escape untrusted text into literal entities."""
    # Logic: escape XML/HTML metacharacters first, then encode remaining
    # ASCII Markdown punctuation as decimal numeric character references.
    cleaned = _strip_ctrl(text)
    out = []
    for ch in cleaned:
        if ch == "&":
            out.append("&amp;")
        elif ch == "<":
            out.append("&lt;")
        elif ch == ">":
            out.append("&gt;")
        elif ch == '"':
            out.append("&quot;")
        elif ch == "'":
            out.append("&#39;")
        elif ch in MARKDOWN_PUNCTUATION:
            out.append(f"&#{ord(ch)};")
        else:
            out.append(ch)
    return "".join(out)


def md_cell(text, max_len=240):
    """Sanitize and bound arbitrary untrusted text for a Markdown cell."""
    # Decision: truncate raw cleaned text prior to entity expansion.
    # Justification: avoids slicing an HTML entity mid-token.
    cleaned = _strip_ctrl(text).strip()
    if max_len and len(cleaned) > max_len:
        cut = max_len - 3
        cleaned = cleaned[:cut] + "..."
    return _escape_markdown_text(cleaned)


def md_code(text, max_len=240):
    """Wrap sanitized untrusted text inside literal HTML <code> tags."""
    # Justification: HTML <code> inside Markdown tables cannot be broken by
    # embedded backticks once md_cell encodes all punctuation characters.
    return f"<code>{md_cell(text, max_len=max_len)}</code>"


def _iter_bounded_lines(file_path):
    """Yield (lines, oversized_flag) up to MAX_ARTIFACT_BYTES safely."""
    # Logic: return empty result if optional audit file was not created.
    if not os.path.isfile(file_path):
        return [], False

    file_size = os.path.getsize(file_path)
    oversized = file_size > MAX_ARTIFACT_BYTES
    lines = []
    bytes_read = 0

    # Decision: read line-by-line in binary mode with UTF-8 replace decode.
    # Justification: enforces byte budget before allocating large strings
    # and tolerates non-UTF-8 byte sequences in untrusted comments safely.
    with open(file_path, "rb") as fh:
        while True:
            chunk = fh.readline(65536)
            if not chunk:
                break
            bytes_read += len(chunk)
            if bytes_read > MAX_ARTIFACT_BYTES:
                oversized = True
                break
            decoded = chunk.decode("utf-8", errors="replace").rstrip("\r\n")
            lines.append(decoded)
    return lines, oversized


def parse_checkstyle(xml_path):
    """Stream yamllint.checkstyle.xml into NCO.* and yamllint.* buckets.

    Returns (nco_rows, yl_rows, nco_total, yl_total, oversized). Raises
    ValueError if missing, empty, or not a regular file, and raises
    ET.ParseError if XML is malformed.
    """
    # Decision: fail closed when required Checkstyle XML file is absent.
    # Justification: missing XML indicates a broken or tampered artifact.
    if not os.path.isfile(xml_path):
        raise ValueError(f"Required Checkstyle XML missing: {xml_path}")

    file_size = os.path.getsize(xml_path)
    if file_size == 0:
        raise ValueError(f"Required Checkstyle XML is empty: {xml_path}")

    # Decision: skip full XML parse if file exceeds MAX_ARTIFACT_BYTES.
    # Justification: protects runner memory from multi-megabyte XML bombs.
    if file_size > MAX_ARTIFACT_BYTES:
        return [], [], 0, 0, True

    nco_rows = []
    yl_rows = []
    nco_total = 0
    yl_total = 0
    current_file = ""

    # Logic: stream start/end events via ET.iterparse and clear elements
    # immediately after processing to maintain O(1) XML tree memory.
    context = ET.iterparse(xml_path, events=("start", "end"))
    for event, elem in context:
        if event == "start" and elem.tag == "file":
            raw_name = elem.attrib.get("name", "")
            if raw_name.startswith("./"):
                current_file = raw_name[2:]
            else:
                current_file = raw_name
        elif event == "end" and elem.tag == "error":
            source = elem.attrib.get("source", "yamllint.syntax")
            row = {
                "file": current_file,
                "line": elem.attrib.get("line", "1"),
                "column": elem.attrib.get("column", "1"),
                "severity": elem.attrib.get("severity", "error"),
                "source": source,
                "message": elem.attrib.get("message", ""),
            }
            if source.startswith("NCO."):
                nco_total += 1
                if len(nco_rows) < MAX_FINDING_ROWS:
                    nco_rows.append(row)
            else:
                yl_total += 1
                if len(yl_rows) < MAX_FINDING_ROWS:
                    yl_rows.append(row)
            elem.clear()
        elif event == "end" and elem.tag == "file":
            elem.clear()

    return nco_rows, yl_rows, nco_total, yl_total, False


def select_balanced_findings(nco_rows, yl_rows, limit=MAX_FINDING_ROWS):
    """Balance NCO security/policy findings and yamllint defect findings."""
    # Decision: allocate half of limit to each bucket with unused spillover.
    # Justification: ensures high-volume YAML syntax findings never crowd
    # out NCO.Yamllint.ExcludePolicy, FileType, or Security errors.
    if limit <= 0:
        return []
    half = limit // 2
    take_nco = min(len(nco_rows), half)
    take_yl = min(len(yl_rows), limit - take_nco)

    # Logic: reclaim unused yamllint quota if NCO has additional rows.
    rem = limit - (take_nco + take_yl)
    if rem > 0 and len(nco_rows) > take_nco:
        extra_nco = min(len(nco_rows) - take_nco, rem)
        take_nco += extra_nco
        rem -= extra_nco

    # Logic: reclaim unused NCO quota if yamllint has additional rows.
    if rem > 0 and len(yl_rows) > take_yl:
        extra_yl = min(len(yl_rows) - take_yl, rem)
        take_yl += extra_yl

    return list(nco_rows[:take_nco]) + list(yl_rows[:take_yl])


def read_excluded_entries(excl_path):
    """Parse excluded_files_from_list.txt into (rules, matched, oversized)."""
    lines, oversized = _iter_bounded_lines(excl_path)
    rules = []
    matched = []
    for raw in lines:
        stripped = raw.strip()
        if not stripped:
            continue
        if stripped.startswith("MATCHED_FILE:"):
            matched.append(stripped.split(":", 1)[1].strip())
        else:
            rules.append(stripped)
    return rules, matched, oversized


def read_inline_skips(skip_path):
    """Parse inline_skipped_directives.txt into structured skip dicts."""
    lines, oversized = _iter_bounded_lines(skip_path)
    skips = []
    for raw in lines:
        stripped = raw.strip()
        if not stripped:
            continue
        match = INLINE_SKIP_RE.match(stripped)
        if match:
            skips.append(
                {
                    "file": match.group(1),
                    "line": match.group(2),
                    "directive": match.group(3),
                }
            )
        else:
            skips.append({"file": stripped, "line": "?", "directive": ""})
    return skips, oversized


def _consume_log_line(line, state, tail_only=False):
    """Update central log parser state from a single log record."""
    # Logic: in tail_only recovery mode, inspect only FAIL/WARNING/SUMMARY
    # records so checked/skipped file counts are not double-counted.
    if not tail_only:
        if line.startswith("EVENT_CONTEXT:"):
            state["event_context"] = line.split(":", 1)[1].strip()
            return
        if line.startswith("POLICY_SOURCE:"):
            state["policy_source"] = line.split(":", 1)[1].strip()
            return
        if line.startswith("NO_TARGETS:"):
            state["no_targets"] = True
            return
        if line.startswith("CHECKED_FILE:"):
            state["checked_count"] += 1
            if len(state["checked_files"]) < MAX_AUDIT_LIST_ITEMS:
                state["checked_files"].append(line.split(":", 1)[1].strip())
            return
        if line.startswith("SKIPPED_FILE:"):
            state["skipped_files"].append(line.split(":", 1)[1].strip())
            return
        if line.startswith("SKIPPED_CHECK:"):
            state["skipped_checks"].append(line.split(":", 1)[1].strip())
            return
        if line.startswith("GLOBAL_SKIP:"):
            state["global_skips"].append(line.split(":", 1)[1].strip())
            return
        excl_m = EXCL_RULE_RE.match(line)
        if excl_m:
            r_type = excl_m.group(1)
            state["rule_types"][r_type] = (
                state["rule_types"].get(r_type, 0) + 1
            )
            return

    warn_m = WARN_LINE_RE.match(line)
    if warn_m:
        pair = (warn_m.group(1), warn_m.group(2))
        if pair not in state["warnings"]:
            state["warnings"].append(pair)
        return

    fail_m = FAIL_LINE_RE.match(line)
    if fail_m:
        tag, detail = fail_m.group(1), fail_m.group(2)
        if tag in LINT_FAIL_TAGS:
            state["lint_fail_tags"].append(tag)
        else:
            pair = (tag, detail)
            if pair not in state["exec_failures"]:
                state["exec_failures"].append(pair)
        return

    sum_m = SUMMARY_RE.match(line)
    if sum_m:
        state["summary_rc"] = int(sum_m.group(1))


def parse_central_log(log_path):
    """Parse ci_artifact_yamllint.log with 10 MiB cap and tail recovery."""
    # Decision: fail closed if central audit log is missing or 0 bytes.
    if not os.path.isfile(log_path):
        raise ValueError(f"Required central log missing: {log_path}")
    file_size = os.path.getsize(log_path)
    if file_size == 0:
        raise ValueError(f"Required central log is empty: {log_path}")

    state = {
        "event_context": "",
        "policy_source": "",
        "no_targets": False,
        "checked_count": 0,
        "checked_files": [],
        "skipped_files": [],
        "skipped_checks": [],
        "global_skips": [],
        "rule_types": {"DIR": 0, "EXT": 0, "FILE": 0},
        "warnings": [],
        "lint_fail_tags": [],
        "exec_failures": [],
        "summary_rc": None,
        "oversized": False,
    }

    lines, oversized = _iter_bounded_lines(log_path)
    state["oversized"] = oversized
    for line in lines:
        _consume_log_line(line, state, tail_only=False)

    # Logic: if file exceeded MAX_ARTIFACT_BYTES, seek to last LOG_TAIL_BYTES
    # to recover trailing SUMMARY status and late FAIL/WARNING records.
    if oversized and file_size > LOG_TAIL_BYTES:
        with open(log_path, "rb") as fh:
            fh.seek(max(0, file_size - LOG_TAIL_BYTES))
            tail_raw = fh.read(LOG_TAIL_BYTES).decode(
                "utf-8", errors="replace"
            )
        tail_lines = tail_raw.splitlines()
        # Discard first partial line after mid-file byte seek.
        for t_line in tail_lines[1:]:
            _consume_log_line(t_line, state, tail_only=True)

    # Decision: synthesize incomplete_run failure if SUMMARY line is missing.
    # Justification: an aborted or truncated yamllint-check must fail closed.
    if state["summary_rc"] is None:
        state["exec_failures"].append(
            (
                "incomplete_run",
                "Central log missing final SUMMARY status record.",
            )
        )
        state["summary_rc"] = 1

    return state


def _truncate_preserving_details(markdown_text, max_chars):
    """Bound summary length while guaranteeing balanced <details> tags."""
    if len(markdown_text) <= max_chars:
        return markdown_text

    notice_open = (
        "\n\n*(Summary truncated to fit GitHub limit; download "
        "`ci_artifact_yamllint` for full logs.)*\n</details>\n"
    )
    notice_plain = (
        "\n\n*(Summary truncated to fit GitHub limit; download "
        "`ci_artifact_yamllint` for full logs.)*\n"
    )

    budget = max(120, max_chars - len(notice_open))
    prefix = markdown_text[:budget]
    last_nl = prefix.rfind("\n")
    if last_nl > budget // 2:
        prefix = prefix[:last_nl]

    # Logic: if truncation sliced inside an unclosed <details> block,
    # append '</details>' so GitHub Markdown structure never breaks.
    if prefix.count("<details>") > prefix.count("</details>"):
        return prefix + notice_open
    return prefix + notice_plain


def build_summary(artifact_dir):
    """Build sanitized Step Summary Markdown and return (body, has_findings).

    Reads ci_artifact_yamllint artifacts from artifact_dir and returns a
    bounded Markdown summary string plus a boolean findings flag.
    """
    yl_xml = os.path.join(artifact_dir, "yamllint.checkstyle.xml")
    log_path = os.path.join(artifact_dir, "ci_artifact_yamllint.log")
    excl_path = os.path.join(artifact_dir, "excluded_files_from_list.txt")
    skip_path = os.path.join(artifact_dir, "inline_skipped_directives.txt")

    nco_rows, yl_rows, nco_total, yl_total, xml_over = parse_checkstyle(
        yl_xml
    )
    log_state = parse_central_log(log_path)
    excl_rules, matched_excl, excl_over = read_excluded_entries(excl_path)
    inline_skips, skip_over = read_inline_skips(skip_path)

    any_oversized = (
        xml_over or log_state["oversized"] or excl_over or skip_over
    )
    total_xml_findings = nco_total + yl_total
    exec_failures = log_state["exec_failures"]

    has_findings = bool(
        total_xml_findings > 0
        or exec_failures
        or log_state["lint_fail_tags"]
        or log_state["summary_rc"] != 0
    )

    out = [SUMMARY_MARKER, "## NCO Yamllint Consistency CI", ""]

    checked_cnt = log_state["checked_count"]
    if has_findings:
        out.append(
            f":x: **Yamllint consistency check failed** "
            f"(**{total_xml_findings}** finding(s), "
            f"**{len(exec_failures)}** execution/security failure(s) "
            f"across **{checked_cnt}** checked file(s))."
        )
    elif log_state["no_targets"]:
        out.append(
            ":information_source: **No eligible YAML target files remained** "
            "after selection and exclusions; checks were skipped."
        )
    else:
        out.append(
            ":white_check_mark: **No YAML syntax or defect issues found** "
            f"across **{checked_cnt}** checked file(s)."
        )
    out.append("")

    if any_oversized:
        out.append(
            "> :warning: **Artifact Size Cap Notice:** One or more artifact "
            "files exceeded the 10 MiB safety limit; summary output was "
            "bounded while preserving final run status."
        )
        out.append("")

    has_audit_skips = any(
        [
            log_state["global_skips"],
            excl_rules,
            matched_excl,
            log_state["skipped_files"],
            log_state["skipped_checks"],
            inline_skips,
        ]
    )
    if has_audit_skips:
        out.append(
            "> :warning: **Audit Alert:** Exclusions, overrides, or inline "
            f"skips active (Global overrides: "
            f"**{len(log_state['global_skips'])}**, "
            f"Exclude rules: **{len(excl_rules)}**, "
            f"Matched excluded: **{len(matched_excl)}**, "
            f"Skipped files: **{len(log_state['skipped_files'])}**, "
            f"Skipped checks: **{len(log_state['skipped_checks'])}**, "
            f"Inline skips: **{len(inline_skips)}**)."
        )
        out.append("")

    if exec_failures:
        out.append("### Execution Failures")
        out.append("")
        for f_tag, f_detail in exec_failures[:MAX_FINDING_ROWS]:
            out.append(f"- {md_code(f_tag)}: {md_cell(f_detail, max_len=320)}")
        out.append("")

    if log_state["warnings"]:
        out.append("### Tool Warnings")
        out.append("")
        for w_tag, w_msg in log_state["warnings"][:MAX_FINDING_ROWS]:
            out.append(f"- {md_code(w_tag)}: {md_cell(w_msg, max_len=320)}")
        out.append("")

    balanced = select_balanced_findings(
        nco_rows, yl_rows, limit=MAX_FINDING_ROWS
    )
    if balanced:
        out.append("### Findings")
        out.append("")
        out.append("| File | Line | Col | Severity | Rule | Message |")
        out.append("| --- | --- | --- | --- | --- | --- |")
        for row in balanced:
            out.append(
                f"| {md_code(row['file'])} "
                f"| {md_cell(row['line'], max_len=16)} "
                f"| {md_cell(row['column'], max_len=16)} "
                f"| {md_cell(row['severity'], max_len=24)} "
                f"| {md_code(row['source'], max_len=80)} "
                f"| {md_cell(row['message'], max_len=240)} |"
            )
        if total_xml_findings > len(balanced):
            omitted = total_xml_findings - len(balanced)
            out.append("")
            out.append(
                f"*Showing {len(balanced)} of {total_xml_findings} findings "
                f"({omitted} additional finding(s) in "
                "`ci_artifact_yamllint`).*"
            )
        out.append("")

    rt = log_state["rule_types"]
    out.append("<details>")
    out.append(
        f"<summary>Audit Trail: Checked ({checked_cnt}) | "
        f"Exclude Rules ({len(excl_rules)}: DIR={rt.get('DIR', 0)}, "
        f"EXT={rt.get('EXT', 0)}, FILE={rt.get('FILE', 0)}) | "
        f"Skipped Files ({len(log_state['skipped_files'])}) | "
        f"Inline Skips ({len(inline_skips)})</summary>"
    )
    out.append("")

    if log_state["event_context"]:
        out.append(
            f"- **Event Context:** "
            f"{md_code(log_state['event_context'], max_len=300)}"
        )
    if log_state["policy_source"]:
        out.append(
            f"- **Exclusion Policy Source:** "
            f"{md_code(log_state['policy_source'], max_len=240)}"
        )
    out.append("")

    if log_state["global_skips"]:
        out.append("**Global Overrides:**")
        for item in log_state["global_skips"][:MAX_AUDIT_LIST_ITEMS]:
            out.append(f"- {md_code(item)}")
        out.append("")

    if excl_rules:
        out.append("**Configured `exclude_file_list_Yamllint.lst` Rules:**")
        for rule in excl_rules[:MAX_AUDIT_LIST_ITEMS]:
            out.append(f"- {md_code(rule)}")
        out.append("")

    if matched_excl:
        out.append("**Matched Files Excluded by Manifest:**")
        for m_item in matched_excl[:MAX_AUDIT_LIST_ITEMS]:
            out.append(f"- {md_code(m_item)}")
        out.append("")

    if log_state["skipped_checks"]:
        out.append("**Per-Check Inline Skips:**")
        for sc_item in log_state["skipped_checks"][:MAX_AUDIT_LIST_ITEMS]:
            out.append(f"- {md_code(sc_item)}")
        out.append("")

    if inline_skips:
        out.append(
            "**Inline Skip Directives "
            "(`# ci-skip`, `# ci-ignore`, `# yamllint disable`):**"
        )
        out.append("")
        out.append("| File | Line | Directive |")
        out.append("| --- | --- | --- |")
        for rec in inline_skips[:MAX_AUDIT_LIST_ITEMS]:
            out.append(
                f"| {md_code(rec['file'])} "
                f"| {md_cell(rec['line'], max_len=16)} "
                f"| {md_code(rec['directive'], max_len=200)} |"
            )
        out.append("")

    if log_state["checked_files"]:
        out.append("**Checked Files:**")
        for cf_item in log_state["checked_files"][:MAX_AUDIT_LIST_ITEMS]:
            out.append(f"- {md_code(cf_item)}")
        if checked_cnt > len(log_state["checked_files"]):
            extra_cf = checked_cnt - len(log_state["checked_files"])
            out.append(f"- *(+{extra_cf} more checked file(s) in log)*")
        out.append("")

    out.append("</details>")
    out.append("")

    final_md = _truncate_preserving_details(
        "\n".join(out), MAX_SUMMARY_CHARS
    )
    return final_md, has_findings


def _write_failure_fallback(output_md, reason):
    """Write a safe fallback Markdown summary if artifact parsing fails."""
    safe_reason = md_cell(reason, max_len=320)
    fallback = (
        f"{SUMMARY_MARKER}\n"
        "## NCO Yamllint Consistency CI -- Summary Generation Failure\n\n"
        ":x: Failed to parse `ci_artifact_yamllint` diagnostic files: "
        f"<code>{safe_reason}</code>\n"
    )
    with open(output_md, "w", encoding="utf-8") as fh:
        fh.write(fallback)


def main(argv=None):
    """CLI entry point: <ci_artifact_dir> <output_md>."""
    args = sys.argv[1:] if argv is None else list(argv)
    if len(args) != 2:
        sys.stderr.write(
            "Usage: linter_nco_consistency_yamllint_summary.py "
            "<ci_artifact_dir> <output_md>\n"
        )
        return 2

    artifact_dir, output_md = args[0], args[1]
    try:
        summary_md, has_findings = build_summary(artifact_dir)
        with open(output_md, "w", encoding="utf-8") as fh:
            fh.write(summary_md)
    except (OSError, ValueError, ET.ParseError) as exc:
        sys.stderr.write(f"Summary generation error: {exc}\n")
        try:
            _write_failure_fallback(output_md, str(exc))
        except OSError:
            pass
        return 1

    # Print '1' when findings/failures exist or '0' when clean for callers.
    sys.stdout.write("1\n" if has_findings else "0\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())