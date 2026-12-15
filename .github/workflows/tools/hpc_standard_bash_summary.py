#!/usr/bin/env python3
"""Render sanitized HPC Standard Bash CI logs, summaries, and PR comments.

Canonical Location: https://github.com/NOAA-EMC/omd-ci-workflow

Supports three isolated stdlib-only CLI modes (python3 -I):
1. --emit-log <xml_path>:
   Streams Checkstyle v4.3 XML findings into single-line FAIL records for
   ci_artifact_bash.log and GitHub Actions step log parity.
2. <ci_artifact_dir> <output_md>:
   Renders sanitized GitHub Step Summary Markdown (<65,000 chars).
3. --pr-comment <ci_artifact_dir> <output_md> --run-url <https_url>:
   Renders sanitized sticky PR comment Markdown (<65,000 chars) with a
   direct run/artifact link and bounded ci_artifact_bash.log excerpt.
"""

# Decision: import strictly Python standard-library modules.
# Justification: guarantees zero third-party supply-chain exposure and
# full compatibility with python3 -I isolated mode on Linux runners.
import os
import re
import sys
import xml.etree.ElementTree as ET

# Decision: embed stable HTML markers at the top of generated Markdown.
# Justification: enables deterministic sticky PR comment upsert and tests.
SUMMARY_MARKER = "<!-- hpc-standard-bash-summary -->"
PR_COMMENT_MARKER = "<!-- hpc-standard-bash-pr-comment -->"

# Decision: enforce a hard 10 MiB per-file byte ceiling during parsing.
# Justification: blocks CWE-770 memory exhaustion from huge logs or XMLs.
MAX_ARTIFACT_BYTES = 10 * 1024 * 1024

# Decision: read the final 64 KiB when ci_artifact_bash.log > 10 MiB.
# Justification: recovers trailing SUMMARY and FAIL lines without OOM.
LOG_TAIL_BYTES = 64 * 1024

# Decision: cap rendered Checkstyle findings table at 50 balanced rows.
# Justification: keeps Step Summary and PR comments readable while full
# logs and XMLs remain downloadable in ci_artifact_bash.
MAX_FINDING_ROWS = 50

# Decision: cap Markdown output at 65,000 characters.
# Justification: stays safely below GitHub's 65,536-char comment/summary cap.
MAX_SUMMARY_CHARS = 65000

# Decision: cap Audit Trail per-list items and PR log excerpt lines.
# Justification: prevents massive repositories from crowding PR threads.
MAX_AUDIT_LIST_ITEMS = 200
MAX_LOG_EXCERPT_LINES = 200

# Decision: encode all ASCII Markdown punctuation characters via &#ord;.
# Justification: prevents table pipe breakouts, spoofed links, emphasis,
# or inline HTML injection from untrusted filenames and skip comments.
MARKDOWN_PUNCTUATION = frozenset(r"!#$%()*+,-./:;=?@[\]^_`{|}~")

# Logic: lint/convention failure tags represented in Checkstyle XMLs;
# operational/security failures are surfaced under ### Execution Failures.
LINT_FAIL_TAGS = frozenset({
    "bash_shellcheck",
    "shebang_script",
    "bash_setx",
    "bash_exitzero",
})

# Logic: anchor inline skip parser on rightmost numeric ':line:#directive'.
INLINE_SKIP_RE = re.compile(r"^(.*):([0-9]+):(#.*)$")

# Logic: parse structured FAIL (<code_tag>): <message> central log records.
FAIL_LINE_RE = re.compile(r"^FAIL \(([^)]+)\):\s*(.*)$")

# Logic: parse structured WARNING (<warn_tag>): <message> log records.
WARN_LINE_RE = re.compile(r"^WARNING \(([^)]+)\):\s*(.*)$")

# Logic: parse EXCLUDED_RULE: type=<DIR|EXT|FILE|GLOB> | pattern=<pat>.
EXCL_RULE_RE = re.compile(
    r"^EXCLUDED_RULE:\s*type=(DIR|EXT|FILE|GLOB)\s*\|\s*pattern=(.+)$"
)

# Logic: parse final SUMMARY exit status emitted by bash-check step.
SUMMARY_RE = re.compile(
    r"^SUMMARY:\s*bash-check exiting with status\s+([0-9]+)\s*$"
)

# Logic: validate safe https:// run URLs for PR comment links.
SAFE_HTTPS_URL_RE = re.compile(
    r"^https://[A-Za-z0-9._~:/?#\[\]@!$&'*+,;=%-]+$"
)


def _ensure_safe_regular_file(file_path, required=False):
    """Verify file_path is not a symlink and is a regular file when present."""
    # Decision: reject symlinks unconditionally when reading artifact files.
    # Justification: blocks symlink traversal in untrusted artifact archives.
    if os.path.islink(file_path):
        raise ValueError(f"Refusing to read symlink artifact: {file_path}")
    if not os.path.exists(file_path):
        if required:
            raise ValueError(f"Required artifact file missing: {file_path}")
        return False
    if not os.path.isfile(file_path):
        raise ValueError(f"Artifact path is not a regular file: {file_path}")
    return True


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
    cleaned = _strip_ctrl(text).strip()
    if max_len and len(cleaned) > max_len:
        cut = max_len - 3
        cleaned = cleaned[:cut] + "..."
    return _escape_markdown_text(cleaned)


def md_code(text, max_len=240):
    """Wrap sanitized untrusted text inside literal HTML <code> tags."""
    return f"<code>{md_cell(text, max_len=max_len)}</code>"


def _sanitize_run_url(run_url):
    """Return validated https:// URL or empty string if unsafe."""
    if not run_url:
        return ""
    cleaned = _strip_ctrl(run_url).strip()
    if not SAFE_HTTPS_URL_RE.match(cleaned):
        return ""
    return cleaned


def _iter_bounded_lines(file_path):
    """Return (lines, oversized_flag) up to MAX_ARTIFACT_BYTES safely."""
    if not _ensure_safe_regular_file(file_path, required=False):
        return [], False

    file_size = os.path.getsize(file_path)
    oversized = file_size > MAX_ARTIFACT_BYTES
    lines = []
    bytes_read = 0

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


def parse_checkstyle(xml_path, default_source="shellcheck"):
    """Stream Checkstyle v4.3 XML and return (rows, total, oversized)."""
    if not _ensure_safe_regular_file(xml_path, required=False):
        return [], 0, False

    file_size = os.path.getsize(xml_path)
    if file_size == 0:
        return [], 0, False

    if file_size > MAX_ARTIFACT_BYTES:
        return [], 0, True

    rows = []
    total = 0
    current_file = ""

    context = ET.iterparse(xml_path, events=("start", "end"))
    for event, elem in context:
        if event == "start" and elem.tag == "file":
            raw_name = elem.attrib.get("name", "")
            if raw_name.startswith("./"):
                current_file = raw_name[2:]
            else:
                current_file = raw_name
        elif event == "end" and elem.tag == "error":
            source = elem.attrib.get("source", default_source)
            row = {
                "file": current_file,
                "line": elem.attrib.get("line", "1"),
                "column": elem.attrib.get("column", "1"),
                "severity": elem.attrib.get("severity", "error"),
                "source": source,
                "message": elem.attrib.get("message", ""),
            }
            total += 1
            if len(rows) < MAX_FINDING_ROWS:
                rows.append(row)
            elem.clear()
        elif event == "end" and elem.tag == "file":
            elem.clear()
        elif event == "end":
            elem.clear()

    return rows, total, False


def emit_checkstyle_log_lines(xml_path, stream=None, tag="bash_shellcheck"):
    """Stream all Checkstyle XML errors as sanitized single-line FAIL logs."""
    # Decision: stream directly to output stream in O(1) memory without the
    # 50-row summary cap so ci_artifact_bash.log records every finding.
    out_stream = sys.stdout if stream is None else stream
    if not _ensure_safe_regular_file(xml_path, required=False):
        return 0

    file_size = os.path.getsize(xml_path)
    if file_size == 0:
        return 0

    if file_size > MAX_ARTIFACT_BYTES:
        safe_path = _strip_ctrl(xml_path)
        out_stream.write(
            f"WARNING (xml_oversized): {safe_path} exceeds 10 MiB; "
            "per-finding log emission skipped\n"
        )
        return 0

    emitted = 0
    current_file = ""
    context = ET.iterparse(xml_path, events=("start", "end"))
    for event, elem in context:
        if event == "start" and elem.tag == "file":
            raw_name = elem.attrib.get("name", "")
            if raw_name.startswith("./"):
                current_file = raw_name[2:]
            else:
                current_file = raw_name
        elif event == "end" and elem.tag == "error":
            f_path = _strip_ctrl(current_file)
            line_no = _strip_ctrl(elem.attrib.get("line", "1"))
            col_no = _strip_ctrl(elem.attrib.get("column", "1"))
            sev = _strip_ctrl(elem.attrib.get("severity", "error"))
            src = _strip_ctrl(elem.attrib.get("source", "ShellCheck"))
            msg = _strip_ctrl(elem.attrib.get("message", ""))
            out_stream.write(
                f"FAIL ({tag}): {f_path}:{line_no}:{col_no} "
                f"[{sev}] [{src}] {msg}\n"
            )
            emitted += 1
            elem.clear()
        elif event == "end" and elem.tag == "file":
            elem.clear()
        elif event == "end":
            elem.clear()

    return emitted


def select_balanced_findings(nco_rows, sc_rows, limit=MAX_FINDING_ROWS):
    """Balance NCO convention/security findings and ShellCheck findings."""
    if limit <= 0:
        return []
    half = limit // 2
    take_nco = min(len(nco_rows), half)
    take_sc = min(len(sc_rows), limit - take_nco)

    rem = limit - (take_nco + take_sc)
    if rem > 0 and len(nco_rows) > take_nco:
        extra_nco = min(len(nco_rows) - take_nco, rem)
        take_nco += extra_nco
        rem -= extra_nco

    if rem > 0 and len(sc_rows) > take_sc:
        extra_sc = min(len(sc_rows) - take_sc, rem)
        take_sc += extra_sc

    return list(nco_rows[:take_nco]) + list(sc_rows[:take_sc])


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


def _append_excerpt_line(state, line):
    """Record bounded FAIL/WARNING/SUMMARY lines for PR comment excerpts."""
    state["log_excerpt_total"] += 1
    if len(state["log_excerpt"]) < MAX_LOG_EXCERPT_LINES:
        state["log_excerpt"].append(line)


def _consume_log_line(line, state, tail_only=False):
    """Update central log parser state from a single log record."""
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
        _append_excerpt_line(state, line)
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
        _append_excerpt_line(state, line)
        return

    sum_m = SUMMARY_RE.match(line)
    if sum_m:
        state["summary_rc"] = int(sum_m.group(1))
        _append_excerpt_line(state, line)


def parse_central_log(log_path):
    """Parse ci_artifact_bash.log with 10 MiB cap and tail recovery."""
    _ensure_safe_regular_file(log_path, required=True)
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
        "rule_types": {"DIR": 0, "EXT": 0, "FILE": 0, "GLOB": 0},
        "warnings": [],
        "lint_fail_tags": [],
        "exec_failures": [],
        "log_excerpt": [],
        "log_excerpt_total": 0,
        "summary_rc": None,
        "oversized": False,
    }

    lines, oversized = _iter_bounded_lines(log_path)
    state["oversized"] = oversized
    for line in lines:
        _consume_log_line(line, state, tail_only=False)

    if oversized and file_size > LOG_TAIL_BYTES:
        with open(log_path, "rb") as fh:
            fh.seek(max(0, file_size - LOG_TAIL_BYTES))
            tail_raw = fh.read(LOG_TAIL_BYTES).decode(
                "utf-8", errors="replace"
            )
        tail_lines = tail_raw.splitlines()
        for t_line in tail_lines[1:]:
            _consume_log_line(t_line, state, tail_only=True)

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
        "\n\n*(Output truncated to fit GitHub limit; download "
        "`ci_artifact_bash` for full logs.)*\n</details>\n"
    )
    notice_plain = (
        "\n\n*(Output truncated to fit GitHub limit; download "
        "`ci_artifact_bash` for full logs.)*\n"
    )

    budget = max(120, max_chars - len(notice_open))
    prefix = markdown_text[:budget]
    last_nl = prefix.rfind("\n")
    if last_nl > budget // 2:
        prefix = prefix[:last_nl]

    if prefix.count("<details>") > prefix.count("</details>"):
        return prefix + notice_open
    return prefix + notice_plain


def _load_artifact_bundle(artifact_dir):
    """Load all ci_artifact_bash files into a single structured dictionary."""
    if os.path.islink(artifact_dir) or not os.path.isdir(artifact_dir):
        raise ValueError(
            f"Artifact directory missing or unsafe: {artifact_dir}"
        )

    sc_xml = os.path.join(artifact_dir, "shellcheck.checkstyle.xml")
    nco_xml = os.path.join(artifact_dir, "nco_conventions.checkstyle.xml")
    log_path = os.path.join(artifact_dir, "ci_artifact_bash.log")
    excl_path = os.path.join(artifact_dir, "excluded_files_from_list.txt")
    skip_path = os.path.join(artifact_dir, "inline_skipped_directives.txt")

    nco_rows, nco_total, nco_over = parse_checkstyle(
        nco_xml, default_source="NCO.convention"
    )
    sc_rows, sc_total, sc_over = parse_checkstyle(
        sc_xml, default_source="ShellCheck"
    )
    log_state = parse_central_log(log_path)
    excl_rules, matched_excl, excl_over = read_excluded_entries(excl_path)
    inline_skips, skip_over = read_inline_skips(skip_path)

    any_oversized = (
        nco_over
        or sc_over
        or log_state["oversized"]
        or excl_over
        or skip_over
    )
    total_xml_findings = nco_total + sc_total
    exec_failures = log_state["exec_failures"]
    has_findings = bool(
        total_xml_findings > 0
        or exec_failures
        or log_state["lint_fail_tags"]
        or log_state["summary_rc"] != 0
    )

    return {
        "nco_rows": nco_rows,
        "sc_rows": sc_rows,
        "total_xml_findings": total_xml_findings,
        "log_state": log_state,
        "excl_rules": excl_rules,
        "matched_excl": matched_excl,
        "inline_skips": inline_skips,
        "any_oversized": any_oversized,
        "exec_failures": exec_failures,
        "has_findings": has_findings,
    }


def _append_core_sections(out, data, run_url=""):
    """Append shared status, alerts, failures, warnings, and findings."""
    log_state = data["log_state"]
    checked_cnt = log_state["checked_count"]
    total_xml = data["total_xml_findings"]
    exec_failures = data["exec_failures"]

    if data["has_findings"]:
        out.append(
            f":x: **Bash consistency check failed** "
            f"(**{total_xml}** finding(s), "
            f"**{len(exec_failures)}** execution/security failure(s) "
            f"across **{checked_cnt}** checked file(s))."
        )
    elif log_state["no_targets"]:
        out.append(
            ":information_source: **No eligible Bash target files remained** "
            "after selection and exclusions; checks were skipped."
        )
    else:
        out.append(
            ":white_check_mark: **No Bash syntax or convention issues found** "
            f"across **{checked_cnt}** checked file(s)."
        )
    out.append("")

    safe_url = _sanitize_run_url(run_url)
    if safe_url:
        out.append(
            f"**Full Logs & Artifact:** "
            f"[View Workflow Run & Download `ci_artifact_bash`]({safe_url})"
        )
        out.append("")

    if data["any_oversized"]:
        out.append(
            "> :warning: **Artifact Size Cap Notice:** One or more artifact "
            "files exceeded the 10 MiB safety limit; output was bounded while "
            "preserving final run status."
        )
        out.append("")

    has_audit_skips = any(
        [
            log_state["global_skips"],
            data["excl_rules"],
            data["matched_excl"],
            log_state["skipped_files"],
            log_state["skipped_checks"],
            data["inline_skips"],
        ]
    )
    if has_audit_skips:
        out.append(
            "> :warning: **Audit Alert:** Exclusions, overrides, or inline "
            f"skips active (Global overrides: "
            f"**{len(log_state['global_skips'])}**, "
            f"Exclude rules: **{len(data['excl_rules'])}**, "
            f"Matched excluded: **{len(data['matched_excl'])}**, "
            f"Skipped files: **{len(log_state['skipped_files'])}**, "
            f"Skipped checks: **{len(log_state['skipped_checks'])}**, "
            f"Inline skips: **{len(data['inline_skips'])}**)."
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
        data["nco_rows"], data["sc_rows"], limit=MAX_FINDING_ROWS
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
        if total_xml > len(balanced):
            omitted = total_xml - len(balanced)
            out.append("")
            out.append(
                f"*Showing {len(balanced)} of {total_xml} findings "
                f"({omitted} additional finding(s) in `ci_artifact_bash`).*"
            )
        out.append("")


def build_summary(artifact_dir):
    """Build sanitized Step Summary Markdown and return (body, has_findings)."""
    data = _load_artifact_bundle(artifact_dir)
    log_state = data["log_state"]
    checked_cnt = log_state["checked_count"]

    out = [SUMMARY_MARKER, "## HPC Standard Bash CI", ""]
    _append_core_sections(out, data, run_url="")

    rt = log_state["rule_types"]
    out.append("<details>")
    out.append(
        f"<summary>Audit Trail: Checked ({checked_cnt}) | "
        f"Exclude Rules ({len(data['excl_rules'])}: DIR={rt.get('DIR', 0)}, "
        f"EXT={rt.get('EXT', 0)}, FILE={rt.get('FILE', 0)}, "
        f"GLOB={rt.get('GLOB', 0)}) | "
        f"Skipped Files ({len(log_state['skipped_files'])}) | "
        f"Inline Skips ({len(data['inline_skips'])})</summary>"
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

    if data["excl_rules"]:
        out.append("**Configured `exclude_file_hpc_standard_bash.lst` Rules:**")
        for rule in data["excl_rules"][:MAX_AUDIT_LIST_ITEMS]:
            out.append(f"- {md_code(rule)}")
        out.append("")

    if data["matched_excl"]:
        out.append("**Matched Files Excluded by Manifest:**")
        for m_item in data["matched_excl"][:MAX_AUDIT_LIST_ITEMS]:
            out.append(f"- {md_code(m_item)}")
        out.append("")

    if log_state["skipped_files"]:
        out.append("**Skipped Files:**")
        for skipped_item in log_state["skipped_files"][:MAX_AUDIT_LIST_ITEMS]:
            out.append(f"- {md_code(skipped_item)}")
        if len(log_state["skipped_files"]) > MAX_AUDIT_LIST_ITEMS:
            extra = len(log_state["skipped_files"]) - MAX_AUDIT_LIST_ITEMS
            out.append(f"- *(+{extra} more skipped file(s) in log)*")
        out.append("")

    if log_state["skipped_checks"]:
        out.append("**Per-Check Inline Skips:**")
        for sc_item in log_state["skipped_checks"][:MAX_AUDIT_LIST_ITEMS]:
            out.append(f"- {md_code(sc_item)}")
        out.append("")

    if data["inline_skips"]:
        out.append(
            "**Inline Skip Directives "
            "(`# ci-skip`, `# ci-ignore`, `# shellcheck disable`):**"
        )
        out.append("")
        out.append("| File | Line | Directive |")
        out.append("| --- | --- | --- |")
        for rec in data["inline_skips"][:MAX_AUDIT_LIST_ITEMS]:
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
    return final_md, data["has_findings"]


def build_pr_comment(artifact_dir, run_url=""):
    """Build sanitized sticky PR comment with ci_artifact_bash.log excerpt."""
    data = _load_artifact_bundle(artifact_dir)
    log_state = data["log_state"]

    out = [PR_COMMENT_MARKER, "## HPC Standard Bash CI", ""]
    _append_core_sections(out, data, run_url=run_url)

    excerpt = log_state["log_excerpt"]
    total_excerpt = log_state["log_excerpt_total"]
    out.append("<details>")
    out.append(
        "<summary>ci_artifact_bash.log "
        f"(Errors, Warnings &amp; Summary: {total_excerpt} line(s))</summary>"
    )
    out.append("")
    if excerpt:
        for log_line in excerpt:
            out.append(f"- {md_code(log_line, max_len=320)}")
        if total_excerpt > len(excerpt):
            extra = total_excerpt - len(excerpt)
            out.append(
                f"- *(+{extra} more line(s); download `ci_artifact_bash` "
                "for full `ci_artifact_bash.log`)*"
            )
    else:
        out.append("- *(No FAIL or WARNING records in `ci_artifact_bash.log`)*")
    out.append("")
    out.append("</details>")
    out.append("")

    final_md = _truncate_preserving_details(
        "\n".join(out), MAX_SUMMARY_CHARS
    )
    return final_md, data["has_findings"]


def _write_failure_fallback(output_md, reason, marker=SUMMARY_MARKER):
    """Write a safe fallback Markdown report if artifact parsing fails."""
    safe_reason = md_cell(reason, max_len=320)
    fallback = (
        f"{marker}\n"
        "## HPC Standard Bash CI -- Summary Generation Failure\n\n"
        ":x: Failed to parse `ci_artifact_bash` diagnostic files: "
        f"<code>{safe_reason}</code>\n"
    )
    with open(output_md, "w", encoding="utf-8") as fh:
        fh.write(fallback)


def _print_usage():
    """Print supported CLI invocation forms to stderr."""
    sys.stderr.write(
        "Usage:\n"
        "  hpc_standard_bash_summary.py --emit-log <xml_path>\n"
        "  hpc_standard_bash_summary.py <ci_artifact_dir> <output_md>\n"
        "  hpc_standard_bash_summary.py --pr-comment <ci_artifact_dir> "
        "<output_md> [--run-url <https_url>]\n"
    )


def main(argv=None):
    """CLI entry point supporting --emit-log, Step Summary, and --pr-comment."""
    args = sys.argv[1:] if argv is None else list(argv)
    if not args:
        _print_usage()
        return 2

    if args[0] == "--emit-log":
        if len(args) != 2:
            _print_usage()
            return 2
        try:
            emit_checkstyle_log_lines(args[1])
        except (OSError, ValueError, ET.ParseError) as exc:
            sys.stderr.write(f"Log emission error: {exc}\n")
            return 1
        return 0

    if args[0] == "--pr-comment":
        if len(args) not in (3, 5):
            _print_usage()
            return 2
        artifact_dir, output_md = args[1], args[2]
        run_url = ""
        if len(args) == 5:
            if args[3] != "--run-url":
                _print_usage()
                return 2
            run_url = args[4]
        try:
            comment_md, has_findings = build_pr_comment(
                artifact_dir, run_url=run_url
            )
            with open(output_md, "w", encoding="utf-8") as fh:
                fh.write(comment_md)
        except (OSError, ValueError, ET.ParseError) as exc:
            sys.stderr.write(f"PR comment generation error: {exc}\n")
            try:
                _write_failure_fallback(
                    output_md, str(exc), marker=PR_COMMENT_MARKER
                )
            except OSError:
                pass
            return 1
        sys.stdout.write("1\n" if has_findings else "0\n")
        return 0

    if len(args) != 2:
        _print_usage()
        return 2

    artifact_dir, output_md = args[0], args[1]
    try:
        summary_md, has_findings = build_summary(artifact_dir)
        with open(output_md, "w", encoding="utf-8") as fh:
            fh.write(summary_md)
    except (OSError, ValueError, ET.ParseError) as exc:
        sys.stderr.write(f"Summary generation error: {exc}\n")
        try:
            _write_failure_fallback(
                output_md, str(exc), marker=SUMMARY_MARKER
            )
        except OSError:
            pass
        return 1

    sys.stdout.write("1\n" if has_findings else "0\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())