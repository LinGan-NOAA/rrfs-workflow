#!/usr/bin/env python3
"""Render a sanitized GitHub Step Summary from ci_artifact_bash.

Enforces a 10 MiB per-file parser cap (degrading gracefully to a truncated
summary on oversized logs/XMLs without altering linter pass/fail status),
renders operational execution failures independently of lint findings,
balances ShellCheck and NCO convention table rows, bounds individual field
lengths, and guarantees structural <details> closure on summary truncation.
"""

import os
import re
import sys
import xml.etree.ElementTree as ET

# Per-file parser safety cap (10 MiB); oversized files degrade gracefully.
MAX_ARTIFACT_BYTES = 10 * 1024 * 1024
# Tail byte window read from oversized logs to capture final SUMMARY status.
LOG_TAIL_BYTES = 65536
# Maximum rows rendered per table/list section.
MAX_ROWS = 50
# Maximum total characters written to GITHUB_STEP_SUMMARY.
MAX_SUMMARY_CHARS = 65000
# Pre-escaping character bounds for individual rendered fields.
MAX_PATH_CHARS = 240
MAX_MSG_CHARS = 400
MAX_ITEM_CHARS = 320
# Match colon-delimited file:line:#directive while preserving colons in paths.
INLINE_SKIP_RE = re.compile(r"^(.*):([0-9]+):(#.*)$")
MARKDOWN_PUNCTUATION = frozenset(
    r"""!"#$%&'()*+,-./:;<=>?@[\]^_`{|}~"""
)
# Rule-level FAIL prefixes represented in Checkstyle XML / exit status.
RULE_FAIL_PREFIXES = (
    "FAIL (shebang_script):",
    "FAIL (bash_setx):",
    "FAIL (bash_exitzero):",
    "FAIL (bash_shellcheck):",
    "FAIL (security_symlink):",
    "FAIL (security_filename):",
)


def _inspect_file(path, required=False, allow_empty=True):
    """Check file existence, emptiness, and 10 MiB parser cap status."""
    if not os.path.isfile(path):
        if required:
            raise FileNotFoundError(
                f"Required artifact file missing: {os.path.basename(path)}"
            )
        return 0, False
    size = os.path.getsize(path)
    if required and not allow_empty and size == 0:
        raise ValueError(
            f"Required artifact file is empty: {os.path.basename(path)}"
        )
    return size, size > MAX_ARTIFACT_BYTES


def _clean_text(text, max_len=MAX_ITEM_CHARS):
    """Strip control characters and bound field length prior to escaping."""
    raw = "" if text is None else str(text)
    raw = raw.replace("\r", "").replace("\n", " ").replace("\t", " ")
    chars = [
        ch if (ord(ch) >= 32 and ord(ch) != 127) else "?"
        for ch in raw
    ]
    cleaned = "".join(chars).strip()
    if max_len and len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3] + "..."
    return cleaned


def _escape_markdown_text(text):
    """Encode HTML and Markdown punctuation so untrusted text stays literal."""
    escaped = []
    for char in text:
        if char == "&":
            escaped.append("&amp;")
        elif char == "<":
            escaped.append("&lt;")
        elif char == ">":
            escaped.append("&gt;")
        elif char == '"':
            escaped.append("&quot;")
        elif char == "'":
            escaped.append("&#x27;")
        elif char in MARKDOWN_PUNCTUATION:
            escaped.append(f"&#{ord(char)};")
        else:
            escaped.append(char)
    return "".join(escaped)


def md_cell(text, max_len=MAX_MSG_CHARS):
    """Render bounded untrusted text literally inside Markdown table cells."""
    cleaned = _clean_text(text, max_len=max_len)
    return _escape_markdown_text(cleaned)


def md_code(text, max_len=MAX_ITEM_CHARS):
    """Render bounded untrusted text literally inside a fixed HTML code tag."""
    cleaned = _clean_text(text, max_len=max_len)
    return f"<code>{_escape_markdown_text(cleaned)}</code>"


def parse_checkstyle(path, required=True):
    """Stream-parse Checkstyle XML within the 10 MiB cap."""
    size, oversized = _inspect_file(path, required=required, allow_empty=True)
    if size == 0:
        return [], 0, False
    if oversized:
        return [], 0, True
    findings = []
    total_count = 0
    current_file = ""
    root = None
    context = ET.iterparse(path, events=("start", "end"))
    for event, elem in context:
        if event == "start":
            if root is None:
                root = elem
            elif elem.tag == "file":
                fname = elem.attrib.get("name", "")
                current_file = fname[2:] if fname.startswith("./") else fname
        elif event == "end":
            if elem.tag == "error":
                total_count += 1
                if len(findings) < MAX_ROWS:
                    findings.append(
                        {
                            "file": current_file,
                            "line": elem.attrib.get("line", "0"),
                            "severity": elem.attrib.get("severity", "warning"),
                            "source": elem.attrib.get("source", "shellcheck"),
                            "message": elem.attrib.get("message", ""),
                        }
                    )
                elem.clear()
            elif elem.tag == "file":
                elem.clear()
                if root is not None:
                    root.clear()
    return findings, total_count, False


def select_balanced_findings(nco_rows, sc_rows, limit=MAX_ROWS):
    """Balance NCO convention and ShellCheck rows with unused-slot spillover."""
    if len(nco_rows) + len(sc_rows) <= limit:
        return nco_rows + sc_rows
    half = limit // 2
    if len(nco_rows) <= half:
        sc_quota = limit - len(nco_rows)
        return nco_rows + sc_rows[:sc_quota]
    if len(sc_rows) <= half:
        nco_quota = limit - len(sc_rows)
        return nco_rows[:nco_quota] + sc_rows
    return nco_rows[:half] + sc_rows[: limit - half]


def _iter_bounded_lines(path, max_bytes=MAX_ARTIFACT_BYTES):
    """Yield UTF-8 lines up to max_bytes without loading oversized files."""
    read_bytes = 0
    with open(path, "rb") as bfh:
        for raw_line in bfh:
            read_bytes += len(raw_line)
            if read_bytes > max_bytes:
                break
            yield raw_line.decode("utf-8", errors="replace")


def read_excluded_entries(path):
    """Read configured exclusion rules and matched file counts within cap."""
    size, oversized = _inspect_file(path, required=False)
    if size == 0:
        return [], 0, 0, False
    rules = []
    rules_total = 0
    matched_total = 0
    for line in _iter_bounded_lines(path):
        text = line.strip()
        if not text:
            continue
        if text.startswith("MATCHED_FILE: "):
            matched_total += 1
        else:
            rules_total += 1
            if len(rules) < MAX_ROWS:
                rules.append(text)
    return rules, rules_total, matched_total, oversized


def read_inline_skips(path):
    """Read file:line:#directive skip records within the 10 MiB cap."""
    size, oversized = _inspect_file(path, required=False)
    if size == 0:
        return [], 0, False
    skips = []
    skips_total = 0
    for line in _iter_bounded_lines(path):
        text = line.strip()
        if not text:
            continue
        match = INLINE_SKIP_RE.match(text)
        if match:
            skips_total += 1
            if len(skips) < MAX_ROWS:
                skips.append((match.group(1), match.group(2), match.group(3)))
    return skips, skips_total, oversized


def _consume_log_line(text, data):
    """Classify a single centralized log line into audit counters."""
    if text.startswith("POLICY_SOURCE: "):
        data["policy_source"] = text[len("POLICY_SOURCE: "):]
    elif text.startswith("NO_TARGETS: "):
        data["no_targets"] = True
    elif text.startswith("CHECKED_FILE: "):
        data["checked_total"] += 1
        if len(data["checked"]) < MAX_ROWS:
            data["checked"].append(text[len("CHECKED_FILE: "):])
    elif text.startswith("SKIPPED_FILE: "):
        data["skipped_files_total"] += 1
        if len(data["skipped_files"]) < MAX_ROWS:
            data["skipped_files"].append(text[len("SKIPPED_FILE: "):])
    elif text.startswith("SKIPPED_CHECK: "):
        data["skipped_checks_total"] += 1
    elif text.startswith("GLOBAL_SKIP: "):
        data["global_skips_total"] += 1
    elif text.startswith("WARNING (tool_stderr): "):
        data["tool_warnings_total"] += 1
        if len(data["tool_warnings"]) < MAX_ROWS:
            data["tool_warnings"].append(text)
    elif text.startswith("FAIL ("):
        if text.startswith(RULE_FAIL_PREFIXES):
            data["rule_fails_total"] += 1
        else:
            data["exec_failures_total"] += 1
            if len(data["exec_failures"]) < MAX_ROWS:
                data["exec_failures"].append(text)
    elif text.startswith("SUMMARY: bash-check exiting with status "):
        data["saw_summary"] = True
        status_str = text.rsplit(" ", 1)[-1]
        data["exit_nonzero"] = status_str != "0"


def parse_central_log(path):
    """Extract audit metrics, execution failures, and summary status."""
    size, oversized = _inspect_file(path, required=True, allow_empty=False)
    data = {
        "policy_source": "",
        "checked": [],
        "checked_total": 0,
        "skipped_files": [],
        "skipped_files_total": 0,
        "skipped_checks_total": 0,
        "global_skips_total": 0,
        "rule_fails_total": 0,
        "exec_failures": [],
        "exec_failures_total": 0,
        "tool_warnings": [],
        "tool_warnings_total": 0,
        "no_targets": False,
        "saw_summary": False,
        "exit_nonzero": False,
        "oversized": oversized,
    }
    for line in _iter_bounded_lines(path):
        text = line.strip()
        if text:
            _consume_log_line(text, data)

    if oversized and not data["saw_summary"]:
        with open(path, "rb") as bfh:
            bfh.seek(max(0, size - LOG_TAIL_BYTES))
            tail_lines = bfh.read().decode(
                "utf-8", errors="replace"
            ).splitlines()
        for line in tail_lines[1:]:
            text = line.strip()
            if text.startswith(
                ("SUMMARY: ", "FAIL (", "NO_TARGETS: ", "WARNING (tool_stderr): ")
            ):
                _consume_log_line(text, data)

    if not data["saw_summary"]:
        data["exec_failures_total"] += 1
        data["exec_failures"].append(
            "FAIL (incomplete_run): ci_artifact_bash.log missing SUMMARY line"
        )
    return data


def _assemble_bounded_markdown(top_lines, summary_hdr, detail_lines):
    """Assemble Markdown within MAX_SUMMARY_CHARS keeping <details> closed."""
    notice = (
        "\n*Summary truncated to fit GitHub limit; download "
        "`ci_artifact_bash` for complete logs.*\n"
    )
    close_block = "\n</details>\n"
    open_line = f"<details><summary>{summary_hdr}</summary>"

    out = []
    used = 0
    truncated = False
    hard_cap = MAX_SUMMARY_CHARS - len(notice) - 2

    for line in top_lines:
        need = len(line) + 1
        if used + need > hard_cap:
            truncated = True
            break
        out.append(line)
        used += need

    detail_hdr = ["", "### Checked Files, Exclusions & Inline Line Skips"]
    min_detail_cost = (
        sum(len(x) + 1 for x in detail_hdr)
        + len(open_line)
        + 1
        + len(close_block)
    )
    if not truncated and used + min_detail_cost <= hard_cap:
        for line in detail_hdr:
            out.append(line)
            used += len(line) + 1
        out.append(open_line)
        used += len(open_line) + 1
        for line in detail_lines:
            need = len(line) + 1
            if used + need + len(close_block) > hard_cap:
                truncated = True
                break
            out.append(line)
            used += need
        out.append("</details>")
    else:
        truncated = True

    body = "\n".join(out) + "\n"
    if truncated:
        body += notice
    return body


def build_summary(art_dir):
    """Construct the complete sanitized Markdown GitHub Step Summary."""
    sc_path = os.path.join(art_dir, "shellcheck.checkstyle.xml")
    nco_path = os.path.join(art_dir, "nco_conventions.checkstyle.xml")
    excl_path = os.path.join(art_dir, "excluded_files_from_list.txt")
    skip_path = os.path.join(art_dir, "inline_skipped_directives.txt")
    log_path = os.path.join(art_dir, "ci_artifact_bash.log")

    sc_rows, sc_total, sc_over = parse_checkstyle(sc_path, required=True)
    nco_rows, nco_total, nco_over = parse_checkstyle(nco_path, required=True)
    rules, rules_total, matched_total, excl_over = read_excluded_entries(
        excl_path
    )
    inline_skips, inline_total, skip_over = read_inline_skips(skip_path)
    log_data = parse_central_log(log_path)

    oversized_names = []
    for flag, fname in (
        (sc_over, "shellcheck.checkstyle.xml"),
        (nco_over, "nco_conventions.checkstyle.xml"),
        (excl_over, "excluded_files_from_list.txt"),
        (skip_over, "inline_skipped_directives.txt"),
        (log_data["oversized"], "ci_artifact_bash.log"),
    ):
        if flag:
            oversized_names.append(fname)

    total_findings = sc_total + nco_total
    combined_rows = select_balanced_findings(nco_rows, sc_rows, limit=MAX_ROWS)
    exec_total = log_data["exec_failures_total"]
    has_findings = bool(
        total_findings
        or exec_total
        or log_data["rule_fails_total"]
        or log_data["exit_nonzero"]
    )

    top_lines = ["## NCO Consistency Bash Analysis", ""]
    if log_data["policy_source"]:
        top_lines.append(
            "*Exclusion policy source: "
            f"{md_code(log_data['policy_source'], MAX_PATH_CHARS)}*"
        )
        top_lines.append("")

    if oversized_names:
        joined = ", ".join(oversized_names)
        top_lines.append(
            "> :warning: **Artifact Size Cap Notice:** File(s) exceeded the "
            f"10 MiB summary parser cap ({md_code(joined, MAX_ITEM_CHARS)}). "
            "Counts/tables below reflect bounded parsing; download "
            "`ci_artifact_bash` for full raw outputs."
        )
        top_lines.append("")

    checked_total = log_data["checked_total"]
    skipped_files_total = log_data["skipped_files_total"]
    skipped_checks_total = log_data["skipped_checks_total"]
    global_skips_total = log_data["global_skips_total"]

    if (
        inline_total
        or global_skips_total
        or matched_total
        or skipped_files_total
        or skipped_checks_total
    ):
        top_lines.append(
            f"> :warning: **Audit Alert:** {global_skips_total} global "
            f"override(s), {skipped_files_total} skipped file(s), "
            f"{skipped_checks_total} skipped check(s), and "
            f"{inline_total} inline skip directive(s) were detected. "
            "Review the audit details below."
        )
        top_lines.append("")

    if not has_findings:
        if log_data["no_targets"]:
            top_lines.append(
                ":information_source: **No eligible Bash target files "
                "remained after selection and exclusions; checks were "
                "skipped.**"
            )
        else:
            top_lines.append(
                ":white_check_mark: **ShellCheck** and **NCO Bash conventions** "
                f"found no issues across **{checked_total}** checked script(s)."
            )
    else:
        top_lines.append(
            f":x: Found **{nco_total}** NCO convention/security finding(s), "
            f"**{sc_total}** ShellCheck finding(s), and "
            f"**{exec_total}** operational execution failure(s)."
        )

    # Render operational execution failures independently of lint findings.
    if log_data["exec_failures"]:
        top_lines.append("")
        top_lines.append("### Execution Failures")
        for item in log_data["exec_failures"]:
            top_lines.append(f"- {md_code(item, MAX_MSG_CHARS)}")
        if exec_total > len(log_data["exec_failures"]):
            extra_exec = exec_total - len(log_data["exec_failures"])
            top_lines.append(
                f"\n*({extra_exec} additional execution failure(s) omitted; "
                "see `ci_artifact_bash.log`.)*"
            )

    if log_data["tool_warnings"]:
        top_lines.append("")
        top_lines.append("### Tool Warnings")
        for item in log_data["tool_warnings"]:
            top_lines.append(f"- {md_code(item, MAX_MSG_CHARS)}")
        if log_data["tool_warnings_total"] > len(log_data["tool_warnings"]):
            omitted = log_data["tool_warnings_total"] - len(log_data["tool_warnings"])
            top_lines.append(
                f"\n*({omitted} additional tool warning(s) omitted; "
                "see `ci_artifact_bash.log`.)*"
            )

    # Render balanced NCO + ShellCheck findings table.
    if combined_rows:
        top_lines.append("")
        top_lines.append("### Findings")
        top_lines.append("| File | Line | Severity | Rule | Message |")
        top_lines.append("| --- | --- | --- | --- | --- |")
        shown_nco = 0
        shown_sc = 0
        for item in combined_rows:
            if item["source"].startswith("NCO."):
                shown_nco += 1
            else:
                shown_sc += 1
            top_lines.append(
                f"| {md_code(item['file'], MAX_PATH_CHARS)} "
                f"| {md_cell(item['line'], 16)} "
                f"| {md_cell(item['severity'], 24)} "
                f"| {md_code(item['source'], 64)} "
                f"| {md_cell(item['message'], MAX_MSG_CHARS)} |"
            )
        if total_findings > len(combined_rows):
            top_lines.append(
                f"\n*Showing {shown_nco} of {nco_total} NCO finding(s) and "
                f"{shown_sc} of {sc_total} ShellCheck finding(s) "
                "(balanced cap of 50; see downloadable `ci_artifact_bash`).*"
            )
    elif has_findings and not log_data["exec_failures"]:
        top_lines.append("")
        top_lines.append(
            "*Linter reported failures in `ci_artifact_bash.log`; download "
            "`ci_artifact_bash` to inspect full Checkstyle XML output.*"
        )

    summary_hdr = (
        f"Checked ({checked_total}) | Excluded via list "
        f"({rules_total} rules, {matched_total} matched) | "
        f"Skipped files ({skipped_files_total}) | "
        f"Inline skips ({inline_total})"
    )
    detail_lines = ["", "**Checked files:**"]
    if log_data["checked"]:
        for entry in log_data["checked"]:
            detail_lines.append(f"- {md_code(entry, MAX_ITEM_CHARS)}")
    else:
        detail_lines.append("- *None*")

    detail_lines.append("")
    detail_lines.append(
        "**Configured exclusion rules (`excluded_files_from_list.txt`):**"
    )
    if rules:
        for entry in rules:
            detail_lines.append(f"- {md_code(entry, MAX_PATH_CHARS)}")
    else:
        detail_lines.append("- *None*")

    detail_lines.append("")
    detail_lines.append("**Skipped files:**")
    if log_data["skipped_files"]:
        for entry in log_data["skipped_files"]:
            detail_lines.append(f"- {md_code(entry, MAX_ITEM_CHARS)}")
    else:
        detail_lines.append("- *None*")

    detail_lines.append("")
    detail_lines.append("**Skipped lines (`inline_skipped_directives.txt`):**")
    if inline_skips:
        detail_lines.append("")
        detail_lines.append("| File | Line | Directive |")
        detail_lines.append("| --- | --- | --- |")
        for fpath, lnum, dtext in inline_skips:
            detail_lines.append(
                f"| {md_code(fpath, MAX_PATH_CHARS)} "
                f"| {md_cell(lnum, 16)} "
                f"| {md_code(dtext, MAX_ITEM_CHARS)} |"
            )
    else:
        detail_lines.append("- *None*")
    detail_lines.append("")

    body = _assemble_bounded_markdown(top_lines, summary_hdr, detail_lines)
    return body, has_findings


def main(argv=None):
    """CLI entrypoint: generate Step Summary Markdown or fail closed."""
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        sys.stderr.write(
            "Usage: linter_nco_consistency_bash_summary.py "
            "<ci_artifact_dir> <output_md>\n"
        )
        return 2
    art_dir, out_path = args[0], args[1]
    try:
        body, has_findings = build_summary(art_dir)
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(body)
    except (FileNotFoundError, ValueError, ET.ParseError, OSError) as exc:
        err_md = (
            "## NCO Consistency Bash Analysis\n\n"
            f":x: **Summary Generation Failure:** {md_code(str(exc))}\n"
        )
        try:
            with open(out_path, "w", encoding="utf-8") as fh:
                fh.write(err_md)
        except OSError:
            pass
        sys.stderr.write(f"Summary generation failed: {exc}\n")
        return 1
    print("1" if has_findings else "0")
    return 0


if __name__ == "__main__":
    sys.exit(main())