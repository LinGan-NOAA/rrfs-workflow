#!/usr/bin/env python3
"""Render a sanitized GitHub Step Summary from ci_artifact_yamllint.

Enforces a 10 MiB per-file parser cap (degrading gracefully to a truncated
summary on oversized logs/XMLs without altering linter pass/fail status),
renders operational execution failures independently of lint findings,
balances NCO security and Yamllint table rows, bounds individual field
lengths, and guarantees structural <details> closure on summary truncation.
"""

# Decision: use only Python standard-library modules (os, re, sys, ET).
# Justification: zero third-party pip dependencies ensures deterministic,
# offline-safe execution across all GitHub-hosted and HPC runners.
import os
import re
import sys
import xml.etree.ElementTree as ET

# Decision: enforce a 10 MiB per-file byte cap before parsing artifacts.
# Justification: prevents memory exhaustion / DoS (CWE-770) on huge PR logs.
MAX_ARTIFACT_BYTES = 10 * 1024 * 1024
# Decision: read a 64 KiB tail window when central log exceeds 10 MiB.
# Justification: preserves final SUMMARY exit status and trailing FAIL lines.
LOG_TAIL_BYTES = 65536
# Decision: cap rendered table/list sections at 50 rows.
# Justification: keeps GitHub Step Summary scannable and within size limits.
MAX_ROWS = 50
# Decision: cap total Markdown output at 65,000 characters (< 65,536 UI limit).
# Justification: guarantees GitHub never truncates mid-tag or drops summary.
MAX_SUMMARY_CHARS = 65000
# Decision: bound untrusted field lengths prior to HTML/Markdown escaping.
# Justification: stops a single long filename or message from blowing the cap.
MAX_PATH_CHARS = 240
MAX_MSG_CHARS = 400
MAX_ITEM_CHARS = 320
# Decision: greedy-prefix regex matching file:line:#directive records.
# Logic: ^(.*) consumes colons inside filenames while :([0-9]+):(#.*)$ anchors
# on the trailing numeric line number and leading '#' skip comment.
INLINE_SKIP_RE = re.compile(r"^(.*):([0-9]+):(#.*)$")
# Decision: enumerate all ASCII punctuation that carries Markdown meaning.
# Justification: encoding every punctuation character neutralizes link, table,
# emphasis, blockquote, and code-fence injection from untrusted PR text.
MARKDOWN_PUNCTUATION = frozenset(
    r"""!"#$%&'()*+,-./:;<=>?@[\]^_`{|}~"""
)
# Decision: classify rule-level FAIL prefixes separately from exec failures.
# Justification: rule failures already appear in Checkstyle XML; isolating them
# keeps ### Execution Failures reserved for operational/infrastructure faults.
RULE_FAIL_PREFIXES = (
    "FAIL (yamllint):",
    "FAIL (security_symlink):",
    "FAIL (security_filename):",
)


def _inspect_file(path, required=False, allow_empty=True):
    """Check file existence, emptiness, and 10 MiB parser cap status."""
    # Logic: verify path is an existing regular file (not a directory/missing).
    if not os.path.isfile(path):
        # Decision: fail closed on required artifacts; skip optional ones.
        if required:
            # Justification: emit basename only to avoid leaking runner paths.
            raise FileNotFoundError(
                f"Required artifact file missing: {os.path.basename(path)}"
            )
        # Logic: return zero size and not-oversized flag for optional files.
        return 0, False
    # Logic: query byte size via os.path.getsize without reading file content.
    size = os.path.getsize(path)
    # Decision: fail closed if a required non-empty file (central log) is 0 B.
    if required and not allow_empty and size == 0:
        raise ValueError(
            f"Required artifact file is empty: {os.path.basename(path)}"
        )
    # Logic: return exact byte size and boolean indicating 10 MiB cap breach.
    return size, size > MAX_ARTIFACT_BYTES


def _clean_text(text, max_len=MAX_ITEM_CHARS):
    """Strip control characters and bound field length prior to escaping."""
    # Logic: coerce None to empty string and non-strings to str safely.
    raw = "" if text is None else str(text)
    # Decision: flatten CR/LF/TAB so untrusted text cannot break Markdown rows.
    raw = raw.replace("\r", "").replace("\n", " ").replace("\t", " ")
    # Decision: replace ASCII control bytes (< 32 or DEL 127) with '?'.
    # Justification: blocks ANSI escape sequences and invisible BiDi/CTRL chars.
    chars = [
        ch if (ord(ch) >= 32 and ord(ch) != 127) else "?"
        for ch in raw
    ]
    # Logic: reassemble sanitized characters and trim outer whitespace.
    cleaned = "".join(chars).strip()
    # Decision: truncate with '...' before escaping so entity length stays low.
    if max_len and len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3] + "..."
    return cleaned


def _escape_markdown_text(text):
    """Encode HTML and Markdown punctuation so untrusted text stays literal."""
    # Logic: accumulate escaped tokens in a list for O(n) string join.
    escaped = []
    # Logic: inspect each character and encode HTML + Markdown metacharacters.
    for char in text:
        # Decision: encode '&' first to prevent double-encoding or entity spoof.
        if char == "&":
            escaped.append("&amp;")
        # Decision: encode '<' and '>' to block raw HTML/script tag injection.
        elif char == "<":
            escaped.append("&lt;")
        elif char == ">":
            escaped.append("&gt;")
        # Decision: encode quotes to prevent HTML attribute breakout.
        elif char == '"':
            escaped.append("&quot;")
        elif char == "'":
            escaped.append("&#x27;")
        # Decision: encode remaining Markdown punctuation as numeric entities.
        # Justification: prevents pipe table breakout, link injection, etc.
        elif char in MARKDOWN_PUNCTUATION:
            escaped.append(f"&#{ord(char)};")
        else:
            # Logic: preserve safe alphanumeric and Unicode characters verbatim.
            escaped.append(char)
    return "".join(escaped)


def md_cell(text, max_len=MAX_MSG_CHARS):
    """Render bounded untrusted text literally inside Markdown table cells."""
    # Logic: clean control chars and apply length bound before entity encoding.
    cleaned = _clean_text(text, max_len=max_len)
    # Justification: returns literal text safe inside Markdown '| ... |' cells.
    return _escape_markdown_text(cleaned)


def md_code(text, max_len=MAX_ITEM_CHARS):
    """Render bounded untrusted text literally inside a fixed HTML code tag."""
    # Logic: clean control chars and apply length bound before entity encoding.
    cleaned = _clean_text(text, max_len=max_len)
    # Decision: wrap in HTML <code> instead of Markdown backticks.
    # Justification: avoids backtick-count breakout while rendering monospace.
    return f"<code>{_escape_markdown_text(cleaned)}</code>"


def parse_checkstyle(path, required=True):
    """Stream-parse Checkstyle XML within the 10 MiB cap."""
    # Logic: validate file existence, emptiness, and 10 MiB safety cap first.
    size, oversized = _inspect_file(path, required=required, allow_empty=True)
    # Decision: treat 0-byte XML as zero findings without raising ParseError.
    if size == 0:
        return [], [], 0, 0, False
    # Decision: skip XML parsing if oversized and flag graceful degradation.
    if oversized:
        return [], [], 0, 0, True
    # Decision: split single yamllint.checkstyle.xml into NCO.* vs yamllint.*
    # buckets so security findings are never drowned out by lint noise.
    nco_rows = []
    yl_rows = []
    nco_total = 0
    yl_total = 0
    current_file = ""
    root = None
    # Decision: stream XML via ET.iterparse instead of ET.parse.
    # Justification: constant-memory parsing prevents OOM on large XML reports.
    context = ET.iterparse(path, events=("start", "end"))
    for event, elem in context:
        if event == "start":
            # Logic: retain root reference so child nodes can be cleared later.
            if root is None:
                root = elem
            elif elem.tag == "file":
                # Logic: capture enclosing <file name="..."> and strip './'.
                fname = elem.attrib.get("name", "")
                current_file = fname[2:] if fname.startswith("./") else fname
        elif event == "end":
            if elem.tag == "error":
                # Logic: construct normalized finding dictionary.
                source = elem.attrib.get("source", "yamllint")
                record = {
                    "file": current_file,
                    "line": elem.attrib.get("line", "0"),
                    "severity": elem.attrib.get("severity", "error"),
                    "source": source,
                    "message": elem.attrib.get("message", ""),
                }
                # Logic: route NCO.* security/operational errors vs yamllint.*.
                if source.startswith("NCO."):
                    nco_total += 1
                    if len(nco_rows) < MAX_ROWS:
                        nco_rows.append(record)
                else:
                    yl_total += 1
                    if len(yl_rows) < MAX_ROWS:
                        yl_rows.append(record)
                # Justification: free parsed <error> node immediately.
                elem.clear()
            elif elem.tag == "file":
                # Justification: clear completed <file> and prune root children.
                elem.clear()
                if root is not None:
                    root.clear()
    return nco_rows, yl_rows, nco_total, yl_total, False


def select_balanced_findings(nco_rows, yl_rows, limit=MAX_ROWS):
    """Balance NCO security and Yamllint rows with unused-slot spillover."""
    # Logic: return all rows directly when combined count fits within limit.
    if len(nco_rows) + len(yl_rows) <= limit:
        return nco_rows + yl_rows
    # Decision: split quota 50/50 so high-volume Yamllint findings cannot
    # crowd out NCO security/operational errors (and vice versa).
    half = limit // 2
    # Logic: spill unused NCO slots into Yamllint when NCO has <= half rows.
    if len(nco_rows) <= half:
        yl_quota = limit - len(nco_rows)
        return nco_rows + yl_rows[:yl_quota]
    # Logic: spill unused Yamllint slots into NCO when YL has <= half rows.
    if len(yl_rows) <= half:
        nco_quota = limit - len(yl_rows)
        return nco_rows[:nco_quota] + yl_rows
    # Logic: both exceed half; take half from NCO and remaining from Yamllint.
    return nco_rows[:half] + yl_rows[: limit - half]


def _iter_bounded_lines(path, max_bytes=MAX_ARTIFACT_BYTES):
    """Yield UTF-8 lines up to max_bytes without loading oversized files."""
    # Logic: track cumulative raw bytes read to enforce strict byte ceiling.
    read_bytes = 0
    # Decision: open in binary mode to count exact bytes before UTF-8 decode.
    with open(path, "rb") as bfh:
        for raw_line in bfh:
            read_bytes += len(raw_line)
            # Justification: stop immediately once cap is crossed (CWE-770).
            if read_bytes > max_bytes:
                break
            # Decision: decode with errors='replace' so invalid UTF-8 in
            # untrusted PR files never crashes summary generation.
            yield raw_line.decode("utf-8", errors="replace")


def read_excluded_entries(path):
    """Read configured exclusion rules and matched file counts within cap."""
    # Logic: exclusion file is optional; return empty counters if absent.
    size, oversized = _inspect_file(path, required=False)
    if size == 0:
        return [], 0, 0, False
    # Logic: separate configured rules from MATCHED_FILE runtime hits.
    rules = []
    rules_total = 0
    matched_total = 0
    for line in _iter_bounded_lines(path):
        text = line.strip()
        # Logic: ignore blank lines.
        if not text:
            continue
        # Decision: count matched files separately from configured rules.
        if text.startswith("MATCHED_FILE: "):
            matched_total += 1
        else:
            rules_total += 1
            # Decision: cap stored display rules at MAX_ROWS to bound memory.
            if len(rules) < MAX_ROWS:
                rules.append(text)
    return rules, rules_total, matched_total, oversized


def read_inline_skips(path):
    """Read file:line:#directive skip records within the 10 MiB cap."""
    # Logic: inline skips file is optional; return empty counters if absent.
    size, oversized = _inspect_file(path, required=False)
    if size == 0:
        return [], 0, False
    skips = []
    skips_total = 0
    for line in _iter_bounded_lines(path):
        text = line.strip()
        if not text:
            continue
        # Logic: parse file:line:#directive while preserving colons in paths.
        match = INLINE_SKIP_RE.match(text)
        if match:
            skips_total += 1
            # Decision: cap rendered skip rows at MAX_ROWS.
            if len(skips) < MAX_ROWS:
                skips.append((match.group(1), match.group(2), match.group(3)))
    return skips, skips_total, oversized


def _consume_log_line(text, data):
    """Classify a single centralized log line into audit counters."""
    # Logic: capture exclusion policy origin (trusted_base vs workspace).
    if text.startswith("POLICY_SOURCE: "):
        data["policy_source"] = text[len("POLICY_SOURCE: "):]
    # Logic: flag zero-target runs for neutral informational rendering.
    elif text.startswith("NO_TARGETS: "):
        data["no_targets"] = True
    # Logic: count and sample checked files up to MAX_ROWS.
    elif text.startswith("CHECKED_FILE: "):
        data["checked_total"] += 1
        if len(data["checked"]) < MAX_ROWS:
            data["checked"].append(text[len("CHECKED_FILE: "):])
    # Logic: count and sample skipped files up to MAX_ROWS.
    elif text.startswith("SKIPPED_FILE: "):
        data["skipped_files_total"] += 1
        if len(data["skipped_files"]) < MAX_ROWS:
            data["skipped_files"].append(text[len("SKIPPED_FILE: "):])
    # Logic: count individual skipped checks for the Audit Alert banner.
    elif text.startswith("SKIPPED_CHECK: "):
        data["skipped_checks_total"] += 1
    # Logic: count global overrides (commit directives / maintainer PR labels).
    elif text.startswith("GLOBAL_SKIP: "):
        data["global_skips_total"] += 1
    # Decision: surface both tool stderr and dev-mode bypass under warnings.
    # Justification: makes development_mode_sha_bypass=YES visible in audits.
    elif text.startswith(("WARNING (tool_stderr): ", "WARNING (dev_mode): ")):
        data["tool_warnings_total"] += 1
        if len(data["tool_warnings"]) < MAX_ROWS:
            data["tool_warnings"].append(text)
    # Logic: separate rule-level FAIL lines from operational exec failures.
    elif text.startswith("FAIL ("):
        if text.startswith(RULE_FAIL_PREFIXES):
            data["rule_fails_total"] += 1
        else:
            data["exec_failures_total"] += 1
            if len(data["exec_failures"]) < MAX_ROWS:
                data["exec_failures"].append(text)
    # Logic: record completion marker and non-zero exit status from SUMMARY.
    elif text.startswith("SUMMARY: yamllint-check exiting with status "):
        data["saw_summary"] = True
        status_str = text.rsplit(" ", 1)[-1]
        data["exit_nonzero"] = status_str != "0"


def parse_central_log(path):
    """Extract audit metrics, execution failures, and summary status."""
    # Decision: central log is required and must be non-empty (fail closed).
    size, oversized = _inspect_file(path, required=True, allow_empty=False)
    # Logic: initialize structured audit accumulator dictionary.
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
    # Logic: parse leading lines up to MAX_ARTIFACT_BYTES.
    for line in _iter_bounded_lines(path):
        text = line.strip()
        if text:
            _consume_log_line(text, data)

    # Decision: if log exceeded 10 MiB and SUMMARY was not reached, seek to
    # the last 64 KiB to recover final status, errors, and warnings.
    if oversized and not data["saw_summary"]:
        with open(path, "rb") as bfh:
            bfh.seek(max(0, size - LOG_TAIL_BYTES))
            tail_lines = bfh.read().decode(
                "utf-8", errors="replace"
            ).splitlines()
        # Justification: skip tail_lines[0] because seek may land mid-line.
        for line in tail_lines[1:]:
            text = line.strip()
            if text.startswith(
                (
                    "SUMMARY: ",
                    "FAIL (",
                    "NO_TARGETS: ",
                    "WARNING (tool_stderr): ",
                    "WARNING (dev_mode): ",
                )
            ):
                _consume_log_line(text, data)

    # Decision: fail closed by synthesizing an operational failure if SUMMARY
    # is missing (e.g., killed/aborted yamllint-check step).
    if not data["saw_summary"]:
        data["exec_failures_total"] += 1
        data["exec_failures"].append(
            "FAIL (incomplete_run): ci_artifact_yamllint.log missing SUMMARY"
        )
    return data


def _assemble_bounded_markdown(top_lines, summary_hdr, detail_lines):
    """Assemble Markdown within MAX_SUMMARY_CHARS keeping <details> closed."""
    # Logic: reserve fixed space for truncation notice and closing </details>.
    notice = (
        "\n*Summary truncated to fit GitHub limit; download "
        "`ci_artifact_yamllint` for complete logs.*\n"
    )
    close_block = "\n</details>\n"
    open_line = f"<details><summary>{summary_hdr}</summary>"

    # Logic: accumulate lines while tracking exact character budget.
    out = []
    used = 0
    truncated = False
    hard_cap = MAX_SUMMARY_CHARS - len(notice) - 2

    # Logic: append high-priority top sections (banners, failures, findings).
    for line in top_lines:
        need = len(line) + 1
        if used + need > hard_cap:
            truncated = True
            break
        out.append(line)
        used += need

    # Logic: precompute minimum cost to open and validly close <details>.
    detail_hdr = ["", "### Checked Files, Exclusions & Inline Line Skips"]
    min_detail_cost = (
        sum(len(x) + 1 for x in detail_hdr)
        + len(open_line)
        + 1
        + len(close_block)
    )
    # Decision: open <details> only if closing tag is guaranteed to fit.
    if not truncated and used + min_detail_cost <= hard_cap:
        for line in detail_hdr:
            out.append(line)
            used += len(line) + 1
        out.append(open_line)
        used += len(open_line) + 1
        for line in detail_lines:
            need = len(line) + 1
            # Justification: stop before breaching hard_cap minus close_block.
            if used + need + len(close_block) > hard_cap:
                truncated = True
                break
            out.append(line)
            used += need
        # Justification: always close <details> so GitHub Markdown stays valid.
        out.append("</details>")
    else:
        truncated = True

    # Logic: join assembled lines and append truncation notice when needed.
    body = "\n".join(out) + "\n"
    if truncated:
        body += notice
    return body


def build_summary(art_dir):
    """Construct the complete sanitized Markdown GitHub Step Summary."""
    # Logic: resolve canonical artifact file paths inside ci_artifact dir.
    xml_path = os.path.join(art_dir, "yamllint.checkstyle.xml")
    excl_path = os.path.join(art_dir, "excluded_files_from_list.txt")
    skip_path = os.path.join(art_dir, "inline_skipped_directives.txt")
    log_path = os.path.join(art_dir, "ci_artifact_yamllint.log")

    # Logic: parse Checkstyle XML (split NCO.* vs yamllint.*), skips, and log.
    nco_rows, yl_rows, nco_total, yl_total, xml_over = parse_checkstyle(
        xml_path, required=True
    )
    rules, rules_total, matched_total, excl_over = read_excluded_entries(
        excl_path
    )
    inline_skips, inline_total, skip_over = read_inline_skips(skip_path)
    log_data = parse_central_log(log_path)

    # Logic: collect filenames that exceeded the 10 MiB parser cap.
    oversized_names = []
    for flag, fname in (
        (xml_over, "yamllint.checkstyle.xml"),
        (excl_over, "excluded_files_from_list.txt"),
        (skip_over, "inline_skipped_directives.txt"),
        (log_data["oversized"], "ci_artifact_yamllint.log"),
    ):
        if flag:
            oversized_names.append(fname)

    # Logic: compute total findings, balanced rows, and overall failure state.
    total_findings = nco_total + yl_total
    combined_rows = select_balanced_findings(nco_rows, yl_rows, limit=MAX_ROWS)
    exec_total = log_data["exec_failures_total"]
    # Decision: treat any XML finding, exec failure, rule failure, or non-zero
    # exit status as a failed run so oversized XMLs never mask a real failure.
    has_findings = bool(
        total_findings
        or exec_total
        or log_data["rule_fails_total"]
        or log_data["exit_nonzero"]
    )

    # Logic: build top-level Markdown heading and policy provenance line.
    top_lines = ["## NCO Consistency Yamllint Analysis", ""]
    if log_data["policy_source"]:
        top_lines.append(
            "*Exclusion policy source: "
            f"{md_code(log_data['policy_source'], MAX_PATH_CHARS)}*"
        )
        top_lines.append("")

    # Decision: display size-cap notice whenever any artifact exceeded 10 MiB.
    if oversized_names:
        joined = ", ".join(oversized_names)
        top_lines.append(
            "> :warning: **Artifact Size Cap Notice:** File(s) exceeded the "
            f"10 MiB summary parser cap ({md_code(joined, MAX_ITEM_CHARS)}). "
            "Counts/tables below reflect bounded parsing; download "
            "`ci_artifact_yamllint` for full raw outputs."
        )
        top_lines.append("")

    # Logic: extract audit counters for banner and collapsible summary header.
    checked_total = log_data["checked_total"]
    skipped_files_total = log_data["skipped_files_total"]
    skipped_checks_total = log_data["skipped_checks_total"]
    global_skips_total = log_data["global_skips_total"]

    # Decision: surface uncollapsed Audit Alert whenever any skip/override ran.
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

    # Logic: render primary pass, zero-target, or failure headline.
    if not has_findings:
        if log_data["no_targets"]:
            top_lines.append(
                ":information_source: **No eligible YAML target files "
                "remained after selection and exclusions; checks were "
                "skipped.**"
            )
        else:
            top_lines.append(
                ":white_check_mark: **Yamllint** and **NCO YAML security "
                f"checks** found no issues across **{checked_total}** "
                "checked file(s)."
            )
    else:
        top_lines.append(
            f":x: Found **{nco_total}** NCO security/operational finding(s), "
            f"**{yl_total}** Yamllint finding(s), and "
            f"**{exec_total}** operational execution failure(s)."
        )

    # Decision: render operational execution failures independently of lint.
    if log_data["exec_failures"]:
        top_lines.append("")
        top_lines.append("### Execution Failures")
        for item in log_data["exec_failures"]:
            top_lines.append(f"- {md_code(item, MAX_MSG_CHARS)}")
        if exec_total > len(log_data["exec_failures"]):
            extra_exec = exec_total - len(log_data["exec_failures"])
            top_lines.append(
                f"\n*({extra_exec} additional execution failure(s) omitted; "
                "see `ci_artifact_yamllint.log`.)*"
            )

    # Decision: render tool stderr and dev-mode bypass warnings transparently.
    if log_data["tool_warnings"]:
        top_lines.append("")
        top_lines.append("### Tool Warnings")
        for item in log_data["tool_warnings"]:
            top_lines.append(f"- {md_code(item, MAX_MSG_CHARS)}")
        if log_data["tool_warnings_total"] > len(log_data["tool_warnings"]):
            omitted = (
                log_data["tool_warnings_total"]
                - len(log_data["tool_warnings"])
            )
            top_lines.append(
                f"\n*({omitted} additional tool warning(s) omitted; "
                "see `ci_artifact_yamllint.log`.)*"
            )

    # Logic: render balanced NCO + Yamllint findings table when rows exist.
    if combined_rows:
        top_lines.append("")
        top_lines.append("### Findings")
        top_lines.append("| File | Line | Severity | Rule | Message |")
        top_lines.append("| --- | --- | --- | --- | --- |")
        shown_nco = 0
        shown_yl = 0
        for item in combined_rows:
            if item["source"].startswith("NCO."):
                shown_nco += 1
            else:
                shown_yl += 1
            top_lines.append(
                f"| {md_code(item['file'], MAX_PATH_CHARS)} "
                f"| {md_cell(item['line'], 16)} "
                f"| {md_cell(item['severity'], 24)} "
                f"| {md_code(item['source'], 64)} "
                f"| {md_cell(item['message'], MAX_MSG_CHARS)} |"
            )
        # Logic: explain balanced cap if findings were omitted from table.
        if total_findings > len(combined_rows):
            top_lines.append(
                f"\n*Showing {shown_nco} of {nco_total} NCO finding(s) and "
                f"{shown_yl} of {yl_total} Yamllint finding(s) "
                "(balanced cap of 50; see downloadable "
                "`ci_artifact_yamllint`).*"
            )
    elif has_findings and not log_data["exec_failures"]:
        # Justification: guide user to artifact if oversized XML omitted rows.
        top_lines.append("")
        top_lines.append(
            "*Linter reported failures in `ci_artifact_yamllint.log`; "
            "download `ci_artifact_yamllint` to inspect full Checkstyle XML.*"
        )

    # Logic: build collapsible audit summary header and detail lists.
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

    # Logic: assemble bounded Markdown guaranteeing valid <details> closure.
    body = _assemble_bounded_markdown(top_lines, summary_hdr, detail_lines)
    return body, has_findings


def main(argv=None):
    """CLI entrypoint: generate Step Summary Markdown or fail closed."""
    # Logic: allow injecting argv in unit tests while defaulting to sys.argv.
    args = sys.argv[1:] if argv is None else argv
    # Decision: require exact 2 positional arguments; exit 2 on usage error.
    if len(args) != 2:
        sys.stderr.write(
            "Usage: linter_nco_consistency_yamllint_summary.py "
            "<ci_artifact_dir> <output_md>\n"
        )
        return 2
    art_dir, out_path = args[0], args[1]
    try:
        # Logic: construct sanitized summary and write UTF-8 Markdown output.
        body, has_findings = build_summary(art_dir)
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(body)
    except (FileNotFoundError, ValueError, ET.ParseError, OSError) as exc:
        # Decision: fail closed and write sanitized error summary on failure.
        err_md = (
            "## NCO Consistency Yamllint Analysis\n\n"
            f":x: **Summary Generation Failure:** {md_code(str(exc))}\n"
        )
        try:
            with open(out_path, "w", encoding="utf-8") as fh:
                fh.write(err_md)
        except OSError:
            pass
        sys.stderr.write(f"Summary generation failed: {exc}\n")
        return 1
    # Logic: emit "1" when findings/failures exist, else "0", and exit 0.
    print("1" if has_findings else "0")
    return 0


if __name__ == "__main__":
    # Logic: propagate integer return code directly to OS exit status.
    sys.exit(main())