#!/usr/bin/env python3
"""Developer backward-compatibility regression test for hpc_standard_bash CI.

Canonical Location: NOAA-EMC/omd-ci-workflow
Target File: .github/workflows/tools/regression_test/regression_test_hpc_standard_bash.py

Tests backward compatibility across hpc_standard_bash.yml and
hpc_standard_bash_summary.py using canned fixtures under
.github/workflows/tools/canned_data/, explicitly identifying each tested
function and reporting clear PASS/FAIL results. Excludes writing or
posting comments/logs back to the PR page (handled in a separate scope).
"""

import contextlib
import importlib.util
import io
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None


class _DuplicateKeyLoader(yaml.SafeLoader if yaml is not None else object):
    """YAML SafeLoader subclass that rejects duplicate mapping keys."""


def _check_duplicate_mapping_keys(loader, node, deep=False):
    """Raise ValueError when duplicate keys appear in a YAML mapping."""
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if isinstance(key, (str, int, float, bool)) and key in mapping:
            raise ValueError("Duplicate YAML key detected: {!r}".format(key))
        mapping[key] = loader.construct_object(value_node, deep=True)
    return mapping


if yaml is not None:
    _DuplicateKeyLoader.add_constructor(
        yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
        _check_duplicate_mapping_keys,
    )


def _repo_root():
    """Resolve repository root from .github/workflows/tools/regression_test."""
    here = os.path.dirname(os.path.abspath(__file__))
    candidate = os.path.abspath(os.path.join(here, "..", "..", "..", ".."))
    if os.path.isdir(os.path.join(candidate, ".github", "workflows")):
        return candidate
    if os.path.isfile(os.path.join(here, "hpc_standard_bash.yml")):
        return here
    return os.getcwd()


def _load_summary_module(repo_root):
    """Load hpc_standard_bash_summary.py from .github/workflows/tools/."""
    candidates = [
        os.path.join(
            repo_root, ".github", "workflows", "tools",
            "hpc_standard_bash_summary.py"
        ),
        os.path.join(repo_root, "hpc_standard_bash_summary.py"),
    ]
    for path in candidates:
        if os.path.isfile(path):
            spec = importlib.util.spec_from_file_location(
                "hpc_standard_bash_summary", path
            )
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module, path
    raise FileNotFoundError("hpc_standard_bash_summary.py not found")


def _load_workflow_yaml(repo_root):
    """Load hpc_standard_bash.yml using PyYAML when available."""
    candidates = [
        os.path.join(
            repo_root, ".github", "workflows", "hpc_standard_bash.yml"
        ),
        os.path.join(repo_root, "hpc_standard_bash.yml"),
    ]
    wf_path = None
    for path in candidates:
        if os.path.isfile(path):
            wf_path = path
            break
    if wf_path is None:
        raise FileNotFoundError("hpc_standard_bash.yml not found")

    with open(wf_path, "r", encoding="utf-8", newline="") as fh:
        raw_text = fh.read()

    if yaml is not None:
        loaded = yaml.load(raw_text, Loader=_DuplicateKeyLoader)
        return loaded, raw_text, wf_path

    name_match = re.search(r"^name:\s*(.+)$", raw_text, re.M)
    wf_name = name_match.group(1).strip() if name_match else ""
    steps = []
    current_step = None
    in_run = False
    run_lines = []
    run_indent = None

    for line in raw_text.splitlines():
        step_m = re.match(r"^(\s*)-\s+name:\s*(.+)$", line)
        if step_m and len(step_m.group(1)) == 6:
            if current_step is not None:
                if in_run:
                    current_step["run"] = "\n".join(run_lines) + "\n"
                steps.append(current_step)
            current_step = {"name": step_m.group(2).strip()}
            in_run = False
            run_lines = []
            run_indent = None
            continue
        if current_step is not None and not in_run:
            id_m = re.match(r"^\s{8}id:\s*(.+)$", line)
            if id_m:
                current_step["id"] = id_m.group(1).strip()
            if re.match(r"^\s{8}run:\s*\|", line):
                in_run = True
                run_lines = []
                run_indent = None
            continue
        if in_run:
            if line.strip() == "":
                run_lines.append("")
                continue
            indent = len(line) - len(line.lstrip(" "))
            if indent >= 10:
                if run_indent is None:
                    run_indent = indent
                run_lines.append(line[run_indent:])
            else:
                current_step["run"] = "\n".join(run_lines) + "\n"
                steps.append(current_step)
                current_step = None
                in_run = False
                run_lines = []
                run_indent = None

    if current_step is not None:
        if in_run:
            current_step["run"] = "\n".join(run_lines) + "\n"
        steps.append(current_step)

    parsed = {
        "name": wf_name,
        "jobs": {
            "hpc-standard-bash": {
                "steps": steps,
            }
        },
    }
    return parsed, raw_text, wf_path


def _extract_step_script(workflow_doc, step_identifier):
    """Extract step dict and run script by step id or step name."""
    steps = (
        workflow_doc.get("jobs", {})
        .get("hpc-standard-bash", {})
        .get("steps", [])
    )
    for step in steps:
        if (
            step.get("id") == step_identifier
            or step.get("name") == step_identifier
        ):
            return step, step.get("run", "")
    raise KeyError("Step not found: {}".format(step_identifier))


def _extract_shell_function_block(script_text, func_name):
    """Extract a named Bash function definition from a workflow script."""
    lines = script_text.splitlines()
    start_idx = None
    pattern = re.compile(
        r"^\s*" + re.escape(func_name) + r"\s*\(\s*\)\s*\{"
    )
    for idx, line in enumerate(lines):
        if pattern.match(line):
            start_idx = idx
            break
    if start_idx is None:
        raise KeyError("Bash function not found: {}".format(func_name))

    depth = 0
    block = []
    for idx in range(start_idx, len(lines)):
        line = lines[idx]
        block.append(line)
        for ch in line:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
        if idx > start_idx and depth == 0:
            return "\n".join(block) + "\n"
    raise ValueError("Unclosed Bash function block: {}".format(func_name))


def _find_bash_executable():
    """Find a working Bash executable, avoiding the Windows WSL alias."""
    candidates = []
    if os.name == "nt":
        git_executable = shutil.which("git")
        if git_executable:
            git_root = os.path.dirname(os.path.dirname(git_executable))
            candidates.extend(
                [
                    os.path.join(git_root, "bin", "bash.exe"),
                    os.path.join(git_root, "usr", "bin", "bash.exe"),
                ]
            )
    path_bash = shutil.which("bash")
    if path_bash:
        candidates.append(path_bash)

    for candidate in candidates:
        if not os.path.isfile(candidate):
            continue
        try:
            result = subprocess.run(
                [candidate, "--version"],
                capture_output=True,
                text=True,
                errors="replace",
            )
        except OSError:
            continue
        if result.returncode == 0 and "bash" in result.stdout.lower():
            return candidate

    raise RuntimeError(
        "Bash is required to run this regression suite; install Bash "
        "(Git for Windows on Windows) and ensure it is available."
    )


def _find_cygpath(bash_executable):
    """Find Git for Windows' path converter when running on Windows."""
    if os.name != "nt":
        return None
    candidates = [
        os.path.join(os.path.dirname(bash_executable), "cygpath.exe"),
        os.path.join(
            os.path.dirname(os.path.dirname(bash_executable)),
            "usr",
            "bin",
            "cygpath.exe",
        ),
    ]
    for candidate in candidates:
        if os.path.isfile(candidate):
            return candidate
    raise RuntimeError(
        "cygpath.exe is required to run Bash scripts with Windows paths."
    )


def _ensure_canned_fixtures(repo_root):
    """Create deterministic canned_data fixtures if not yet present on disk."""
    canned_root = os.path.join(
        repo_root, ".github", "workflows", "tools", "canned_data"
    )
    created = False

    def _write_lf(rel_subpath, content_bytes):
        nonlocal created
        target = os.path.join(canned_root, rel_subpath)
        parent = os.path.dirname(target)
        if not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        if not os.path.exists(target):
            with open(target, "wb") as fh:
                fh.write(content_bytes)
            created = True
        return target

    _write_lf(
        "bash_valid/ush/valid_fcst.sh",
        b"#!/bin/bash\nset -euo pipefail\nset -x\necho valid\n",
    )
    _write_lf(
        "bash_valid/jobs/JRRFS_VALID",
        b"#!/bin/bash\nset -o xtrace\necho job_ok\n",
    )
    _write_lf(
        "bash_valid/modulefiles/sample.lua",
        b"-- modulefile ignored by Bash CI\nwhatis(sample)\n",
    )
    _write_lf(
        "bash_violations/ush/bad_shebang.sh",
        b"#!/bin/sh\nset -x\necho wrong_shebang\n",
    )
    _write_lf(
        "bash_violations/ush/missing_setx.sh",
        b"#!/bin/bash\necho missing_trace\n",
    )
    _write_lf(
        "bash_violations/ush/trailing_exit_zero.sh",
        b"#!/bin/bash\nset -x\necho done\nexit 0\n",
    )
    _write_lf(
        "bash_skips/ush/inline_skip_all.sh",
        b"#!/bin/bash\n# ci-skip: all\necho skip_all\nexit 0\n",
    )
    _write_lf(
        "bash_skips/ush/inline_skip_setx.sh",
        b"#!/bin/bash\n# ci-ignore: bash_setx bash_exitzero\n"
        b"echo skip_setx\n",
    )
    _write_lf(
        "exclude_lists/valid_rules.lst",
        b"# Canned valid exclusion manifest\n"
        b"./sorc/_workaround_/*\n"
        b"*.env\n"
        b"./ush/skip_exact.sh\n"
        b"./ush/glob_[0-9]?.sh\n"
        b"./a/b/*.cfg\n",
    )
    _write_lf(
        "exclude_lists/invalid_rules.lst",
        b"# Canned unsafe exclusion rules\n"
        b"../outside_traversal.sh\n"
        b"/etc/passwd\n"
        b"bad_rule;rm -rf /tmp/x\n",
    )
    _write_lf(
        "security_edge_cases/nul_payload.sh",
        b"#!/bin/bash\nset -x\nbinary\x00nul\n",
    )
    _write_lf(
        "artifact_bundles/sample_run/ci_artifact_bash.log",
        b"EVENT_CONTEXT: event=push | workflow=hpc_standard_bash | "
        b"sha=0123456789abcdef0123456789abcdef01234567\n"
        b"POLICY_SOURCE: workspace (.github/workflows/"
        b"exclude_file_hpc_standard_bash.lst)\n"
        b"CHECKED_FILE: ush/valid_fcst.sh | CHECKS: bash_shellcheck "
        b"shebang_script bash_setx bash_exitzero\n"
        b"SUMMARY: bash-check exiting with status 0\n",
    )
    _write_lf(
        "artifact_bundles/sample_run/shellcheck.checkstyle.xml",
        b'<?xml version="1.0" encoding="UTF-8"?>\n'
        b'<checkstyle version="4.3"></checkstyle>\n',
    )
    _write_lf(
        "artifact_bundles/sample_run/nco_conventions.checkstyle.xml",
        b'<?xml version="1.0" encoding="UTF-8"?>\n'
        b'<checkstyle version="4.3"></checkstyle>\n',
    )
    _write_lf(
        "artifact_bundles/sample_run/excluded_files_from_list.txt",
        b"./.github/*\n",
    )
    _write_lf(
        "artifact_bundles/sample_run/inline_skipped_directives.txt",
        b"",
    )
    gsi_source = os.path.join(
        repo_root, "scripts", "exrrfs_analysis_gsi.sh"
    )
    if os.path.isfile(gsi_source):
        with open(gsi_source, "rb") as source_fh:
            gsi_bytes = source_fh.read().replace(b"\r\n", b"\n")
        _write_lf("exrrfs_analysis_gsi.sh", gsi_bytes)
    return canned_root, created


class CompatibilityReporter:
    """Track explicit per-function test outcomes and emit PASS/FAIL lines."""

    def __init__(self):
        self.records = []

    def record(self, func_name, case_name, passed, detail=""):
        """Store a PASS or FAIL entry for a specific function and fixture."""
        self.records.append(
            {
                "function": func_name,
                "case": case_name,
                "status": "PASS" if passed else "FAIL",
                "detail": detail,
            }
        )

    def render_report(self):
        """Return formatted line-by-line PASS/FAIL report per function."""
        out = [
            "",
            "=== HPC Standard Bash CI Function Compatibility Report ===",
        ]
        pass_count = 0
        fail_count = 0
        for rec in self.records:
            if rec["status"] == "PASS":
                pass_count += 1
            else:
                fail_count += 1
            line = "[{}] function={} | case={}".format(
                rec["status"], rec["function"], rec["case"]
            )
            if rec["detail"]:
                line += " | detail={}".format(rec["detail"])
            out.append(line)
        out.append(
            "TOTAL: {} check(s) | PASS={} | FAIL={}".format(
                len(self.records), pass_count, fail_count
            )
        )
        return "\n".join(out)


REPORTER = CompatibilityReporter()


class TestHpcStandardBashBackwardCompatibility(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.repo_root = _repo_root()
        cls.bash_executable = _find_bash_executable()
        cls.cygpath_executable = _find_cygpath(cls.bash_executable)
        cls.canned_root, _ = _ensure_canned_fixtures(cls.repo_root)
        cls.wf_doc, cls.wf_raw, cls.wf_path = _load_workflow_yaml(
            cls.repo_root
        )
        cls.summary_mod, cls.summary_path = _load_summary_module(
            cls.repo_root
        )
        _, cls.bash_check_script = _extract_step_script(
            cls.wf_doc, "bash-check"
        )
        _, cls.mirror_script = _extract_step_script(
            cls.wf_doc, "mirror-artifact"
        )

    def _bash_path(self, value):
        """Convert a Windows filesystem path to the Git Bash path syntax."""
        if os.name != "nt":
            return value
        result = subprocess.run(
            [self.cygpath_executable, "-u", value],
            capture_output=True,
            text=True,
            errors="replace",
        )
        if result.returncode != 0 or not result.stdout.strip():
            raise RuntimeError(
                "cygpath failed for {!r}: {}".format(value, result.stderr)
            )
        return result.stdout.strip()

    def _run_bash(self, script_text, cwd=None, env=None, syntax_only=False):
        """Run Bash from a temporary script file to avoid command-line limits."""
        with tempfile.TemporaryDirectory() as td:
            sf = os.path.join(td, "run_step.sh")
            with open(sf, "wb") as script_file:
                script_file.write(script_text.encode("utf-8"))
            os.chmod(sf, stat.S_IRWXU)
            command = [self.bash_executable]
            if syntax_only:
                command.append("-n")
            command.append(self._bash_path(sf))
            return subprocess.run(
                command, cwd=cwd, env=env, capture_output=True, text=True
            )

    def _install_mock_shellcheck(self, bin_dir, xml_payload=None):
        """Install deterministic local mock shellcheck in isolated bin_dir."""
        os.makedirs(bin_dir, exist_ok=True)
        sc_path = os.path.join(bin_dir, "shellcheck")
        payload = xml_payload or (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<checkstyle version="4.3"></checkstyle>'
        )
        script = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "printf '%s\\n' '{}'\n"
            "exit 0\n"
        ).format(payload)
        with open(sc_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(script)
        os.chmod(sc_path, stat.S_IRWXU)
        return sc_path

    def _install_python3_command(self, bin_dir):
        """Expose the current Python interpreter to the extracted Bash step."""
        if os.name != "nt":
            return
        os.makedirs(bin_dir, exist_ok=True)
        python_path = self._bash_path(sys.executable)
        wrapper_path = os.path.join(bin_dir, "python3")
        with open(wrapper_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(
                "#!/usr/bin/env bash\n"
                "exec {} \"$@\"\n".format(shlex.quote(python_path))
            )
        os.chmod(wrapper_path, stat.S_IRWXU)

    def _populate_bash_sandbox(self, tmp_dir, exclude_bytes=None):
        """Prepare isolated workspace, runner_temp, and bin for bash-check."""
        ws_dir = os.path.join(tmp_dir, "workspace")
        rtmp_dir = os.path.join(tmp_dir, "runner_temp")
        bin_dir = os.path.join(tmp_dir, "bin")
        os.makedirs(ws_dir, exist_ok=True)
        os.makedirs(rtmp_dir, exist_ok=True)
        if os.environ.get("USE_REAL_SHELLCHECK") != "1":
            self._install_mock_shellcheck(bin_dir)
        self._install_python3_command(bin_dir)

        helper_dst = os.path.join(
            ws_dir, ".github", "workflows", "tools",
            "hpc_standard_bash_summary.py"
        )
        os.makedirs(os.path.dirname(helper_dst), exist_ok=True)
        with open(self.summary_path, "rb") as src_fh:
            with open(helper_dst, "wb") as dst_fh:
                dst_fh.write(src_fh.read())

        excl_rel = ".github/workflows/exclude_file_hpc_standard_bash.lst"
        excl_dst = os.path.join(ws_dir, excl_rel)
        os.makedirs(os.path.dirname(excl_dst), exist_ok=True)
        if exclude_bytes is None:
            canned_lst = os.path.join(
                self.canned_root, "exclude_lists", "valid_rules.lst"
            )
            with open(canned_lst, "rb") as src_fh:
                exclude_bytes = src_fh.read()
        with open(excl_dst, "wb") as dst_fh:
            dst_fh.write(exclude_bytes)

        return ws_dir, rtmp_dir, bin_dir, excl_rel

    def _copy_canned_tree(self, src_root, dst_root):
        """Recursively copy regular canned fixture files into sandbox."""
        for root, _, files in os.walk(src_root):
            rel_root = os.path.relpath(root, src_root)
            target_dir = (
                dst_root
                if rel_root == "."
                else os.path.join(dst_root, rel_root)
            )
            os.makedirs(target_dir, exist_ok=True)
            for fname in files:
                src_file = os.path.join(root, fname)
                dst_file = os.path.join(target_dir, fname)
                with open(src_file, "rb") as sf, open(dst_file, "wb") as df:
                    df.write(sf.read())

    def _execute_bash_check(self, ws_dir, rtmp_dir, bin_dir, excl_rel, **kw):
        """Execute extracted bash-check script and return (proc, log_text)."""
        env = os.environ.copy()
        executable_bin_dir = (
            bin_dir if os.name == "nt" else self._bash_path(bin_dir)
        )
        env["PATH"] = "{}{}{}".format(
            executable_bin_dir,
            os.pathsep,
            env.get("PATH", ""),
        )
        env["GITHUB_WORKSPACE"] = self._bash_path(ws_dir)
        env["RUNNER_TEMP"] = self._bash_path(rtmp_dir)
        env["GITHUB_WORKFLOW"] = "hpc_standard_bash"
        env["GITHUB_SHA"] = "0123456789abcdef0123456789abcdef01234567"
        env["EVENT_NAME"] = kw.get("event_name", "push")
        env["REPO_FULL"] = kw.get("repo_full", "LinGan-NOAA/rrfs-workflow")
        env["PR_HEAD_REPO"] = kw.get("pr_head_repo", "")
        env["PR_LABELS"] = kw.get("pr_labels", "")
        env["COMMIT_MSG"] = kw.get("commit_msg", "test commit")
        env["EXCLUDE_FILE_INPUT"] = kw.get("exclude_file_input", excl_rel)
        env["SOURCE_PATH"] = kw.get(
            "source_path", "SCRIPTDIR:ush:ush/bash_utils:dev/ush"
        )
        env["DEV_SHA_BYPASS"] = kw.get("dev_sha_bypass", "YES")

        proc = self._run_bash(
            self.bash_check_script,
            cwd=ws_dir,
            env=env,
        )
        log_path = os.path.join(
            rtmp_dir, "ci_artifact", "ci_artifact_bash.log"
        )
        log_text = ""
        if os.path.isfile(log_path):
            with open(log_path, "r", encoding="utf-8", errors="replace") as fh:
                log_text = fh.read()
        return proc, log_text

    def test_01_workflow_yaml_and_bash_syntax(self):
        """Verify hpc_standard_bash.yml YAML parse, LF hygiene, and bash -n."""
        case = os.path.relpath(self.wf_path, self.repo_root)
        try:
            self.assertEqual(self.wf_doc.get("name"), "hpc_standard_bash")
            self.assertNotIn("\r", self.wf_raw)
            self.assertRegex(
                self.wf_raw,
                r"(?m)^    timeout-minutes: "
                r"\$\{\{ fromJSON\(inputs\.timeout_minutes \|\| '30'\) \}\}$",
            )
            self.assertRegex(
                self.wf_raw,
                r"(?m)^  development_mode_sha_bypass: \"NO\"$",
            )
            non_ascii = [ch for ch in self.wf_raw if ord(ch) > 127]
            self.assertEqual(non_ascii, [])
            steps = (
                self.wf_doc.get("jobs", {})
                .get("hpc-standard-bash", {})
                .get("steps", [])
            )
            for step in steps:
                run_src = step.get("run", "")
                if run_src.strip():
                    chk = self._run_bash(run_src, syntax_only=True)
                    self.assertEqual(
                        chk.returncode,
                        0,
                        msg="bash -n failed in {}: {}".format(
                            step.get("name"), chk.stderr
                        ),
                    )
            REPORTER.record("workflow_yaml_and_bash_syntax", case, True)
        except Exception as exc:
            REPORTER.record(
                "workflow_yaml_and_bash_syntax", case, False, str(exc)
            )
            raise

    def test_02_exclude_rule_validation_and_glob_functions(self):
        """Verify classify_and_validate_exclude_rule and glob_path_matches."""
        case = "canned_data/exclude_lists"
        try:
            fn_classify = _extract_shell_function_block(
                self.bash_check_script, "classify_and_validate_exclude_rule"
            )
            fn_has_glob = _extract_shell_function_block(
                self.bash_check_script, "has_glob_meta"
            )
            fn_val_glob = _extract_shell_function_block(
                self.bash_check_script, "validate_glob_pattern"
            )
            fn_glob_match = _extract_shell_function_block(
                self.bash_check_script, "glob_path_matches"
            )
            fn_ext_match = _extract_shell_function_block(
                self.bash_check_script, "extension_path_matches"
            )
            fn_cntrl = _extract_shell_function_block(
                self.bash_check_script, "has_cntrl"
            )
            fn_safe_rel = _extract_shell_function_block(
                self.bash_check_script, "is_safe_rel_path"
            )
            snippet = (
                "set -uo pipefail\n"
                "{}\n{}\n{}\n{}\n{}\n{}\n{}\n"
                "[[ $(classify_and_validate_exclude_rule './sorc/_workaround_/*') == 'DIR' ]]\n"
                "[[ $(classify_and_validate_exclude_rule '*.env') == 'EXT' ]]\n"
                "[[ $(classify_and_validate_exclude_rule './ush/setup.sh') == 'FILE' ]]\n"
                "[[ $(classify_and_validate_exclude_rule './ush/t[0-9]?.sh') == 'GLOB' ]]\n"
                "[[ $(classify_and_validate_exclude_rule './a/b/*.cfg') == 'EXT' ]]\n"
                "[[ $(classify_and_validate_exclude_rule './a/b/*.tar.gz') == 'EXT' ]]\n"
                "! classify_and_validate_exclude_rule '../escape.sh' >/dev/null 2>&1\n"
                "! classify_and_validate_exclude_rule '/abs/path.sh' >/dev/null 2>&1\n"
                "! classify_and_validate_exclude_rule 'bad;cmd' >/dev/null 2>&1\n"
                "! classify_and_validate_exclude_rule 'dir\\\\file.sh' >/dev/null 2>&1\n"
                "is_safe_rel_path 'ush/valid.sh'\n"
                "! is_safe_rel_path 'ush\\\\invalid.sh' >/dev/null 2>&1\n"
                "glob_path_matches 'ush/t1a.sh' 'ush/t[0-9]?.sh'\n"
                "! glob_path_matches 'ush/sub/t1a.sh' 'ush/t[0-9]?.sh'\n"
                "extension_path_matches 'a/b/ok.tar.gz' './a/b/*.tar.gz'\n"
                "! extension_path_matches 'a/b/keep.gz' './a/b/*.tar.gz'\n"
                "validate_glob_pattern 'ush/[-a].sh'\n"
                "! validate_glob_pattern 'ush/[z-a].sh' >/dev/null 2>&1\n"
            ).format(
                fn_cntrl,
                fn_has_glob,
                fn_val_glob,
                fn_glob_match,
                fn_classify,
                fn_safe_rel,
                fn_ext_match,
            )
            res = self._run_bash(snippet)
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            for fname in (
                "classify_and_validate_exclude_rule",
                "validate_glob_pattern",
                "glob_path_matches",
            ):
                REPORTER.record(fname, case, True)
        except Exception as exc:
            for fname in (
                "classify_and_validate_exclude_rule",
                "validate_glob_pattern",
                "glob_path_matches",
            ):
                REPORTER.record(fname, case, False, str(exc))
            raise

    def test_03_validate_target_file_type_security_gate(self):
        """Verify validate_target_file_type rejects NUL bytes and bad shells."""
        case = "canned_data/security_edge_cases"
        try:
            fn_cntrl = _extract_shell_function_block(
                self.bash_check_script, "has_cntrl"
            )
            fn_nul = _extract_shell_function_block(
                self.bash_check_script, "has_nul_bytes"
            )
            fn_log = _extract_shell_function_block(
                self.bash_check_script, "log_msg"
            )
            fn_xml_esc = _extract_shell_function_block(
                self.bash_check_script, "xml_escape"
            )
            fn_add_nco = _extract_shell_function_block(
                self.bash_check_script, "add_nco_finding"
            )
            fn_val_type = _extract_shell_function_block(
                self.bash_check_script, "validate_target_file_type"
            )
            with tempfile.TemporaryDirectory() as tmp:
                ci_log = os.path.join(tmp, "ci_artifact_bash.log")
                nco_body = os.path.join(tmp, "nco.body")
                open(ci_log, "w", encoding="utf-8").close()
                open(nco_body, "w", encoding="utf-8").close()

                nul_fixture = os.path.join(
                    self.canned_root, "security_edge_cases", "nul_payload.sh"
                )
                valid_fixture = os.path.join(
                    self.canned_root, "bash_valid", "ush", "valid_fcst.sh"
                )
                runner = (
                    "set -uo pipefail\n"
                    "ci_log={}\n"
                    "nco_xml_body={}\n"
                    "{}\n{}\n{}\n{}\n{}\n{}\n"
                    "validate_target_file_type {} 'ush/valid_fcst.sh' '0'\n"
                    "! validate_target_file_type {} 'ush/nul_payload.sh' '0'\n"
                ).format(
                    shlex.quote(self._bash_path(ci_log)),
                    shlex.quote(self._bash_path(nco_body)),
                    fn_cntrl,
                    fn_nul,
                    fn_log,
                    fn_xml_esc,
                    fn_add_nco,
                    fn_val_type,
                    shlex.quote(self._bash_path(valid_fixture)),
                    shlex.quote(self._bash_path(nul_fixture)),
                )
                res = self._run_bash(runner)
                self.assertEqual(res.returncode, 0, msg=res.stderr)
                with open(ci_log, "r", encoding="utf-8") as fh:
                    logged = fh.read()
                self.assertIn("invalid_target_filetype", logged)
            REPORTER.record("validate_target_file_type", case, True)
        except Exception as exc:
            REPORTER.record(
                "validate_target_file_type", case, False, str(exc)
            )
            raise

    def test_04_bash_check_valid_fixtures_and_exclusions(self):
        """Verify bash-check passes valid canned fixtures and honors .lst."""
        case = "canned_data/bash_valid + exclude_lists/valid_rules.lst"
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ws_dir, rtmp_dir, bin_dir, excl_rel = (
                    self._populate_bash_sandbox(tmp)
                )
                self._copy_canned_tree(
                    os.path.join(self.canned_root, "bash_valid"), ws_dir
                )
                os.makedirs(
                    os.path.join(ws_dir, "sorc", "_workaround_"),
                    exist_ok=True,
                )
                os.makedirs(os.path.join(ws_dir, "a", "b"), exist_ok=True)
                os.makedirs(os.path.join(ws_dir, "a", "other"), exist_ok=True)
                with open(
                    os.path.join(ws_dir, "a", "b", "direct.cfg"),
                    "w",
                    encoding="utf-8",
                    newline="\n",
                ) as fh:
                    fh.write("#!/bin/bash\nset -x\n")
                with open(
                    os.path.join(ws_dir, "a", "other", "sibling.cfg"),
                    "w",
                    encoding="utf-8",
                    newline="\n",
                ) as fh:
                    fh.write("#!/bin/bash\nset -x\n")
                with open(
                    os.path.join(ws_dir, "sorc", "_workaround_", "skip.sh"),
                    "w",
                    encoding="utf-8",
                    newline="\n",
                ) as fh:
                    fh.write("exit 0\n")
                with open(
                    os.path.join(ws_dir, "ush", "skip_exact.sh"),
                    "w",
                    encoding="utf-8",
                    newline="\n",
                ) as fh:
                    fh.write("exit 0\n")

                proc, log_text = self._execute_bash_check(
                    ws_dir, rtmp_dir, bin_dir, excl_rel
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stdout)
                self.assertIn("CHECKED_FILE: ush/valid_fcst.sh", log_text)
                self.assertIn(
                    "SUMMARY: bash-check exiting with status 0", log_text
                )
                self.assertIn("SKIPPED_FILE: a/b/direct.cfg", log_text)
                self.assertIn("CHECKED_FILE: a/other/sibling.cfg", log_text)
                self.assertNotIn("SKIPPED_FILE: a/other/sibling.cfg", log_text)
            REPORTER.record("step:bash-check(valid+exclude)", case, True)
        except Exception as exc:
            REPORTER.record(
                "step:bash-check(valid+exclude)", case, False, str(exc)
            )
            raise

    def test_05_bash_check_violations_skips_and_symlink_escape(self):
        """Verify NCO failures, inline skips, and workspace symlink escape."""
        case = "canned_data/bash_violations + bash_skips + symlink"
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ws_dir, rtmp_dir, bin_dir, excl_rel = (
                    self._populate_bash_sandbox(tmp, exclude_bytes=b"# none\n")
                )
                self._copy_canned_tree(
                    os.path.join(self.canned_root, "bash_violations"), ws_dir
                )
                self._copy_canned_tree(
                    os.path.join(self.canned_root, "bash_skips"), ws_dir
                )

                outside_target = os.path.join(tmp, "outside_secret.sh")
                with open(outside_target, "w", encoding="utf-8") as fh:
                    fh.write("#!/bin/bash\nset -x\n")
                symlink_created = True
                try:
                    os.symlink(
                        outside_target,
                        os.path.join(ws_dir, "ush", "escape_link.sh"),
                    )
                except OSError as exc:
                    if (
                        os.name != "nt"
                        or getattr(exc, "winerror", None) != 1314
                    ):
                        raise
                    symlink_created = False

                proc, log_text = self._execute_bash_check(
                    ws_dir, rtmp_dir, bin_dir, excl_rel
                )
                self.assertEqual(proc.returncode, 1)
                self.assertIn("FAIL (shebang_script):", log_text)
                self.assertIn("FAIL (bash_setx):", log_text)
                self.assertIn("FAIL (bash_exitzero):", log_text)
                if symlink_created:
                    self.assertIn("FAIL (security_symlink):", log_text)
                self.assertIn("inline_skip_all.sh", log_text)
                self.assertIn(
                    "DIRECTIVE: # ci-ignore: bash_setx bash_exitzero",
                    log_text,
                )
            if not symlink_created:
                case += " (symlink privilege unavailable)"
            REPORTER.record(
                "step:bash-check(violations+skips+symlink)", case, True
            )
        except Exception as exc:
            REPORTER.record(
                "step:bash-check(violations+skips+symlink)",
                case,
                False,
                str(exc),
            )
            raise

    def test_06_mirror_artifact_containment(self):
        """Verify mirror-artifact copies regular files and blocks escapes."""
        case = "step:mirror-artifact"
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ws = os.path.join(tmp, "workspace")
                rtmp = os.path.join(tmp, "runner_temp")
                art_dir = os.path.join(rtmp, "ci_artifact")
                os.makedirs(ws, exist_ok=True)
                os.makedirs(art_dir, exist_ok=True)
                with open(
                    os.path.join(art_dir, "ci_artifact_bash.log"),
                    "w",
                    encoding="utf-8",
                    newline="\n",
                ) as fh:
                    fh.write("SUMMARY: bash-check exiting with status 0\n")

                env = os.environ.copy()
                env["GITHUB_WORKSPACE"] = ws
                env["RUNNER_TEMP"] = rtmp
                env["MIRROR_DIR"] = "ci_artifacts/bash"
                env["RUNNER_TEMP"] = self._bash_path(rtmp)
                env["GITHUB_WORKSPACE"] = self._bash_path(ws)
                ok_res = self._run_bash(
                    self.mirror_script,
                    cwd=ws,
                    env=env,
                )
                self.assertEqual(ok_res.returncode, 0, msg=ok_res.stderr)
                self.assertTrue(
                    os.path.isfile(
                        os.path.join(
                            ws, "ci_artifacts", "bash", "ci_artifact_bash.log"
                        )
                    )
                )

                for bad in ("../outside", "/tmp/outside", ".git/hooks"):
                    env["MIRROR_DIR"] = bad
                    bad_res = self._run_bash(
                        self.mirror_script,
                        cwd=ws,
                        env=env,
                    )
                    self.assertNotEqual(
                        bad_res.returncode,
                        0,
                        msg="Unsafe mirror path allowed: {}".format(bad),
                    )
            REPORTER.record("step:mirror-artifact", case, True)
        except Exception as exc:
            REPORTER.record("step:mirror-artifact", case, False, str(exc))
            raise

    def test_07_summary_helper_backward_compatibility(self):
        """Verify hpc_standard_bash_summary.py core functions on canned data."""
        case = "canned_data/artifact_bundles/sample_run"
        bundle_dir = os.path.join(
            self.canned_root, "artifact_bundles", "sample_run"
        )
        try:
            cleaned = self.summary_mod._strip_ctrl("a\tb\rc\nd\x07")
            self.assertEqual(cleaned, "a b c d")
            REPORTER.record("_strip_ctrl", case, True)

            escaped = self.summary_mod._escape_markdown_text("<b>x|y</b>")
            self.assertIn("&lt;", escaped)
            REPORTER.record("_escape_markdown_text", case, True)

            cell = self.summary_mod.md_cell("col1|col2")
            self.assertIn("&#124;", cell)
            REPORTER.record("md_cell", case, True)

            log_state = self.summary_mod.parse_central_log(
                os.path.join(bundle_dir, "ci_artifact_bash.log")
            )
            self.assertEqual(log_state["summary_rc"], 0)
            self.assertEqual(log_state["checked_count"], 1)
            REPORTER.record("parse_central_log", case, True)

            with tempfile.TemporaryDirectory() as emit_tmp:
                finding_xml = os.path.join(
                    emit_tmp, "shellcheck.checkstyle.xml"
                )
                with open(
                    finding_xml, "w", encoding="utf-8", newline="\n"
                ) as fh:
                    fh.write(
                        '<?xml version="1.0" encoding="UTF-8"?>\n'
                        '<checkstyle version="4.3">'
                        '<file name="./ush/bad.sh"><error line="4" '
                        'column="1" severity="warning" message="Quote it" '
                        'source="ShellCheck.SC2086"/></file></checkstyle>\n'
                    )
                emit_buf = io.StringIO()
                with contextlib.redirect_stdout(emit_buf):
                    emit_rc = self.summary_mod.main(
                        ["--emit-log", finding_xml]
                    )
                self.assertEqual(emit_rc, 0)
                self.assertIn(
                    "FAIL (bash_shellcheck): ush/bad.sh:4:1",
                    emit_buf.getvalue(),
                )
            REPORTER.record("main(--emit-log)", case, True)

            sc_rows, sc_tot, sc_over = self.summary_mod.parse_checkstyle(
                os.path.join(bundle_dir, "shellcheck.checkstyle.xml")
            )
            self.assertEqual((sc_rows, sc_tot, sc_over), ([], 0, False))
            REPORTER.record("parse_checkstyle", case, True)

            md_text, has_findings = self.summary_mod.build_summary(bundle_dir)
            self.assertFalse(has_findings)
            self.assertIn("## HPC Standard Bash CI", md_text)
            REPORTER.record("build_summary", case, True)

            with tempfile.TemporaryDirectory() as tmp:
                out_md = os.path.join(tmp, "summary.md")
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = self.summary_mod.main([bundle_dir, out_md])
                self.assertEqual(rc, 0)
                self.assertEqual(buf.getvalue().strip(), "0")
                self.assertTrue(os.path.isfile(out_md))
            REPORTER.record("main", case, True)
        except Exception as exc:
            REPORTER.record("hpc_standard_bash_summary", case, False, str(exc))
            raise

    def test_08_canned_gsi_script_syntax(self):
        """Verify the canned GSI script is parsed by Bash without execution."""
        case = "canned_data/exrrfs_analysis_gsi.sh"
        try:
            gsi_path = os.path.join(
                self.canned_root, "exrrfs_analysis_gsi.sh"
            )
            result = self._run_bash(
                "bash -n {}".format(shlex.quote(self._bash_path(gsi_path)))
            )
            self.assertEqual(result.returncode, 0, msg=result.stderr)
            REPORTER.record("canned_data/exrrfs_analysis_gsi.sh", case, True)
        except Exception as exc:
            REPORTER.record(
                "canned_data/exrrfs_analysis_gsi.sh", case, False, str(exc)
            )
            raise

    def test_09_multi_argument_messages_and_docs_layout(self):
        """Verify message arguments are preserved and docs setup is portable."""
        case = "workflow message helpers + docs.yml"
        try:
            _, approval_script = _extract_step_script(
                self.wf_doc,
                "Verify pr-ci-approval environment protection (Central PR only)",
            )
            emit_error_fn = _extract_shell_function_block(
                approval_script, "emit_error"
            )
            log_msg_fn = _extract_shell_function_block(
                self.bash_check_script, "log_msg"
            )
            with tempfile.TemporaryDirectory() as tmp:
                ci_log = os.path.join(tmp, "ci_artifact_bash.log")
                open(ci_log, "w", encoding="utf-8").close()
                snippet = (
                    "set -uo pipefail\n"
                    "ci_log={}\n"
                    "{}\n{}\n"
                    "emit_error 'first' 'second'\n"
                    "log_msg 'first' 'second'\n"
                ).format(
                    shlex.quote(self._bash_path(ci_log)),
                    emit_error_fn,
                    log_msg_fn,
                )
                result = self._run_bash(snippet)
                self.assertEqual(result.returncode, 0, msg=result.stderr)
                self.assertIn("first second", result.stdout)
                self.assertIn("first second", result.stderr)
                with open(ci_log, "r", encoding="utf-8") as fh:
                    self.assertIn("first second", fh.read())

            docs_path = os.path.join(
                self.repo_root, ".github", "workflows", "docs.yml"
            )
            with open(docs_path, "r", encoding="utf-8", newline="") as fh:
                docs_text = fh.read()
            self.assertNotIn("\r", docs_text)
            mkdir_pos = docs_text.find("mkdir -p docs/source/_static")
            css_pos = docs_text.find(
                "cat > docs/source/_static/ci_standard.css"
            )
            self.assertGreaterEqual(mkdir_pos, 0)
            self.assertGreater(mkdir_pos, -1)
            self.assertLess(mkdir_pos, css_pos)
            REPORTER.record(
                "multi_argument_messages_and_docs_layout", case, True
            )
        except Exception as exc:
            REPORTER.record(
                "multi_argument_messages_and_docs_layout",
                case,
                False,
                str(exc),
            )
            raise


def run_suite(verbosity=2):
    """Execute unittest suite and print explicit function PASS/FAIL report."""
    loader = unittest.TestLoader()
    suite = loader.loadTestsFromTestCase(
        TestHpcStandardBashBackwardCompatibility
    )
    runner = unittest.TextTestRunner(verbosity=verbosity)
    result = runner.run(suite)
    sys.stdout.write(REPORTER.render_report() + "\n")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    verb = 2 if "-v" in sys.argv[1:] or "--verbose" in sys.argv[1:] else 1
    sys.exit(run_suite(verbosity=verb))