"""
A pipeline file ciguard cannot read must not pass a gate.

Found while reproducing fuzz issue #46. Two separate problems made one line
of YAML enough to hide every finding in a pipeline that still ran:

  1. PyYAML refuses `BUILD_DATE: 2026-02-30` (an impossible date). The CI
     platforms read it as a string. So the file failed to load in ciguard
     and ran fine on the platform.
  2. `scan-repo` listed such a file as ERR and then reported "No findings",
     PASS, exit 0. The GitHub App posted a green check.

The first is fixed in ciguard.safe_yaml. These tests cover the second, which
is the defence that matters for every other way a file can fail to parse.
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from ciguard.repo_scan import scan_repo

# Two Critical and four High findings on their own.
VULNERABLE = """\
name: release
on:
  issues:
    types: [opened]
permissions: write-all
{extra}jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: some-org/some-action@main
      - run: |
          echo "${{{{ github.event.issue.title }}}}"
          curl -fsSL https://example.com/install.sh | bash
        env:
          AWS_SECRET_ACCESS_KEY: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
"""
CLEAN = """\
on: pull_request
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: make test
"""
BROKEN = "on: push\njobs:\n  a:\n    steps: [unclosed\n"


def _repo(tmp_path: Path, **files: str) -> Path:
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    for name, text in files.items():
        (workflows / f"{name}.yml").write_text(text, encoding="utf-8")
    return tmp_path


def _cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "ciguard.main", *args],
        capture_output=True, text=True, timeout=120,
    )


class TestImpossibleDateNoLongerHidesAWorkflow:
    """The one-line bypass, end to end."""

    @pytest.mark.parametrize("line", [
        "env:\n  BUILD_DATE: 2026-02-30\n",
        "env:\n  RELEASED: 2026-13-01\n",
        "env:\n  MASK: 0b_\n",
    ])
    def test_findings_are_still_reported(self, tmp_path, line):
        baseline = scan_repo(_repo(tmp_path / "a", release=VULNERABLE.format(extra="")),
                             offline=True, fail_on="High")
        with_line = scan_repo(_repo(tmp_path / "b", release=VULNERABLE.format(extra=line)),
                              offline=True, fail_on="High")
        assert baseline["by_severity"]["Critical"] >= 2
        assert with_line["files_errored"] == 0
        assert with_line["by_severity"] == baseline["by_severity"]
        assert with_line["fails_threshold"] is True


class TestScanRepoFailsClosed:
    def test_unparseable_file_is_reported_not_skipped(self, tmp_path):
        result = scan_repo(_repo(tmp_path, ok=CLEAN, broken=BROKEN), offline=True)
        assert result["files_scanned"] == 2
        assert result["files_errored"] == 1
        assert [u["path"] for u in result["unscanned"]] == [".github/workflows/broken.yml"]
        assert result["unscanned"][0]["error"]
        assert result["total_findings"] == 0

    @pytest.mark.parametrize("threshold", ["Critical", "High", "Medium", "Low", "Info"])
    def test_any_gate_fails_when_a_file_was_not_scanned(self, tmp_path, threshold):
        result = scan_repo(_repo(tmp_path, ok=CLEAN, broken=BROKEN), offline=True, fail_on=threshold)
        assert result["fails_threshold"] is True

    def test_no_gate_requested_means_no_gate_failure(self, tmp_path):
        result = scan_repo(_repo(tmp_path, ok=CLEAN, broken=BROKEN), offline=True)
        assert result["fails_threshold"] is False
        assert result["files_errored"] == 1  # still reported

    def test_clean_repo_is_unaffected(self, tmp_path):
        result = scan_repo(_repo(tmp_path, ok=CLEAN), offline=True, fail_on="Low")
        assert result["files_errored"] == 0
        assert result["unscanned"] == []
        assert result["fails_threshold"] is False


class TestCli:
    def test_gate_exits_non_zero_and_says_why(self, tmp_path):
        repo = _repo(tmp_path, ok=CLEAN, broken=BROKEN)
        proc = _cli("scan-repo", str(repo), "--offline", "--no-scanners", "--fail-on", "High")
        assert proc.returncode == 1
        assert "could not be scanned" in proc.stdout
        assert "FAIL" in proc.stdout
        assert "PASS" not in proc.stdout
        # "No findings." alone would be read as a clean result.
        assert "No findings in the files that could be scanned" in proc.stdout

    def test_without_a_gate_it_still_warns(self, tmp_path):
        repo = _repo(tmp_path, ok=CLEAN, broken=BROKEN)
        proc = _cli("scan-repo", str(repo), "--offline", "--no-scanners")
        assert proc.returncode == 0
        assert "1 pipeline file could not be scanned" in proc.stdout

    def test_clean_repo_still_passes(self, tmp_path):
        repo = _repo(tmp_path, ok=CLEAN)
        proc = _cli("scan-repo", str(repo), "--offline", "--no-scanners", "--fail-on", "High")
        assert proc.returncode == 0
        assert "PASS" in proc.stdout
        assert "could not be scanned" not in proc.stdout


class TestGitHubAppFailsClosed:
    def _app_result(self, tmp_path, **files):
        from ciguard.app.clone_executor import _to_app_result
        return _to_app_result(scan_repo(_repo(tmp_path, **files), offline=True, include_findings=True))

    def test_result_carries_unscanned_files(self, tmp_path):
        result = self._app_result(tmp_path, ok=CLEAN, broken=BROKEN)
        assert [u["path"] for u in result["unscanned"]] == [".github/workflows/broken.yml"]
        assert "1 file(s) could not be scanned" in result["summary"]
        assert "Scanned 1 of 2" in result["summary"]

    def test_check_run_concludes_failure_not_success(self, tmp_path, monkeypatch):
        import asyncio

        from ciguard.app import checks, scan_runner

        result = self._app_result(tmp_path, ok=CLEAN, broken=BROKEN)
        assert result["findings"] == []                       # nothing found in what was read
        assert checks.conclusion_for_findings([]) == "success"  # the old outcome

        completed = {}
        monkeypatch.setattr(checks, "complete_check_run", lambda **kw: completed.update(kw))
        monkeypatch.setattr(checks, "post_or_update_pr_comment", lambda **kw: None)

        class _Job:
            installation_id = 1
            pr_number = None

        asyncio.run(scan_runner._finalize_success(
            job=_Job(), owner="o", repo="r", check_run_id=7, result=result,
        ))
        assert completed["conclusion"] == "failure"
        assert "could not be scanned" in completed["summary"]

    def test_clean_repo_still_concludes_success(self, tmp_path, monkeypatch):
        import asyncio

        from ciguard.app import checks, scan_runner

        result = self._app_result(tmp_path, ok=CLEAN)
        completed = {}
        monkeypatch.setattr(checks, "complete_check_run", lambda **kw: completed.update(kw))

        class _Job:
            installation_id = 1
            pr_number = None

        asyncio.run(scan_runner._finalize_success(
            job=_Job(), owner="o", repo="r", check_run_id=7, result=result,
        ))
        assert completed["conclusion"] == "success"

    def test_pr_comment_lists_the_files_and_sanitises_them(self, tmp_path):
        from ciguard.app import checks

        body = checks.render_pr_comment_body({
            "risk_score": "—", "grade": "—", "findings": [],
            "unscanned": [{
                "path": ".github/workflows/x`](https://evil.example)<script>.yml",
                "platform": "github-actions",
                "error": "bad\n\n# heading injected\n@someone",
            }],
        })
        assert "1 pipeline file could not be scanned" in body
        assert "No findings in the files that could be scanned" in body
        assert "_No findings._" not in body
        assert "\n# heading injected" not in body
        assert "<script>" not in body
