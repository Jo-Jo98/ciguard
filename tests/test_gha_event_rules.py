"""
Tests for the GitHub Actions event-model rules and the severity ceiling.

    GHA-PIPE-003  Script injection via attacker-controlled context
    GHA-PIPE-004  Untrusted code checkout in a privileged workflow
    GHA-PIPE-005  `workflow_run` trigger

Each rule has a positive case, the safe form of the same workflow, and
the near-misses that must stay silent. Workflows are built inline so
the intent of every case is readable next to its assertion.
"""
from __future__ import annotations

import yaml

from ciguard.analyzer.engine import AnalysisEngine
from ciguard.analyzer.gha_rules import (
    rule_gha_pipe_003,
    rule_gha_pipe_004,
    rule_gha_pipe_005,
)
from ciguard.models.pipeline import Severity
from ciguard.parser.github_actions import GitHubActionsParser

SHA = "11bd71901bbe5b1630ceea73d27597364c9af683"


def _wf(text: str):
    return GitHubActionsParser().parse(yaml.safe_load(text))


def _report(text: str):
    return AnalysisEngine(enable_sca=False).analyse(_wf(text), pipeline_name="t.yml")


# ---------------------------------------------------------------------------
# GHA-PIPE-003: script injection
# ---------------------------------------------------------------------------

class TestScriptInjection:
    def test_issue_title_in_run_is_critical(self):
        wf = _wf("""
on:
  issues:
    types: [opened]
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - run: echo "New issue ${{ github.event.issue.title }}"
""")
        findings = rule_gha_pipe_003(wf)
        assert len(findings) == 1
        f = findings[0]
        assert f.rule_id == "GHA-PIPE-003"
        assert f.severity == Severity.CRITICAL
        assert f.location == "jobs.greet.steps[0].run"
        assert "github.event.issue.title" in f.evidence

    def test_one_finding_per_distinct_context(self):
        wf = _wf("""
on: issue_comment
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "${{ github.event.comment.body }}"
          echo "${{ github.event.comment.body }}"
          echo "${{ github.event.issue.title }}"
""")
        evidence = sorted(f.evidence for f in rule_gha_pipe_003(wf))
        assert len(evidence) == 2
        assert "comment.body" in evidence[0]
        assert "issue.title" in evidence[1]

    def test_env_indirection_is_safe(self):
        wf = _wf("""
on: issues
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - env:
          TITLE: ${{ github.event.issue.title }}
        run: echo "New issue $TITLE"
""")
        assert rule_gha_pipe_003(wf) == []

    def test_trusted_contexts_are_silent(self):
        wf = _wf("""
on: issues
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "${{ github.sha }} ${{ github.repository }} ${{ runner.os }}"
          echo "${{ github.event.issue.number }} ${{ secrets.TOKEN }}"
""")
        assert rule_gha_pipe_003(wf) == []

    def test_fork_pull_request_trigger_is_high_not_critical(self):
        # `pull_request` from a fork runs read-only without secrets, so the
        # same pattern is code execution on the runner, not credential theft.
        wf = _wf("""
on: pull_request
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
""")
        findings = rule_gha_pipe_003(wf)
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH

    def test_head_ref_is_untrusted(self):
        wf = _wf("""
on: pull_request_target
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: git checkout ${{ github.head_ref }}
""")
        findings = rule_gha_pipe_003(wf)
        assert len(findings) == 1
        assert findings[0].severity == Severity.CRITICAL

    def test_index_syntax_is_normalised(self):
        wf = _wf("""
on: issues
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event['issue']['body'] }}"
""")
        findings = rule_gha_pipe_003(wf)
        assert len(findings) == 1
        assert "github.event.issue.body" in findings[0].evidence

    def test_github_script_input_is_a_sink(self):
        wf = _wf(f"""
on: issue_comment
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/github-script@{SHA}
        with:
          script: |
            console.log("${{{{ github.event.comment.body }}}}")
""")
        findings = rule_gha_pipe_003(wf)
        assert len(findings) == 1
        assert findings[0].location == "jobs.j.steps[0].with.script"

    def test_other_action_inputs_are_not_sinks(self):
        # Passing untrusted text as an action *input* is only dangerous if
        # the action itself mishandles it; that is not knowable statically.
        wf = _wf(f"""
on: issues
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: some/labeler@{SHA}
        with:
          title: ${{{{ github.event.issue.title }}}}
""")
        assert rule_gha_pipe_003(wf) == []


# ---------------------------------------------------------------------------
# GHA-PIPE-004: untrusted checkout in a privileged workflow
# ---------------------------------------------------------------------------

class TestUntrustedCheckout:
    def test_pr_head_sha_checkout_in_pull_request_target(self):
        wf = _wf(f"""
on: pull_request_target
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
          persist-credentials: false
      - run: npm ci && npm test
""")
        findings = rule_gha_pipe_004(wf)
        assert len(findings) == 1
        f = findings[0]
        assert f.rule_id == "GHA-PIPE-004"
        assert f.severity == Severity.CRITICAL
        assert f.location == "jobs.build.steps[0]"

    def test_refs_pull_merge_form(self):
        wf = _wf(f"""
on: pull_request_target
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}
        with:
          ref: refs/pull/${{{{ github.event.pull_request.number }}}}/merge
""")
        assert len(rule_gha_pipe_004(wf)) == 1

    def test_fork_repository_input(self):
        wf = _wf(f"""
on: pull_request_target
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}
        with:
          repository: ${{{{ github.event.pull_request.head.repo.full_name }}}}
""")
        assert len(rule_gha_pipe_004(wf)) == 1

    def test_gh_pr_checkout_in_run(self):
        wf = _wf("""
on: pull_request_target
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: gh pr checkout ${{ github.event.pull_request.number }}
""")
        assert len(rule_gha_pipe_004(wf)) == 1

    def test_workflow_run_head_sha(self):
        wf = _wf(f"""
on:
  workflow_run:
    workflows: [ci]
    types: [completed]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}
        with:
          ref: ${{{{ github.event.workflow_run.head_sha }}}}
""")
        assert len(rule_gha_pipe_004(wf)) == 1

    def test_default_checkout_in_pull_request_target_is_silent(self):
        # Default checkout takes the base branch: trusted code.
        wf = _wf(f"""
on: pull_request_target
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}
""")
        assert rule_gha_pipe_004(wf) == []

    def test_pr_head_checkout_in_plain_pull_request_is_silent(self):
        # Same `with.ref`, unprivileged trigger: not this rule's business.
        wf = _wf(f"""
on: pull_request
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
""")
        assert rule_gha_pipe_004(wf) == []


# ---------------------------------------------------------------------------
# GHA-PIPE-005: workflow_run trigger
# ---------------------------------------------------------------------------

class TestWorkflowRun:
    def test_fires_once_and_reports_artifact_download(self):
        wf = _wf(f"""
on:
  workflow_run:
    workflows: [ci]
    types: [completed]
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@{SHA}
      - run: ls
""")
        findings = rule_gha_pipe_005(wf)
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == Severity.HIGH
        assert f.location == "on.workflow_run"
        assert "jobs.publish.steps[0]" in f.evidence

    def test_gh_run_download_counts_as_artifact_download(self):
        wf = _wf("""
on:
  workflow_run:
    workflows: [ci]
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - run: gh run download ${{ github.event.workflow_run.id }}
""")
        findings = rule_gha_pipe_005(wf)
        assert len(findings) == 1
        assert "artifact download" in findings[0].evidence

    def test_without_artifact_download(self):
        wf = _wf("""
on:
  workflow_run:
    workflows: [ci]
jobs:
  notify:
    runs-on: ubuntu-latest
    steps:
      - run: echo done
""")
        findings = rule_gha_pipe_005(wf)
        assert len(findings) == 1
        assert "No artifact download" in findings[0].description

    def test_silent_without_the_trigger(self):
        wf = _wf(f"""
on: push
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@{SHA}
""")
        assert rule_gha_pipe_005(wf) == []


# ---------------------------------------------------------------------------
# Severity ceiling on the grade
# ---------------------------------------------------------------------------

_CLEAN = f"""
on: pull_request
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA}
        with:
          persist-credentials: false
      - run: make test
"""

_ONE_CRITICAL = """
on: issues
permissions:
  contents: read
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.issue.title }}"
"""

_THREE_CRITICALS = """
on: issues
permissions:
  contents: read
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.issue.title }}"
      - run: echo "${{ github.event.issue.body }}"
      - run: echo "${{ github.head_ref }}"
"""


class TestSeverityCeiling:
    def test_clean_workflow_is_uncapped_a(self):
        score = _report(_CLEAN).risk_score
        assert score.grade == "A"
        assert score.overall == 100.0
        assert score.cap_reason is None
        assert score.uncapped_overall is None

    def test_one_critical_cannot_exceed_d(self):
        # The regression this guards: a single injectable step used to
        # cost 6 weighted points and grade A.
        score = _report(_ONE_CRITICAL).risk_score
        assert score.uncapped_overall is not None and score.uncapped_overall >= 90
        assert score.overall == 69.0
        assert score.grade == "D"
        assert "1 Critical finding" in score.cap_reason

    def test_three_criticals_is_an_f(self):
        score = _report(_THREE_CRITICALS).risk_score
        assert score.overall == 59.0
        assert score.grade == "F"
        assert "3 Critical findings" in score.cap_reason

    def test_ceiling_never_raises_a_low_score(self):
        from ciguard.parser.gitlab_parser import GitLabCIParser
        from pathlib import Path
        bad = Path(__file__).parent / "fixtures" / "bad_pipeline.yml"
        report = AnalysisEngine(enable_sca=False).analyse(
            GitLabCIParser().parse_file(bad), pipeline_name="bad_pipeline.yml"
        )
        score = report.risk_score
        if score.uncapped_overall is not None:
            assert score.overall <= score.uncapped_overall

    def test_cap_fields_are_serialised(self):
        dumped = _report(_ONE_CRITICAL).risk_score.model_dump()
        assert dumped["cap_reason"]
        assert dumped["uncapped_overall"] >= 90
