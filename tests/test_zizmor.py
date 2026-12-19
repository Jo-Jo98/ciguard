"""
Tests for the zizmor integration (`ciguard.scanners.zizmor`).

Most tests run against recorded zizmor output in
`tests/fixtures/zizmor/`, so they need no zizmor binary. One live test at
the bottom runs the real binary and is skipped when it is not on PATH.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from ciguard.analyzer.engine import AnalysisEngine
from ciguard.models.pipeline import Category, ComplianceMapping, Finding, Severity
from ciguard.parser.github_actions import GitHubActionsParser
from ciguard.scanners import zizmor

FIXTURES = Path(__file__).parent / "fixtures" / "zizmor"
WORKFLOW = FIXTURES / "workflow.yml"
RECORDED = (FIXTURES / "sample_output.json").read_text(encoding="utf-8")
SOURCE = WORKFLOW.read_text(encoding="utf-8")


def _native(rule_id: str, location: str) -> Finding:
    return Finding(
        id=f"{rule_id}-001", rule_id=rule_id, name="n", description="d",
        severity=Severity.HIGH, category=Category.PIPELINE_INTEGRITY,
        location=location, evidence="e", remediation="r",
        compliance=ComplianceMapping(),
    )


def _by_ident(findings):
    return {f.rule_id[len(zizmor.RULE_PREFIX):]: f for f in findings}


# ---------------------------------------------------------------------------
# Parsing recorded output
# ---------------------------------------------------------------------------

class TestParseOutput:
    def setup_method(self):
        self.findings = zizmor.parse_output(RECORDED, SOURCE)
        self.by_ident = _by_ident(self.findings)

    def test_every_recorded_audit_becomes_a_finding(self):
        assert set(self.by_ident) == {
            "artipacked", "bot-conditions", "dangerous-triggers", "github-env",
            "overprovisioned-secrets", "template-injection", "unpinned-uses",
            "unsound-contains",
        }

    def test_findings_are_attributed_to_zizmor(self):
        assert all(f.source == "zizmor" for f in self.findings)
        assert all(f.rule_id.startswith("ZIZMOR-") for f in self.findings)

    def test_severity_is_mapped_and_never_critical(self):
        assert self.by_ident["github-env"].severity == Severity.HIGH
        assert self.by_ident["artipacked"].severity == Severity.MEDIUM
        # Critical is reserved for ciguard's own exploitable-as-written rules.
        assert all(f.severity != Severity.CRITICAL for f in self.findings)

    def test_structural_route_becomes_a_ciguard_location(self):
        assert self.by_ident["github-env"].location == "jobs.publish.steps[3].run"
        assert self.by_ident["bot-conditions"].location == "jobs.publish.if"
        assert self.by_ident["dangerous-triggers"].location == "on.workflow_run"

    def test_line_only_finding_is_placed_from_the_source(self):
        # zizmor reports this audit with a row but an empty route.
        assert self.by_ident["overprovisioned-secrets"].location == "jobs.publish.steps[4]"

    def test_line_only_finding_without_source_stays_top_level(self):
        by_ident = _by_ident(zizmor.parse_output(RECORDED))
        assert by_ident["overprovisioned-secrets"].location == "<top-level>"

    def test_categories_and_compliance_are_filled(self):
        assert self.by_ident["artipacked"].category == Category.IDENTITY_ACCESS
        assert self.by_ident["unpinned-uses"].category == Category.SUPPLY_CHAIN
        assert self.by_ident["github-env"].category == Category.PIPELINE_INTEGRITY
        for f in self.findings:
            assert f.compliance.iso_27001 and f.compliance.soc2 and f.compliance.nist

    def test_evidence_has_no_line_numbers_so_fingerprints_survive_reflow(self):
        # Same findings, every reported row moved down seven lines.
        data = json.loads(RECORDED)
        for record in data:
            for loc in record["locations"]:
                loc["concrete"]["location"]["start_point"]["row"] += 7
        moved = zizmor.parse_output(json.dumps(data))
        original = zizmor.parse_output(RECORDED)
        assert [f.fingerprint for f in moved] == [f.fingerprint for f in original]

    def test_remediation_links_to_zizmor_docs(self):
        assert "docs.zizmor.sh" in self.by_ident["github-env"].remediation

    def test_ids_are_unique(self):
        ids = [f.id for f in self.findings]
        assert len(ids) == len(set(ids))


class TestParseOutputIsDefensive:
    @pytest.mark.parametrize("raw", ["", "not json", "{}", "null", "42", '"x"'])
    def test_unusable_output_yields_nothing(self, raw):
        assert zizmor.parse_output(raw) == []

    def test_malformed_records_are_skipped_not_fatal(self):
        good = json.loads(RECORDED)[0]
        raw = json.dumps([None, 7, {}, {"ident": ""}, {"ident": "x", "locations": "nope"}, good])
        findings = zizmor.parse_output(raw)
        # `{"ident": "x", ...}` is placeable (top-level); the good record too.
        assert {f.rule_id for f in findings} == {"ZIZMOR-x", f"ZIZMOR-{good['ident']}"}

    def test_upstream_ignored_findings_are_dropped(self):
        record = dict(json.loads(RECORDED)[0], ignored=True)
        assert zizmor.parse_output(json.dumps([record])) == []

    def test_secret_bearing_audits_never_copy_the_snippet(self):
        record = {
            "ident": "hardcoded-container-credentials",
            "desc": "hardcoded credential in container",
            "determinations": {"severity": "High", "confidence": "High"},
            "locations": [{
                "symbolic": {"kind": "Primary", "annotation": "container registry password",
                             "route": {"route": [{"Key": "jobs"}, {"Key": "b"}]}},
                "concrete": {"location": {"start_point": {"row": 3, "column": 0}},
                             "feature": "password: hunter2-super-secret"},
            }],
        }
        finding = zizmor.parse_output(json.dumps([record]))[0]
        assert "hunter2" not in finding.evidence
        assert "hunter2" not in finding.description
        assert finding.evidence == "container registry password"


# ---------------------------------------------------------------------------
# De-duplication against native findings
# ---------------------------------------------------------------------------

class TestDropDuplicates:
    def setup_method(self):
        self.external = zizmor.parse_output(RECORDED, SOURCE)

    def _kept(self, native):
        return set(_by_ident(zizmor.drop_duplicates(native, self.external)))

    def test_nothing_dropped_without_native_findings(self):
        assert len(zizmor.drop_duplicates([], self.external)) == len(self.external)

    def test_step_scoped_audit_dropped_only_on_the_same_step(self):
        same_step = [_native("GHA-PIPE-003", "jobs.publish.steps[3].run")]
        other_step = [_native("GHA-PIPE-003", "jobs.publish.steps[0].run")]
        other_job = [_native("GHA-PIPE-003", "jobs.build.steps[3].run")]
        assert "template-injection" not in self._kept(same_step)
        assert "template-injection" in self._kept(other_step)
        assert "template-injection" in self._kept(other_job)

    def test_workflow_scoped_audit_dropped_when_native_rule_fired_anywhere(self):
        assert "dangerous-triggers" not in self._kept([_native("GHA-PIPE-005", "on.workflow_run")])
        assert "dangerous-triggers" in self._kept([_native("GHA-SC-002", "jobs.publish.steps[2].uses")])

    def test_unpinned_uses_dedupes_against_sc_002_on_that_step(self):
        assert "unpinned-uses" not in self._kept([_native("GHA-SC-002", "jobs.publish.steps[2].uses")])

    def test_audits_without_a_native_equivalent_always_survive(self):
        native = [
            _native("GHA-PIPE-003", "jobs.publish.steps[3].run"),
            _native("GHA-PIPE-005", "on.workflow_run"),
            _native("GHA-SC-002", "jobs.publish.steps[2].uses"),
        ]
        assert self._kept(native) == {
            "artipacked", "bot-conditions", "github-env",
            "overprovisioned-secrets", "unsound-contains",
        }


# ---------------------------------------------------------------------------
# Running the binary (mocked)
# ---------------------------------------------------------------------------

class _Proc:
    def __init__(self, stdout=b"", stderr=b"", returncode=0):
        self.stdout, self.stderr, self.returncode = stdout, stderr, returncode


class TestScan:
    def test_not_installed_is_a_quiet_no_op(self, monkeypatch):
        monkeypatch.delenv("CIGUARD_NO_SCANNERS", raising=False)
        monkeypatch.setattr(zizmor, "find_binary", lambda: None)
        result = zizmor.scan(WORKFLOW)
        assert result.ran is False and result.findings == []
        assert "not installed" in result.note

    def test_no_scanners_switch_prevents_any_process(self, monkeypatch):
        monkeypatch.setenv("CIGUARD_NO_SCANNERS", "1")
        monkeypatch.setattr(zizmor, "find_binary", lambda: "/usr/bin/zizmor")

        def boom(*a, **k):
            raise AssertionError("zizmor must not be started")
        monkeypatch.setattr(subprocess, "run", boom)
        result = zizmor.scan(WORKFLOW)
        assert result.ran is False and "disabled" in result.note

    def _capture(self, monkeypatch, *, env=None):
        monkeypatch.delenv("CIGUARD_NO_SCANNERS", raising=False)
        monkeypatch.delenv("CIGUARD_ZIZMOR_ONLINE", raising=False)
        for key, value in (env or {}).items():
            monkeypatch.setenv(key, value)
        monkeypatch.setattr(zizmor, "find_binary", lambda: "/opt/zizmor")
        monkeypatch.setattr(zizmor, "binary_version", lambda binary: "9.9.9")
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append((cmd, kwargs))
            return _Proc(stdout=RECORDED.encode())
        monkeypatch.setattr(subprocess, "run", fake_run)
        return calls

    def test_runs_offline_without_tokens_by_default(self, monkeypatch):
        calls = self._capture(monkeypatch, env={"GH_TOKEN": "ghp_x", "GITHUB_TOKEN": "ghs_y"})
        result = zizmor.scan(WORKFLOW)
        cmd, kwargs = calls[0]
        assert result.ran and result.version == "9.9.9"
        assert len(result.findings) == 8
        assert cmd[0] == "/opt/zizmor" and cmd[-1] == str(WORKFLOW)
        assert "--offline" in cmd and "--no-config" in cmd and "--no-exit-codes" in cmd
        assert cmd[cmd.index("--format") + 1] == "json-v1"
        assert "GH_TOKEN" not in kwargs["env"] and "GITHUB_TOKEN" not in kwargs["env"]
        assert kwargs.get("shell") in (None, False)
        assert kwargs["timeout"] > 0

    def test_online_needs_explicit_opt_in(self, monkeypatch):
        calls = self._capture(monkeypatch, env={"CIGUARD_ZIZMOR_ONLINE": "1", "GH_TOKEN": "ghp_x"})
        zizmor.scan(WORKFLOW)
        cmd, kwargs = calls[0]
        assert "--offline" not in cmd
        assert kwargs["env"].get("GH_TOKEN") == "ghp_x"

    def test_ciguard_offline_overrides_the_online_opt_in(self, monkeypatch):
        calls = self._capture(monkeypatch, env={"CIGUARD_ZIZMOR_ONLINE": "1", "GH_TOKEN": "ghp_x"})
        zizmor.scan(WORKFLOW, offline=True)
        cmd, kwargs = calls[0]
        assert "--offline" in cmd and "GH_TOKEN" not in kwargs["env"]

    def test_timeout_is_swallowed(self, monkeypatch):
        monkeypatch.delenv("CIGUARD_NO_SCANNERS", raising=False)
        monkeypatch.setattr(zizmor, "find_binary", lambda: "/opt/zizmor")

        def slow(cmd, **kwargs):
            raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout", 1))
        monkeypatch.setattr(subprocess, "run", slow)
        result = zizmor.scan(WORKFLOW)
        assert result.ran is False and "timed out" in result.note

    def test_nonzero_exit_is_reported_not_raised(self, monkeypatch):
        monkeypatch.delenv("CIGUARD_NO_SCANNERS", raising=False)
        monkeypatch.setattr(zizmor, "find_binary", lambda: "/opt/zizmor")
        monkeypatch.setattr(
            subprocess, "run",
            lambda cmd, **k: _Proc(stderr=b"error: unknown flag\n", returncode=2),
        )
        result = zizmor.scan(WORKFLOW)
        assert result.ran is False and "unknown flag" in result.note


# ---------------------------------------------------------------------------
# Engine integration
# ---------------------------------------------------------------------------

class TestEngineIntegration:
    def _report(self, monkeypatch, *, result=None, **engine_kwargs):
        calls = []

        def fake_scan(path, *, offline=False):
            calls.append((path, offline))
            return result or zizmor.ZizmorResult(
                ran=True, version="1.33.1",
                findings=zizmor.parse_output(RECORDED, SOURCE),
            )
        monkeypatch.setattr(zizmor, "scan", fake_scan)
        wf = GitHubActionsParser().parse_file(WORKFLOW)
        engine = AnalysisEngine(enable_sca=False, **engine_kwargs)
        return engine, wf, calls

    def test_zizmor_findings_join_the_report_and_the_grade(self, monkeypatch):
        engine, wf, calls = self._report(monkeypatch)
        native_only = AnalysisEngine(enable_sca=False, external_engines=False).analyse(
            wf, pipeline_name="workflow.yml", source_path=WORKFLOW,
        )
        report = engine.analyse(wf, pipeline_name="workflow.yml", source_path=WORKFLOW)

        assert calls == [(WORKFLOW, False)]
        assert any(e.startswith("zizmor 1.33.1") for e in report.engines)
        assert report.coverage_notes == []

        sources = {f.source for f in report.findings}
        assert sources == {"ciguard", "zizmor"}
        added = {f.rule_id for f in report.findings} - {f.rule_id for f in native_only.findings}
        assert added == {
            "ZIZMOR-artipacked", "ZIZMOR-bot-conditions", "ZIZMOR-github-env",
            "ZIZMOR-overprovisioned-secrets", "ZIZMOR-unsound-contains",
        }
        # Summary and score were recomputed over the merged list.
        assert report.summary["total"] == len(report.findings)
        assert report.risk_score.overall <= native_only.risk_score.overall

    def test_native_duplicates_are_not_reported_twice(self, monkeypatch):
        engine, wf, _ = self._report(monkeypatch)
        report = engine.analyse(wf, pipeline_name="workflow.yml", source_path=WORKFLOW)
        ids = {f.rule_id for f in report.findings}
        assert "GHA-PIPE-003" in ids and "ZIZMOR-template-injection" not in ids
        assert "GHA-PIPE-005" in ids and "ZIZMOR-dangerous-triggers" not in ids
        assert "GHA-SC-002" in ids and "ZIZMOR-unpinned-uses" not in ids

    def test_missing_zizmor_is_stated_as_a_coverage_gap(self, monkeypatch):
        engine, wf, _ = self._report(
            monkeypatch, result=zizmor.ZizmorResult(note="zizmor not installed"),
        )
        report = engine.analyse(wf, pipeline_name="workflow.yml", source_path=WORKFLOW)
        assert [e.split()[0] for e in report.engines] == ["ciguard"]
        assert len(report.coverage_notes) == 1
        assert "zizmor not installed" in report.coverage_notes[0]
        assert all(f.source == "ciguard" for f in report.findings)

    def test_external_engines_off_never_calls_zizmor(self, monkeypatch):
        engine, wf, calls = self._report(monkeypatch, external_engines=False)
        report = engine.analyse(wf, pipeline_name="workflow.yml", source_path=WORKFLOW)
        assert calls == []
        assert "turned off" in report.coverage_notes[0]

    def test_no_source_path_never_calls_zizmor(self, monkeypatch):
        engine, wf, calls = self._report(monkeypatch)
        report = engine.analyse(wf, pipeline_name="workflow.yml")
        assert calls == []
        assert len(report.coverage_notes) == 1

    def test_offline_flag_reaches_zizmor(self, monkeypatch):
        engine, wf, calls = self._report(monkeypatch, sca_offline=True)
        engine.analyse(wf, pipeline_name="workflow.yml", source_path=WORKFLOW)
        assert calls == [(WORKFLOW, True)]

    def test_gitlab_and_jenkins_scans_never_call_zizmor(self, monkeypatch):
        calls = []
        monkeypatch.setattr(zizmor, "scan", lambda *a, **k: calls.append(a))
        from ciguard.parser.gitlab_parser import GitLabCIParser
        path = Path(__file__).parent / "fixtures" / "good_pipeline.yml"
        report = AnalysisEngine(enable_sca=False).analyse(
            GitLabCIParser().parse_file(path), pipeline_name=path.name, source_path=path,
        )
        assert calls == []
        assert report.coverage_notes == []
        assert [e.split()[0] for e in report.engines] == ["ciguard"]

    def test_github_app_scans_with_native_rules_only(self):
        # The App scans repositories it does not control; it must not start
        # an extra analyser binary over them without a threat-model review.
        import inspect
        from ciguard.app import clone_executor
        assert "external_engines=False" in inspect.getsource(clone_executor)


# ---------------------------------------------------------------------------
# Live: the real binary, when present
# ---------------------------------------------------------------------------

@pytest.mark.skipif(shutil.which("zizmor") is None, reason="zizmor not on PATH")
class TestLive:
    def test_real_zizmor_round_trip(self, monkeypatch):
        monkeypatch.delenv("CIGUARD_NO_SCANNERS", raising=False)
        monkeypatch.delenv("CIGUARD_ZIZMOR_ONLINE", raising=False)
        result = zizmor.scan(WORKFLOW)
        assert result.ran, result.note
        assert result.version
        idents = set(_by_ident(result.findings))
        # Stable, long-standing audits; newer zizmor versions may add more.
        assert {"template-injection", "dangerous-triggers", "unpinned-uses"} <= idents
