"""
Compliance references must be for the current editions and consistent.

    ISO/IEC 27001:2022 Annex A   (A.5.1 to A.8.34)
    NIST CSF 2.0                 (PR.PS-01 style, two-digit numbers)

Up to v0.11.2 the tool cited ISO/IEC 27001:2013 Annex A (A.9.4.3 style)
and NIST CSF 1.1 (PR.AC-4 style). These tests stop either from coming
back, in the mapping table, in the rule sources or in what a scan emits.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from ciguard import compliance
from ciguard.analyzer.engine import AnalysisEngine
from ciguard.models.pipeline import Report, RiskScore
from ciguard.parser.github_actions import GitHubActionsParser
from ciguard.parser.gitlab_parser import GitLabCIParser
from ciguard.parser.jenkinsfile import JenkinsfileParser

SRC = Path(__file__).parent.parent / "src" / "ciguard"
FIXTURES = Path(__file__).parent / "fixtures"

# ISO/IEC 27001:2013 Annex A used three-level numbers (A.9.4.3).
ISO_2013_STYLE = re.compile(r"""["']A\.\d+\.\d+\.\d+["']""")
# NIST CSF 1.1 used single-digit, unpadded numbers (PR.AC-4, PR.IP-12).
NIST_11_STYLE = re.compile(r"""["'](?:ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{1,2}["']""")
NIST_20_STYLE = re.compile(r"^(?:GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}$")


# ---------------------------------------------------------------------------
# The identifier sets themselves
# ---------------------------------------------------------------------------

class TestEditionCatalogues:
    def test_iso_27001_2022_annex_a_has_93_controls(self):
        ids = compliance.ISO_27001_2022_ANNEX_A
        assert len(ids) == 93
        by_clause = {c: sum(1 for i in ids if i.startswith(f"A.{c}.")) for c in (5, 6, 7, 8)}
        assert by_clause == {5: 37, 6: 8, 7: 14, 8: 34}

    def test_nist_csf_2_0_has_106_subcategories(self):
        ids = compliance.NIST_CSF_2_0
        assert len(ids) == 106
        assert all(NIST_20_STYLE.match(i) for i in ids)
        functions = {i[:2] for i in ids}
        assert functions == {"GV", "ID", "PR", "DE", "RS", "RC"}

    @pytest.mark.parametrize("withdrawn", [
        "PR.AC-04", "PR.IP-01", "PR.PT-03", "ID.SC-03", "PR.DS-05", "DE.CM-04",
    ])
    def test_withdrawn_csf_1_1_items_are_not_valid(self, withdrawn):
        # Moved or folded into other subcategories in CSF 2.0.
        assert not compliance.is_current_nist(withdrawn)

    @pytest.mark.parametrize("old", ["A.9.4.3", "A.14.2.5", "A.12.5.1", "A.6.2.2", "9.4.3", "8.19"])
    def test_2013_and_unprefixed_iso_ids_are_not_valid(self, old):
        assert not compliance.is_current_iso(old)

    def test_editions_name_the_edition(self):
        assert "2022" in compliance.EDITIONS["iso_27001"]
        assert "2.0" in compliance.EDITIONS["nist"]
        assert set(compliance.EDITIONS) == {"iso_27001", "soc2", "nist"}


# ---------------------------------------------------------------------------
# The weakness table
# ---------------------------------------------------------------------------

class TestWeaknessTable:
    def test_table_is_populated(self):
        assert len(compliance.WEAKNESSES) >= 18

    def test_every_weakness_is_exported_by_name(self):
        # `__all__` is a literal list so static analysers see the constants
        # as exported. This keeps it in step with the table.
        assert set(compliance.WEAKNESSES) <= set(compliance.__all__)
        assert len(compliance.__all__) == len(set(compliance.__all__))
        for name in compliance.__all__:
            assert hasattr(compliance, name), name

    @pytest.mark.parametrize("name", sorted(compliance.WEAKNESSES))
    def test_every_reference_is_a_current_identifier(self, name):
        weakness = compliance.WEAKNESSES[name]
        assert weakness.iso and weakness.nist, f"{name} must cite both frameworks"
        for ident in weakness.iso:
            assert compliance.is_current_iso(ident), f"{name}: {ident} is not ISO 27001:2022 Annex A"
        for ident in weakness.nist:
            assert compliance.is_current_nist(ident), f"{name}: {ident} is not NIST CSF 2.0"
        assert len(set(weakness.iso)) == len(weakness.iso)
        assert len(set(weakness.nist)) == len(weakness.nist)

    @pytest.mark.parametrize("name", sorted(compliance.WEAKNESSES))
    def test_every_choice_is_explained(self, name):
        assert len(compliance.WEAKNESSES[name].why) > 40


# ---------------------------------------------------------------------------
# The rule sources: no literal identifiers, old or new, outside the table
# ---------------------------------------------------------------------------

class TestSources:
    RULE_FILES = [
        SRC / "analyzer" / "rules.py",
        SRC / "analyzer" / "gha_rules.py",
        SRC / "analyzer" / "jenkins_rules.py",
        SRC / "analyzer" / "sca_rules.py",
        SRC / "scanners" / "zizmor.py",
    ]

    def test_no_superseded_identifier_anywhere_in_the_package(self):
        offenders = []
        for path in SRC.rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            for pattern in (ISO_2013_STYLE, NIST_11_STYLE):
                for match in pattern.finditer(text):
                    ident = match.group(0).strip("\"'")
                    if compliance.is_current_nist(ident):
                        continue  # two-digit CSF 2.0 ids also match the 1.1 shape
                    offenders.append(f"{path.relative_to(SRC)}: {ident}")
        assert offenders == []

    @pytest.mark.parametrize("path", RULE_FILES, ids=lambda p: p.name)
    def test_rules_take_iso_and_nist_from_the_table(self, path):
        text = path.read_text(encoding="utf-8")
        assert "compliance as controls" in text
        # A literal list here would bypass the table and drift from it.
        assert not re.search(r"iso_27001=\[", text), "ISO references must come from ciguard.compliance"
        assert not re.search(r"\bnist=\[", text), "NIST references must come from ciguard.compliance"


# ---------------------------------------------------------------------------
# What a scan actually emits
# ---------------------------------------------------------------------------

def _scan(path: Path, kind: str):
    if kind == "gha":
        target = GitHubActionsParser().parse_file(path)
    elif kind == "jenkins":
        target = JenkinsfileParser().parse_file(path)
    else:
        target = GitLabCIParser().parse_file(path)
    return AnalysisEngine(enable_sca=False).analyse(target, pipeline_name=path.name)


BAD_FIXTURES = [
    (FIXTURES / "bad_pipeline.yml", "gitlab"),
    (FIXTURES / "complex_pipeline.yml", "gitlab"),
    (FIXTURES / "github_actions" / "bad_actions.yml", "gha"),
    (FIXTURES / "github_actions" / "no_permissions.yml", "gha"),
    (FIXTURES / "jenkins" / "bad_jenkinsfile.Jenkinsfile", "jenkins"),
    (FIXTURES / "jenkins" / "bad_node_scripted.Jenkinsfile", "jenkins"),
    (FIXTURES / "jenkins" / "shared_library_call.Jenkinsfile", "jenkins"),
]


class TestEmittedFindings:
    @pytest.mark.parametrize("path,kind", BAD_FIXTURES, ids=lambda v: v.name if isinstance(v, Path) else v)
    def test_every_finding_cites_current_identifiers(self, path, kind):
        report = _scan(path, kind)
        assert report.findings
        for finding in report.findings:
            c = finding.compliance
            assert c.iso_27001 and c.nist and c.soc2, f"{finding.rule_id} has an empty framework"
            for ident in c.iso_27001:
                assert compliance.is_current_iso(ident), f"{finding.rule_id}: {ident}"
            for ident in c.nist:
                assert compliance.is_current_nist(ident), f"{finding.rule_id}: {ident}"

    def test_packaged_rule_catalog_cites_current_identifiers(self):
        from ciguard.rule_catalog import load_packaged_catalog
        catalog = load_packaged_catalog()
        assert catalog
        for rule_id, spec in catalog.items():
            for ident in spec.compliance["iso_27001"]:
                assert compliance.is_current_iso(ident), f"{rule_id}: {ident}"
            for ident in spec.compliance["nist"]:
                assert compliance.is_current_nist(ident), f"{rule_id}: {ident}"

    def test_same_weakness_same_controls_on_every_platform(self):
        """A hardcoded secret is the same weakness in GitLab CI, GitHub
        Actions and Jenkins, so it must cite the same controls in all three.
        Before v0.12 Jenkins cited different ones."""
        def refs(path, kind, rule_id):
            for f in _scan(path, kind).findings:
                if f.rule_id == rule_id:
                    return (tuple(f.compliance.iso_27001), tuple(f.compliance.nist))
            raise AssertionError(f"{rule_id} did not fire on {path.name}")

        secret = {
            refs(FIXTURES / "bad_pipeline.yml", "gitlab", "IAM-001"),
            refs(FIXTURES / "github_actions" / "bad_actions.yml", "gha", "GHA-IAM-001"),
            refs(FIXTURES / "jenkins" / "bad_jenkinsfile.Jenkinsfile", "jenkins", "JKN-IAM-001"),
        }
        assert secret == {(compliance.SECRET.iso, compliance.SECRET.nist)}

        unpinned_image = {
            refs(FIXTURES / "bad_pipeline.yml", "gitlab", "PIPE-001"),
            refs(FIXTURES / "github_actions" / "bad_actions.yml", "gha", "GHA-PIPE-001"),
            refs(FIXTURES / "jenkins" / "bad_jenkinsfile.Jenkinsfile", "jenkins", "JKN-PIPE-001"),
        }
        assert unpinned_image == {(compliance.UNPINNED_IMAGE.iso, compliance.UNPINNED_IMAGE.nist)}

    def test_a_finding_cannot_alter_the_table(self):
        # Rules copy the table's tuples into lists, so editing one report's
        # references can never change what the next scan emits.
        report = _scan(FIXTURES / "bad_pipeline.yml", "gitlab")
        secret = next(f for f in report.findings if f.rule_id == "IAM-001")
        secret.compliance.iso_27001.append("tampered")
        secret.compliance.nist.clear()
        assert compliance.SECRET.iso == ("A.5.17", "A.8.24")
        assert compliance.SECRET.nist == ("PR.AA-01", "PR.DS-01")
        again = _scan(FIXTURES / "bad_pipeline.yml", "gitlab")
        fresh = next(f for f in again.findings if f.rule_id == "IAM-001")
        assert fresh.compliance.iso_27001 == ["A.5.17", "A.8.24"]
        assert fresh.compliance.nist == ["PR.AA-01", "PR.DS-01"]

    def test_zizmor_findings_use_the_same_table(self):
        from ciguard.scanners import zizmor
        recorded = (FIXTURES / "zizmor" / "sample_output.json").read_text(encoding="utf-8")
        findings = zizmor.parse_output(recorded)
        assert findings
        for finding in findings:
            for ident in finding.compliance.iso_27001:
                assert compliance.is_current_iso(ident), f"{finding.rule_id}: {ident}"
            for ident in finding.compliance.nist:
                assert compliance.is_current_nist(ident), f"{finding.rule_id}: {ident}"


# ---------------------------------------------------------------------------
# Reports name the edition
# ---------------------------------------------------------------------------

class TestReportsNameTheEdition:
    def setup_method(self):
        self.report = _scan(FIXTURES / "bad_pipeline.yml", "gitlab")

    def test_report_model_carries_editions(self):
        assert self.report.compliance_editions == compliance.EDITIONS
        fresh = Report(pipeline_name="x", risk_score=RiskScore(
            overall=100, pipeline_integrity=100, identity_access=100, runner_security=100,
            artifact_handling=100, deployment_governance=100, supply_chain=100, grade="A"))
        fresh.compliance_editions["iso_27001"] = "changed"
        assert compliance.EDITIONS["iso_27001"] != "changed"  # default is a copy

    def test_json_report_carries_editions(self):
        import json
        from ciguard.reporter.json_report import JSONReporter
        data = json.loads(JSONReporter().render(self.report))
        assert data["compliance_editions"]["iso_27001"] == "ISO/IEC 27001:2022 Annex A"
        assert data["compliance_editions"]["nist"] == "NIST CSF 2.0"

    def test_html_report_labels_the_editions(self):
        from ciguard.reporter.html_report import HTMLReporter
        html = HTMLReporter().render(self.report)
        assert "ISO 27001:2022" in html
        assert "NIST CSF 2.0" in html
        assert "A.5.17" in html  # a current identifier is actually printed

    def test_sarif_tags_use_current_identifiers(self):
        import json
        from ciguard.reporter.sarif_report import SARIFReporter
        sarif = json.loads(SARIFReporter().render(self.report))
        tags = {t for rule in sarif["runs"][0]["tool"]["driver"]["rules"]
                for t in rule.get("properties", {}).get("tags", [])}
        iso = {t.split("/", 1)[1] for t in tags if t.startswith("iso-27001/")}
        nist = {t.split("/", 1)[1] for t in tags if t.startswith("nist/")}
        assert iso and nist
        assert all(compliance.is_current_iso(i) for i in iso)
        assert all(compliance.is_current_nist(i) for i in nist)
