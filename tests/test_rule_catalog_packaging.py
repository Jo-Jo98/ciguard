"""
The rule catalog must work from an installed wheel.

Up to v0.11.2 the catalog was harvested from `tests/fixtures/`, which is
not packaged, so a `pip install ciguard` had an empty catalog and the MCP
`list_rules` / `explain_rule` tools returned nothing. The catalog is now
generated into `src/ciguard/rule_catalog.json` and shipped as package data.
"""
from __future__ import annotations

from pathlib import Path

import ciguard.rule_catalog as rc


def test_packaged_catalog_matches_a_fresh_harvest():
    # Fails when a rule or bad fixture changed without regenerating.
    # Fix: python scripts/build_rule_catalog.py
    fresh = rc.catalog_to_json(rc._build_catalog(rc._FIXTURES_DIR))
    packaged = rc._PACKAGED_CATALOG.read_text(encoding="utf-8")
    assert fresh == packaged, "run: python scripts/build_rule_catalog.py"


def test_catalog_loads_without_the_test_fixtures(monkeypatch, tmp_path):
    # Simulates an installed wheel: no tests/fixtures directory anywhere.
    monkeypatch.delenv("CIGUARD_RULE_FIXTURES_DIR", raising=False)
    monkeypatch.setattr(rc, "_FIXTURES_DIR", tmp_path / "does-not-exist")
    rc.reset_catalog()
    try:
        catalog = rc.get_catalog()
        assert len(catalog) >= 35
        assert catalog["GHA-PIPE-003"].severity == "Critical"
        assert catalog["GHA-PIPE-003"].platforms == ["github-actions"]
        assert catalog["PIPE-001"].compliance["iso_27001"]
    finally:
        rc.reset_catalog()


def test_new_gha_rules_are_in_the_catalog():
    packaged = rc.load_packaged_catalog()
    assert {"GHA-PIPE-003", "GHA-PIPE-004", "GHA-PIPE-005", "GHA-IAM-005"} <= set(packaged)


def test_unreadable_packaged_file_falls_back_to_harvest(tmp_path):
    bad = tmp_path / "rule_catalog.json"
    bad.write_text("{not json", encoding="utf-8")
    assert rc.load_packaged_catalog(bad) is None
    assert rc.load_packaged_catalog(tmp_path / "missing.json") is None


def test_catalog_file_is_declared_as_package_data():
    pyproject = (Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8")
    assert '"rule_catalog.json"' in pyproject
