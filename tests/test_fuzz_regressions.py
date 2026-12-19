"""Regressions for crashes found by the weekly Atheris fuzz job.

Each test pins the bug *class* surfaced by a fuzz finding and asserts the
production parser path now handles it gracefully (raises ValueError, never
the original uncaught exception). The original Atheris artifact is kept
under tests/fixtures/fuzz/ for forensic reference.
"""
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures" / "fuzz"


def test_issue_18_pyyaml_recursion_error_handled(tmp_path: Path) -> None:
    """Issue #18 (2026-05-03): pyyaml raised RecursionError on deeply-nested
    YAML, escaping the parsers' yaml.YAMLError handler. Now wrapped as
    ValueError so CLI / MCP / App entry points can surface a clean error."""
    from ciguard.parser.github_actions import GitHubActionsParser
    from ciguard.parser.gitlab_parser import GitLabCIParser

    # Synthetic payload that reliably triggers RecursionError in pyyaml's
    # composer on Python's default recursion limit (1000). The Atheris
    # crashing artifact (recursion-yaml-issue-18.bin) hits the same code
    # path with a ~50-level nest plus repeated tokens; this synthetic form
    # is deterministic across Python versions.
    payload = "[" * 2000 + "1" + "]" * 2000
    yaml_path = tmp_path / "pipeline.yml"
    yaml_path.write_text(payload, encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid YAML"):
        GitHubActionsParser().parse_file(yaml_path)

    with pytest.raises(ValueError, match="Invalid YAML"):
        GitLabCIParser().parse_file(yaml_path)


def test_issue_18_atheris_artifact_preserved() -> None:
    """The original Atheris crashing input is preserved on disk for
    forensic reference even though the regression test above uses a
    synthetic payload (the artifact contains non-UTF-8 bytes that fail
    earlier than the recursion site, so it can't be replayed through
    parse_file directly)."""
    artifact = FIXTURES / "recursion-yaml-issue-18.bin"
    assert artifact.exists(), "Atheris crash artifact must remain under VCS"
    assert artifact.stat().st_size > 0


# ---------------------------------------------------------------------------
# Issue #46 (fuzz run of 2026-06-28, exit code 77)
# ---------------------------------------------------------------------------
#
# The crashing input was never recovered: the run's artifact (30-day
# retention) and its logs had both expired before the issue was triaged.
# The class below was found by reproduction instead. PyYAML's scalar
# constructors convert text without checking it, so an explicitly tagged
# empty number raises a bare IndexError, which is neither a yaml.YAMLError
# nor in the harness's expected set. Every payload here made the old
# harness exit 77, the code the issue reports.

ISSUE_46_PAYLOADS = [
    "!!int",
    "!!int ''",
    "!!int _",
    "!!int +",
    "!!float",
    "!!float ''",
    "!!float _",
    "a: !!int _",
    "- !!float ''",
    "jobs:\n  build:\n    timeout-minutes: !!int\n",
]


@pytest.mark.parametrize("payload", ISSUE_46_PAYLOADS)
def test_issue_46_pyyaml_itself_still_raises_indexerror(payload: str) -> None:
    """Pins the library behaviour the fix works around. If a PyYAML release
    changes it this test fails, and the tolerant constructors in
    ciguard.safe_yaml can be reviewed."""
    import yaml
    with pytest.raises(IndexError):
        yaml.safe_load(payload)


@pytest.mark.parametrize("payload", ISSUE_46_PAYLOADS)
@pytest.mark.parametrize("target", [0, 1], ids=["gitlab", "github-actions"])
def test_issue_46_harness_target_no_longer_crashes(target: int, payload: str) -> None:
    """Replays each payload through the code the weekly fuzzer runs. An
    exception escaping `fuzz_one` is what atheris reports as a crash."""
    from fuzz import targets
    targets.fuzz_one(target, payload)


@pytest.mark.parametrize("payload", ISSUE_46_PAYLOADS)
def test_issue_46_parse_file_never_raises_indexerror(tmp_path: Path, payload: str) -> None:
    from ciguard.parser.github_actions import GitHubActionsParser, parse_file
    from ciguard.parser.gitlab_parser import GitLabCIParser

    path = tmp_path / "pipeline.yml"
    path.write_text(payload, encoding="utf-8")
    for load in (GitHubActionsParser().parse_file, GitLabCIParser().parse_file, parse_file):
        try:
            load(path)
        except ValueError:
            pass  # "Expected a YAML mapping", or a model validation error: both fine


def test_fuzz_harness_script_runs_end_to_end(monkeypatch) -> None:
    """The harness script needs atheris, which is not installed for the
    ordinary test run. Import it against a stand-in so a mistake in the
    script is caught here and not by a failed weekly job."""
    import importlib
    import sys
    import types

    class _Provider:
        def __init__(self, data: bytes) -> None:
            self._data = data

        def ConsumeIntInRange(self, low: int, high: int) -> int:
            return low + (self._data[-1] % (high - low + 1)) if self._data else low

        def ConsumeUnicodeNoSurrogates(self, count: int) -> str:
            return self._data[:-1].decode("utf-8", errors="ignore")[:count]

    class _Instrument:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    fake = types.ModuleType("atheris")
    fake.FuzzedDataProvider = _Provider
    fake.instrument_imports = _Instrument
    fake.Setup = lambda argv, fn: None
    fake.Fuzz = lambda: None
    monkeypatch.setitem(sys.modules, "atheris", fake)
    fuzz_dir = str(Path(__file__).parent / "fuzz")
    monkeypatch.syspath_prepend(fuzz_dir)
    monkeypatch.delitem(sys.modules, "fuzz_parsers", raising=False)
    monkeypatch.delitem(sys.modules, "targets", raising=False)

    harness = importlib.import_module("fuzz_parsers")
    for target_byte in (b"\x00", b"\x01", b"\x02"):
        for payload in ISSUE_46_PAYLOADS + ["pipeline { agent any }", "on: push\njobs: {}\n"]:
            harness.TestOneInput(payload.encode("utf-8") + target_byte)
    harness.main()
