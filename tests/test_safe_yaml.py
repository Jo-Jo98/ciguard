"""
ciguard.safe_yaml: the one YAML loader, and what it guarantees.

  1. `load()` raises InvalidYAML (a ValueError) for anything wrong with a
     document, and no other exception type.
  2. A scalar PyYAML cannot convert is read as its plain text, the way the
     CI platforms read it, so the file still loads and is still scanned.
  3. It stays a safe loader.
"""
from __future__ import annotations

import datetime
import re
from pathlib import Path

import pytest
import yaml

from ciguard import safe_yaml

SRC = Path(__file__).parent.parent / "src" / "ciguard"


class TestOnlyInvalidYAMLEscapes:
    @pytest.mark.parametrize("text", [
        "a: [unclosed",            # scanner error
        "a: b: c",                 # mapping values not allowed here
        "? [a, b]\n: 1",           # unhashable key
        "!!python/object/apply:os.system ['id']",   # unsafe tag
        "!!int [1]",               # number tag on a sequence
        "\x00",                    # unacceptable character
        "&a [*a",                  # alias inside its own anchor, unclosed
    ])
    def test_structural_problems_raise_invalid_yaml(self, text):
        with pytest.raises(safe_yaml.InvalidYAML) as info:
            safe_yaml.load(text)
        assert str(info.value).startswith("Invalid YAML: ")
        assert info.value.detail
        assert isinstance(info.value, ValueError)

    def test_deep_nesting_is_invalid_yaml_not_recursion_error(self):
        with pytest.raises(safe_yaml.InvalidYAML, match="nests deeper"):
            safe_yaml.load("[" * 3000 + "1" + "]" * 3000)

    def test_any_other_library_exception_is_wrapped(self):
        class Exploding(safe_yaml.SafeLoader):
            def get_single_node(self):
                raise ZeroDivisionError("from inside the library")

        with pytest.raises(safe_yaml.InvalidYAML, match="ZeroDivisionError"):
            safe_yaml.load("a: 1", loader=Exploding)

    def test_memory_error_is_not_disguised(self):
        class Exhausted(safe_yaml.SafeLoader):
            def get_single_node(self):
                raise MemoryError()

        with pytest.raises(MemoryError):
            safe_yaml.load("a: 1", loader=Exhausted)

    def test_empty_document_loads_as_none(self):
        assert safe_yaml.load("") is None
        assert safe_yaml.load("# only a comment\n") is None


class TestUnconvertibleScalarsReadAsText:
    @pytest.mark.parametrize("text,expected", [
        ("d: 2026-02-30", {"d": "2026-02-30"}),            # impossible date
        ("d: 2026-13-01", {"d": "2026-13-01"}),            # impossible month
        ("t: 2026-01-01T25:00:00Z", {"t": "2026-01-01T25:00:00Z"}),
        ("n: 0b_", {"n": "0b_"}),                           # binary prefix, no digits
        ("n: !!int ''", {"n": ""}),
        ("n: !!int _", {"n": "_"}),
        ("n: !!float ''", {"n": ""}),
        ("b: !!bool maybe", {"b": "maybe"}),
        ("t: !!timestamp ''", {"t": ""}),
    ])
    def test_falls_back_to_the_plain_string(self, text, expected):
        assert safe_yaml.load(text) == expected

    def test_values_that_convert_keep_their_types(self):
        doc = safe_yaml.load(
            "i: 5\nh: 0x1F\nf: 1.5\nt: true\nn: ~\nd: 2026-02-28\ns: text\nl: [1, 2]\n"
        )
        assert doc == {
            "i": 5, "h": 31, "f": 1.5, "t": True, "n": None,
            "d": datetime.date(2026, 2, 28), "s": "text", "l": [1, 2],
        }

    def test_same_result_as_pyyaml_on_ordinary_documents(self):
        fixtures = Path(__file__).parent / "fixtures"
        for path in [fixtures / "bad_pipeline.yml", fixtures / "good_pipeline.yml",
                     fixtures / "github_actions" / "bad_actions.yml"]:
            text = path.read_text(encoding="utf-8")
            if "!reference" in text:
                continue
            assert safe_yaml.load(text) == yaml.safe_load(text), path.name


class TestStaysSafe:
    def test_python_object_tags_are_rejected(self):
        for text in ("!!python/object:os.system {}", "!!python/name:os.system", "!!python/tuple [1]"):
            with pytest.raises(safe_yaml.InvalidYAML):
                safe_yaml.load(text)

    def test_only_safe_loader_subclasses_are_accepted(self):
        with pytest.raises(TypeError):
            safe_yaml.load("a: 1", loader=yaml.UnsafeLoader)
        with pytest.raises(TypeError):
            safe_yaml.load("a: 1", loader=yaml.FullLoader)
        with pytest.raises(TypeError):
            safe_yaml.load("a: 1", loader="SafeLoader")

    def test_global_pyyaml_safe_loader_is_untouched(self):
        # The tolerant constructors are registered on ciguard's subclass only.
        with pytest.raises(ValueError):
            yaml.safe_load("d: 2026-02-30")
        assert yaml.SafeLoader.yaml_constructors is not safe_yaml.SafeLoader.yaml_constructors

    def test_gitlab_loader_inherits_the_tolerant_constructors(self):
        from ciguard.parser.gitlab_parser import _GitLabSafeLoader
        assert issubclass(_GitLabSafeLoader, safe_yaml.SafeLoader)
        doc = safe_yaml.load("d: 2026-02-30\nr: !reference [.a, script]\n", loader=_GitLabSafeLoader)
        assert doc["d"] == "2026-02-30"
        assert "reference" in str(doc["r"]).lower()


class TestEveryLoadGoesThroughIt:
    def test_no_direct_pyyaml_load_in_the_package(self):
        """A direct yaml.safe_load / yaml.load anywhere else brings back
        both problems this module exists to prevent."""
        offenders = []
        for path in SRC.rglob("*.py"):
            if path.name == "safe_yaml.py":
                continue
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                code = line.split("#", 1)[0]
                if re.search(r"\byaml\.(safe_load|load|full_load|unsafe_load)(_all)?\(", code):
                    offenders.append(f"{path.relative_to(SRC)}:{number}")
        assert offenders == []


def _bomb(depth: int, width: int = 10) -> str:
    """`width` references to a list of `width` references, `depth` levels."""
    lines = ["a0: &a0 [" + ",".join(['"x"'] * width) + "]"]
    for level in range(1, depth):
        lines.append(f"a{level}: &a{level} [" + ",".join([f"*a{level - 1}"] * width) + "]")
    return "\n".join(lines) + "\n"


class TestAliasExpansionLimit:
    """A file under 500 bytes used to cost the parsers seconds and gigabytes
    ("billion laughs"). The 10 MB file-size limit never covered it."""

    def test_billion_laughs_is_refused_quickly(self):
        import time
        text = _bomb(9)                      # a billion values
        assert len(text) < 600
        start = time.monotonic()
        with pytest.raises(safe_yaml.InvalidYAML, match="expands to more than"):
            safe_yaml.load(text)
        assert time.monotonic() - start < 2.0

    def test_cost_does_not_grow_with_the_expansion(self):
        import time
        start = time.monotonic()
        with pytest.raises(safe_yaml.InvalidYAML):
            safe_yaml.load(_bomb(200))       # 10**200 values
        assert time.monotonic() - start < 2.0

    def test_documents_under_the_limit_still_load(self):
        doc = safe_yaml.load(_bomb(5))       # 111,115 values with the keys
        assert len(doc["a4"]) == 10
        assert doc["a1"][0] is doc["a0"]     # aliases still share one object

    def test_ordinary_anchors_and_merge_keys_work(self):
        doc = safe_yaml.load(
            ".defaults: &defaults\n  image: alpine:3.22\n  tags: [docker]\n"
            "build:\n  <<: *defaults\n  script: [make]\n"
            "test:\n  <<: *defaults\n  script: [make test]\n"
        )
        assert doc["build"] == {"image": "alpine:3.22", "tags": ["docker"], "script": ["make"]}
        assert doc["test"]["image"] == "alpine:3.22"

    def test_expanded_size_counts_shared_nodes_every_time(self):
        loader = safe_yaml.SafeLoader("a: &x [1, 2]\nb: *x\n")
        try:
            node = loader.get_single_node()
        finally:
            loader.dispose()
        # mapping 1 + key a 1 + list (1 + 2) + key b 1 + the same list again (1 + 2)
        assert safe_yaml.expanded_size(node) == 9

    def test_expanded_size_is_capped_not_computed_to_the_end(self):
        loader = safe_yaml.SafeLoader(_bomb(40))
        try:
            node = loader.get_single_node()
        finally:
            loader.dispose()
        assert safe_yaml.expanded_size(node, limit=1000) == 1001

    def test_self_referencing_document_does_not_hang_the_check(self):
        doc = safe_yaml.load("a: &a [1, *a]\n")
        assert doc["a"][1] is doc["a"]

    @pytest.mark.parametrize("kind", ["github-actions", "gitlab-ci"])
    def test_parsers_refuse_a_bomb_as_invalid_yaml(self, tmp_path, kind):
        import time

        from ciguard.parser.github_actions import GitHubActionsParser
        from ciguard.parser.gitlab_parser import GitLabCIParser

        if kind == "github-actions":
            text = _bomb(9) + "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    env:\n      X: *a8\n    steps:\n      - run: echo\n"
            parse = GitHubActionsParser().parse_file
        else:
            text = _bomb(9) + "stages: [build]\nbuild:\n  stage: build\n  script: *a8\n"
            parse = GitLabCIParser().parse_file
        path = tmp_path / "pipeline.yml"
        path.write_text(text, encoding="utf-8")
        start = time.monotonic()
        with pytest.raises(ValueError, match="Invalid YAML"):
            parse(path)
        assert time.monotonic() - start < 2.0

    def test_a_bomb_in_a_repo_fails_the_gate(self, tmp_path):
        from ciguard.repo_scan import scan_repo
        workflows = tmp_path / ".github" / "workflows"
        workflows.mkdir(parents=True)
        (workflows / "ci.yml").write_text(
            _bomb(9) + "on: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    env:\n      X: *a8\n    steps:\n      - run: echo\n",
            encoding="utf-8",
        )
        result = scan_repo(tmp_path, offline=True, fail_on="High")
        assert result["files_errored"] == 1
        assert "expands to more than" in result["unscanned"][0]["error"]
        assert result["fails_threshold"] is True
