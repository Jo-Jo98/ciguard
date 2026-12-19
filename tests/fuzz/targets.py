"""The fuzz targets, importable without atheris.

`fuzz_parsers.py` wraps these for the weekly coverage-guided run. Keeping
them in their own module lets the ordinary test suite replay a crashing
input through exactly the code the fuzzer runs (see
tests/test_fuzz_regressions.py), on machines where atheris is not
installed.

Each target reads its input the way the product does. The two YAML targets
load text with `ciguard.safe_yaml.load` and the same loader class the
parser's own `parse_file` uses, so a bug in how ciguard loads YAML is in
scope. Before issue #46 the harness called `yaml.safe_load` itself, which
meant it was fuzzing PyYAML's exception behaviour, not ciguard's.
"""
from ciguard import safe_yaml
from ciguard.parser.github_actions import GitHubActionsParser
from ciguard.parser.gitlab_parser import GitLabCIParser, _GitLabSafeLoader
from ciguard.parser.jenkinsfile import JenkinsfileParser

GITLAB, GITHUB_ACTIONS, JENKINS = 0, 1, 2

# Exceptions a parser may raise on bad input. Anything else is a bug.
# `safe_yaml.InvalidYAML` is a ValueError, so every YAML-level problem is
# covered by the first entry.
EXPECTED = (
    ValueError,
    KeyError,
    TypeError,
    AttributeError,
    UnicodeDecodeError,
    UnicodeEncodeError,
    RecursionError,
)

_gitlab = GitLabCIParser()
_gha = GitHubActionsParser()
_jenkins = JenkinsfileParser()


def run_target(target: int, payload: str) -> None:
    """Feed one payload to one parser. Raises whatever the parser raises."""
    if target == GITLAB:
        doc = safe_yaml.load(payload, loader=_GitLabSafeLoader)
        if isinstance(doc, dict):
            _gitlab.parse(doc)
    elif target == GITHUB_ACTIONS:
        doc = safe_yaml.load(payload)
        if isinstance(doc, dict):
            _gha.parse(doc)
    else:
        # The Jenkinsfile parser is hand-rolled and takes raw text.
        _jenkins.parse(payload)


def fuzz_one(target: int, payload: str) -> None:
    """`run_target`, ignoring the exceptions bad input is allowed to raise.
    An exception that escapes this function is a finding."""
    try:
        run_target(target, payload)
    except EXPECTED:
        # Bad input that the parser rejected in an expected way. That is the
        # parser working, not a finding, so there is nothing to do.
        pass
