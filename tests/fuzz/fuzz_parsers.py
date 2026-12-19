"""Atheris coverage-guided fuzz harness for ciguard's three parsers.

Dispatches a single FuzzedDataProvider stream into one of:
  GitLabCIParser      YAML, loaded as the product loads it
  GitHubActionsParser YAML, loaded as the product loads it
  JenkinsfileParser   hand-rolled Groovy-aware parser (highest-risk surface
                      per the Cycle 1 threat model: no upstream parser
                      library to inherit hardening from)

The targets live in `targets.py`, which does not need atheris, so the test
suite can replay crashing inputs through the same code.

Designed for the weekly cron in `.github/workflows/atheris-fuzz.yml`.

Run locally:
  pip install -e ".[fuzz]"   # adds atheris to dev deps
  python tests/fuzz/fuzz_parsers.py -atheris_runs=200000

Reproduce a crash file:
  python tests/fuzz/fuzz_parsers.py crashes/<filename>

Expected exceptions (targets.EXPECTED) are ignored. Only an uncaught
exception outside that set, a hang, or a sanitizer-detected memory bug fails
the run.
"""
import sys

import atheris

with atheris.instrument_imports():
    # Imported inside the context so PyYAML and ciguard are both
    # instrumented for coverage.
    import yaml
    import targets


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    target = fdp.ConsumeIntInRange(0, 2)
    # Cap input size at 64KB. Realistic pipeline files sit in 1-30KB range;
    # the cap stops the fuzzer wasting iterations on multi-MB inputs that
    # mostly exercise YAML's tokenizer rather than ciguard's logic.
    payload = fdp.ConsumeUnicodeNoSurrogates(65536)
    targets.fuzz_one(target, payload)


def main() -> None:
    # In the log, so a crash report says which PyYAML it was found on: what
    # PyYAML raises on a malformed scalar has differed between releases.
    print(f"fuzz_parsers: PyYAML {yaml.__version__}", file=sys.stderr)
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
