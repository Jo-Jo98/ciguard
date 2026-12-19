#!/usr/bin/env python3
"""
Regenerate `src/ciguard/rule_catalog.json`, the rule catalog shipped in
the package (used by the MCP `list_rules` / `explain_rule` tools).

Run this after adding or changing a rule or a labelled bad fixture:

    python scripts/build_rule_catalog.py

`--check` exits 1 without writing when the file is out of date; the test
suite runs the same comparison, so CI catches a stale catalog.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from ciguard.rule_catalog import (  # noqa: E402
    _FIXTURES_DIR, _PACKAGED_CATALOG, _build_catalog, catalog_to_json,
)


def main() -> int:
    fresh = catalog_to_json(_build_catalog(_FIXTURES_DIR))
    current = _PACKAGED_CATALOG.read_text(encoding="utf-8") if _PACKAGED_CATALOG.exists() else ""
    if "--check" in sys.argv[1:]:
        if fresh != current:
            print(f"{_PACKAGED_CATALOG} is out of date. Run scripts/build_rule_catalog.py")
            return 1
        print("rule catalog is up to date")
        return 0
    _PACKAGED_CATALOG.write_text(fresh, encoding="utf-8")
    print(f"wrote {_PACKAGED_CATALOG} ({fresh.count(chr(10))} lines)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
