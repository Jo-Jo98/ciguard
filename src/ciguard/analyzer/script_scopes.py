"""
Where each platform keeps its shell, and one pass over it for each scan.

`script_patterns` answers questions about one shell line. This module
knows where the lines are (a GitLab `script:`, a GitHub Actions `run:`, a
Jenkins `sh` step), gives each line a location, and works out the facts
for all of them once. Every rule that reads scripts gets them from
`script_facts`, so adding a rule does not add a pass over the file.
"""
from __future__ import annotations

import threading
from typing import Dict, List, Optional, Set, Tuple, Union

from ..models.jenkinsfile import Jenkinsfile
from ..models.pipeline import Pipeline
from ..models.workflow import Workflow
from .script_patterns import (
    LineFacts,
    forget_lines,
    line_facts,
    logical_lines,
    script_images,
    split_ref,
)

Target = Union[Pipeline, Workflow, Jenkinsfile]
Located = Tuple[str, str, LineFacts]     # (location, shell line as shown, facts)

_NO_FACTS = LineFacts()


def script_scopes(target: Target) -> List[Tuple[str, List[str]]]:
    """`(location, scripts)` for every place the target holds shell.

        GitLab CI        <job name>, global.before_script, global.after_script
        GitHub Actions   jobs.<id>.steps[<n>]
        Jenkins          stage[<name>].steps
    """
    if isinstance(target, Pipeline):
        return target.script_scopes()
    if isinstance(target, Workflow):
        return [
            (f"jobs.{job.id}.steps[{i}]", [step.run])
            for job in target.jobs
            for i, step in enumerate(job.steps)
            if step.run
        ]
    if isinstance(target, Jenkinsfile):
        return [(f"stage[{name}].steps", [body]) for name, body in target.all_step_scripts()]
    return []


class ScriptFacts:
    """The script facts of one pipeline.

    `lines` holds only the lines that have a fact; most lines of a
    pipeline have none. `images` is the registry images that the scripts
    run or pull, with the pipeline's own images left out.

    The line in each entry is the text a rule may print as evidence. When
    a line holds a registry password written out in full, that text has
    the password masked, so a second rule that reports the same line (a
    push on the same line as the login) does not print it either."""

    __slots__ = ("lines", "images", "_by_location")

    def __init__(self, lines: List[Located], also_built: Tuple[str, ...] = ()) -> None:
        self.lines = lines
        self.images: List[Tuple[str, str]] = script_images(lines, also_built)
        self._by_location: Dict[str, List[Located]] = {}
        for item in lines:
            self._by_location.setdefault(item[0], []).append(item)

    def at(self, location: str) -> List[Located]:
        """The lines, with their facts, at one location."""
        return self._by_location.get(location, [])

    def kinds_at(self, location: str) -> Set[str]:
        """Which kinds of check ("scan", "test") run at one location."""
        kinds: Set[str] = set()
        for _, _, facts in self.at(location):
            kinds |= facts.kinds
        return kinds


def _built_by_actions(target: Target) -> Tuple[str, ...]:
    """Repositories that a GitHub Actions workflow builds with
    `docker/build-push-action` (its `tags:` input). A later `docker run`
    of one of them runs the workflow's own image."""
    if not isinstance(target, Workflow):
        return ()
    repos: List[str] = []
    for job in target.jobs:
        for step in job.steps:
            if not step.uses or "docker/build-push-action" not in step.uses.lower():
                continue
            tags = step.with_inputs.get("tags")
            refs = tags if isinstance(tags, list) else str(tags or "").replace(",", "\n").splitlines()
            repos += [split_ref(str(ref).strip())[0] for ref in refs if ref is not None and str(ref).strip()]
    return tuple(repos)


_memo = threading.local()


def script_facts(target: Target) -> ScriptFacts:
    """The script facts of a target. The rules of one scan all ask for the
    same target, so the last answer is kept (for each thread) and the file
    is read once. The key includes the script text, so a target that was
    changed after a scan is read again."""
    scopes = script_scopes(target)
    also_built = _built_by_actions(target)
    # The key holds the locations as well as the text: a job that was
    # renamed is a different answer.
    key = (
        id(target),
        hash(tuple((location, text) for location, script in scopes for text in script)),
        also_built,
    )
    entry: Optional[tuple] = getattr(_memo, "entry", None)
    if entry is not None and entry[0] == key and entry[1] is target:
        return entry[2]
    lines: List[Located] = []
    for location, script in scopes:
        for line in logical_lines(script):
            facts = line_facts(line)
            if facts != _NO_FACTS:
                shown = facts.password.evidence if facts.password and facts.password.literal else line
                lines.append((location, shown, facts))
    result = ScriptFacts(lines, also_built)
    _memo.entry = (key, target, result)
    return result


def forget() -> None:
    """Drop the kept answer. The engine calls this at the end of a scan so
    that a large pipeline is not held in memory until the next one."""
    _memo.entry = None
    forget_lines()


__all__ = ["Located", "ScriptFacts", "forget", "script_facts", "script_scopes"]
