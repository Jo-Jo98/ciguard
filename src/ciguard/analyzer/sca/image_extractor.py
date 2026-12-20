"""
Cross-platform image extraction + pin-discipline classifier.

SCA rules need to know "what container images does this pipeline reference?"
The answer lives in three different model shapes (Pipeline / Workflow /
Jenkinsfile), each with its own conventions for where images appear. This
module flattens them all into a single `ImageReference` list.

We also parse the `name:tag` string into structured fields a downstream
EOL/CVE check can use:
  - `name` — the image name minus registry + tag (e.g. `python` from
    `docker.io/library/python:3.9-slim`).
  - `tag` — the raw tag (e.g. `3.9-slim`).
  - `cycle_id` — the version-like prefix of the tag (e.g. `3.9` from
    `3.9-slim`, `12` from `12.0.4-jdk-21-slim`).
  - `digest` — the `@sha256:...` portion if present.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Union

from ...models.jenkinsfile import Jenkinsfile
from ...models.pipeline import Pipeline
from ...models.workflow import Workflow


# Regex for splitting an image reference into (registry?, name, tag?, digest?).
# Examples it must handle:
#   alpine
#   alpine:3.18
#   python:3.9-slim
#   ghcr.io/jo-jo98/ciguard:0.5.0
#   docker.io/library/maven:3.9.4-eclipse-temurin-21
#   alpine@sha256:abc123...
#   alpine:3.18@sha256:abc123...
_IMAGE_REF_RE = re.compile(
    r"""
    ^
    (?:(?P<registry>[a-zA-Z0-9.\-]+(?::\d+)?)/)?     # optional registry/host:port
    (?P<path>[a-zA-Z0-9._\-/]+?)                     # image path (may contain /)
    (?::(?P<tag>[a-zA-Z0-9._\-]+))?                  # optional :tag
    (?:@(?P<digest>sha256:[a-f0-9]{64}))?            # optional @sha256:digest
    $
    """,
    re.VERBOSE,
)

# Looser tag → cycle extraction. Strips suffixes like `-slim`, `-alpine`,
# `-bullseye`, `-jdk-21`. Result is the leading version-like prefix.
_TAG_VERSION_RE = re.compile(r"^(\d+(?:\.\d+){0,3})")


# Tag values that are mutable by convention — the publisher routinely
# re-points them to newer content. Single source of truth shared between
# rule SCA-PIN-002 (which fires findings) and the html-interactive
# visualiser (which colours pin badges). Add aggressively when new
# floating-tag patterns surface in the wild.
MUTABLE_TAGS = frozenset({
    "latest",
    "stable",
    "edge",
    "prod",
    "production",
    "main",
    "master",
    "dev",
    "development",
    "nightly",
})


def classify_pin_status(image: Optional[str]) -> str:
    """Return the pin-discipline category for a raw image-reference string.

    Categories:
      - "digest" — `image[@:tag]@sha256:...` form (immutable, verifiable)
      - "tag" — versioned tag without digest (`python:3.11.4`)
      - "mutable" — tag in `MUTABLE_TAGS`, OR no tag at all (Docker
        treats bare names as `:latest`)
      - "" — no image declared

    Used by the html-interactive reporter to colour per-job pin badges
    AND by SCA-PIN-002 to decide which references to flag. Same word
    means the same thing in both places by construction."""
    if not image:
        return ""
    if "@sha256:" in image:
        return "digest"
    if ":" not in image:
        return "mutable"          # bare name resolves to `:latest`
    after_last_colon = image.rsplit(":", 1)[-1]
    if after_last_colon.lower() in MUTABLE_TAGS:
        return "mutable"
    return "tag"


@dataclass
class ImageReference:
    """A single container image reference found in a pipeline."""
    raw: str                        # original string as written in the pipeline
    location: str                   # where it was found (job/stage path)
    name: str                       # bare image name, lowercase (e.g. "python")
    tag: Optional[str] = None       # raw tag (e.g. "3.9-slim", "latest")
    cycle_id: Optional[str] = None  # version-like prefix of tag (e.g. "3.9")
    digest: Optional[str] = None    # sha256 digest if pinned
    registry: Optional[str] = None  # explicit registry if given (e.g. "ghcr.io")
    in_script: bool = False         # named by a command in a script, not by an `image:` key

    @property
    def repository(self) -> str:
        """The reference without its tag and digest, as written:
        `aquasec/trivy` for `aquasec/trivy:latest`. `name` is the last
        part only (`trivy`), which is what the end-of-life data is keyed
        on but is not something a user can pull."""
        ref = self.raw.split("@", 1)[0]
        head, sep, tail = ref.rpartition(":")
        return head if sep and "/" not in tail else ref

    @property
    def evidence(self) -> str:
        """How a finding shows this reference. A script image says so,
        with the same words as the PIPE-001 family, so that the two
        findings on one command read as one place."""
        return f"script image: {self.raw}" if self.in_script else f"image: {self.raw}"

    @property
    def pin_target(self) -> str:
        """Where the pinned reference goes, for remediation text."""
        return "in the command that runs it" if self.in_script else "on the `image:` line"

    @property
    def is_digest_pinned(self) -> bool:
        return self.digest is not None

    @property
    def has_tag(self) -> bool:
        return self.tag is not None and self.tag != ""


def parse_image_reference(raw: str, location: str) -> Optional[ImageReference]:
    """Parse `image:tag@digest` into structured fields. Returns None if
    the string doesn't look like an image reference at all."""
    if not raw or not isinstance(raw, str):
        return None
    m = _IMAGE_REF_RE.match(raw.strip())
    if not m:
        return None
    path = m.group("path") or ""
    if not path:
        return None
    # The bare image name is the last path component, lowercased.
    name = path.split("/")[-1].lower()
    tag = m.group("tag")
    digest = m.group("digest")
    registry = m.group("registry")
    cycle_id = None
    if tag:
        v = _TAG_VERSION_RE.match(tag)
        if v:
            cycle_id = v.group(1)
    return ImageReference(
        raw=raw,
        location=location,
        name=name,
        tag=tag,
        cycle_id=cycle_id,
        digest=digest,
        registry=registry,
    )


def extract_images(target: Union[Pipeline, Workflow, Jenkinsfile]) -> List[ImageReference]:
    """Walk a parsed pipeline / workflow / Jenkinsfile and return every
    image reference encountered, structured for SCA lookups."""
    if isinstance(target, Pipeline):
        return _extract_from_pipeline(target)
    if isinstance(target, Workflow):
        return _extract_from_workflow(target)
    if isinstance(target, Jenkinsfile):
        return _extract_from_jenkinsfile(target)
    return []


def _from_scripts(target: Union[Pipeline, Workflow, Jenkinsfile]) -> List[ImageReference]:
    """Images that scripts run or pull (`docker run node:16 npm test`).

    An out-of-support or unpinned image is the same weakness in a script
    as on an `image:` line. Up to v0.12.1 only the `image:` lines were
    read. Only literal references are found: see
    `script_patterns.script_images`.

    Locations follow the other script findings of the SCA rules:
    `job[<name>].script`, `jobs.<id>.steps[<n>].run`,
    `stage[<name>].steps.sh`."""
    # Imported here: `script_scopes` needs the models, and the rule
    # modules import this module for `MUTABLE_TAGS`.
    from ..script_scopes import script_facts

    def sca_location(location: str) -> str:
        if isinstance(target, Workflow):
            return f"{location}.run"
        if isinstance(target, Jenkinsfile):
            return f"{location}.sh"
        return location if location.startswith("global.") else f"job[{location}].script"

    out: List[ImageReference] = []
    for location, image in script_facts(target).images:
        ref = parse_image_reference(image, sca_location(location))
        if ref:
            ref.in_script = True
            out.append(ref)
    return out


def _extract_from_pipeline(p: Pipeline) -> List[ImageReference]:
    """GitLab CI: every Job has an optional `image` field, and the
    pipeline can set one for all jobs (top level or under `default:`)."""
    out: List[ImageReference] = []
    # The pipeline-wide image. Up to v0.12.1 this read an attribute the
    # model never had (`default_image`), so it was never examined.
    if p.image:
        ref = parse_image_reference(p.image, "global.image")
        if ref:
            out.append(ref)
    for job in p.jobs:
        img = getattr(job, "image", None)
        if img:
            ref = parse_image_reference(img, f"job[{job.name}].image")
            if ref:
                out.append(ref)
    out.extend(_from_scripts(p))
    return out


def _extract_from_workflow(wf: Workflow) -> List[ImageReference]:
    """GitHub Actions: container references appear as:
      - `jobs.<id>.container.image` (full container spec)
      - `jobs.<id>.container` as bare string (shorthand)
      - `jobs.<id>.services.<name>.image` (service containers)
    """
    out: List[ImageReference] = []
    for job in wf.jobs:
        container = getattr(job, "container", None)
        if container:
            # container can be a dict-like with `image`, or a string
            container_image = container if isinstance(container, str) else getattr(container, "image", None) or (container.get("image") if isinstance(container, dict) else None)
            if container_image:
                ref = parse_image_reference(container_image, f"job[{job.id or job.name}].container")
                if ref:
                    out.append(ref)
        services = getattr(job, "services", None) or {}
        if isinstance(services, dict):
            for sname, svc in services.items():
                svc_image = svc if isinstance(svc, str) else (svc.get("image") if isinstance(svc, dict) else getattr(svc, "image", None))
                if svc_image:
                    ref = parse_image_reference(svc_image, f"job[{job.id or job.name}].services.{sname}")
                    if ref:
                        out.append(ref)
    out.extend(_from_scripts(wf))
    return out


def _extract_from_jenkinsfile(jf: Jenkinsfile) -> List[ImageReference]:
    """Jenkins: docker agents at the top level or per-stage carry an image."""
    out: List[ImageReference] = []
    if jf.agent and jf.agent.image:
        ref = parse_image_reference(jf.agent.image, "pipeline.agent")
        if ref:
            out.append(ref)
    for stage in jf.stages:
        if stage.agent and stage.agent.image:
            ref = parse_image_reference(stage.agent.image, f"stage[{stage.name}].agent")
            if ref:
                out.append(ref)
        for sub in stage.parallel_stages:
            if sub.agent and sub.agent.image:
                ref = parse_image_reference(
                    sub.agent.image,
                    f"stage[{stage.name}].parallel[{sub.name}].agent",
                )
                if ref:
                    out.append(ref)
    out.extend(_from_scripts(jf))
    return out
