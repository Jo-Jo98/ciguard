"""
GitLab CI YAML parser.

Parses .gitlab-ci.yml files and constructs a Pipeline model.
Handles all GitLab CI constructs including anchors, aliases,
extends, includes, matrices, and environment definitions.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from .. import safe_yaml

from ..models.pipeline import Artifact, Environment, Job, Pipeline


class _GitLabSafeLoader(safe_yaml.SafeLoader):
    """SafeLoader extended with GitLab CI custom tags (e.g. ``!reference``)."""


def _construct_reference(loader: yaml.SafeLoader, node: yaml.Node) -> str:
    """Render ``!reference [.job, key]`` as a marker string.

    GitLab uses ``!reference`` to splice values from elsewhere in the YAML
    tree at job-execution time. Static analysis cannot safely resolve those
    references (they may point into hidden jobs, includes, etc.), so we
    record the target as an opaque marker. The marker is intentionally
    distinctive so it does not accidentally match script-pattern rules
    (no ``curl``, no ``eval``, no shell metacharacters).
    """
    if isinstance(node, yaml.SequenceNode):
        parts = loader.construct_sequence(node, deep=True)
        target = ".".join(str(p) for p in parts)
        return f"<<reference: {target}>>"
    return "<<reference>>"


_GitLabSafeLoader.add_constructor("!reference", _construct_reference)


# Keywords that are NOT job definitions
RESERVED_KEYWORDS = {
    "stages",
    "variables",
    "image",
    "services",
    "before_script",
    "after_script",
    "cache",
    "include",
    "default",
    "workflow",
}


class GitLabCIParser:
    """Parse .gitlab-ci.yml into a Pipeline model."""

    # 10 MB limit on the file itself. It does not stop alias expansion (a
    # "billion laughs" file is tiny); safe_yaml.load limits that.
    MAX_FILE_BYTES = 10 * 1024 * 1024

    def parse_file(self, path: str | Path) -> Pipeline:
        """Parse a .gitlab-ci.yml file from disk."""
        path = Path(path)
        size = path.stat().st_size
        if size > self.MAX_FILE_BYTES:
            raise ValueError(
                f"File too large ({size:,} bytes). "
                f"Maximum supported size is {self.MAX_FILE_BYTES:,} bytes."
            )
        with open(path, "r", encoding="utf-8") as fh:
            # _GitLabSafeLoader is a SafeLoader subclass with one extra
            # constructor, for GitLab's `!reference` tag. It builds no
            # arbitrary objects.
            raw = safe_yaml.load(fh, loader=_GitLabSafeLoader)
        if not isinstance(raw, dict):
            raise ValueError(f"Expected a YAML mapping, got {type(raw).__name__}")
        return self.parse(raw)

    def parse(self, data: Dict[str, Any]) -> Pipeline:
        """Parse a pre-loaded YAML dict into a Pipeline."""
        pipeline = Pipeline()

        # `default:` holds the same keys as the older top-level globals
        # (`image`, `services`, `before_script`, `after_script`); GitLab
        # refuses a file that sets one key in both places. Each is read
        # from either place, so a rule that looks at the pipeline-wide
        # image, services or scripts sees both spellings. Up to v0.12.1
        # only the top-level spelling was read, and `default: services:
        # [docker:dind]` or `default: image: node:latest` went unreported.
        default = data.get("default")
        if not isinstance(default, dict):
            default = {}

        def pipeline_wide(key: str) -> Any:
            value = data.get(key)
            return default.get(key) if value is None else value

        pipeline.stages = self._parse_stages(data.get("stages", []))
        pipeline.variables = self._parse_variables(data.get("variables", {}))
        pipeline.image = self._parse_image(pipeline_wide("image"))
        pipeline.services = self._parse_services(pipeline_wide("services") or [])
        pipeline.service_variables = self._parse_service_variables(pipeline_wide("services"))
        pipeline.service_args = self._parse_service_args(pipeline_wide("services"))
        pipeline.before_script = self._coerce_script(pipeline_wide("before_script") or [])
        pipeline.after_script = self._coerce_script(pipeline_wide("after_script") or [])
        pipeline.cache = data.get("cache")
        pipeline.includes = self._parse_includes(data.get("include"))
        pipeline.default = default
        pipeline.workflow = data.get("workflow")

        # Everything else is a job definition (including hidden jobs starting with .)
        for key, value in data.items():
            if key in RESERVED_KEYWORDS:
                continue
            if not isinstance(value, dict):
                continue
            job = self._parse_job(key, value)
            pipeline.jobs.append(job)

        # If no stages were declared, derive from jobs. GitLab then runs
        # its default stage list (.pre, build, test, deploy, .post) in that
        # order, whatever order the jobs appear in the file, so the derived
        # list follows it. A stage outside the defaults is invalid without
        # a `stages:` block; it is kept, ahead of `.post`, so the job is
        # still modelled.
        if not pipeline.stages:
            seen: List[str] = []
            for job in pipeline.jobs:
                if job.stage and job.stage not in seen:
                    seen.append(job.stage)
            defaults = [".pre", "build", "test", "deploy", ".post"]
            ordered = [s for s in defaults[:-1] if s in seen]
            ordered += [s for s in seen if s not in defaults]
            if ".post" in seen:
                ordered.append(".post")
            pipeline.stages = ordered or ["test"]

        return pipeline

    # ------------------------------------------------------------------
    # Global section parsers
    # ------------------------------------------------------------------

    def _parse_stages(self, stages: Any) -> List[str]:
        if not stages:
            return []
        if isinstance(stages, list):
            return [str(s) for s in stages]
        return [str(stages)]

    def _parse_variables(self, variables: Any) -> Dict[str, str]:
        if not variables:
            return {}
        result: Dict[str, str] = {}
        for k, v in variables.items():
            if isinstance(v, dict):
                # GitLab extended variable syntax: {value: "...", masked: true, ...}
                result[str(k)] = str(v.get("value", ""))
            elif v is None:
                result[str(k)] = ""
            else:
                result[str(k)] = str(v)
        return result

    def _parse_image(self, image: Any) -> Optional[str]:
        if image is None:
            return None
        if isinstance(image, str):
            return image
        if isinstance(image, dict):
            name = image.get("name")
            return name if isinstance(name, str) else ""
        return None

    def _parse_services(self, services: Any) -> List[str]:
        # Anything that is not a list is not valid GitLab CI. It is read
        # as "no services", so that the rest of the file is still scanned.
        if not isinstance(services, list):
            return []
        result: List[str] = []
        for s in services:
            if isinstance(s, str):
                result.append(s)
            elif isinstance(s, dict):
                name = s.get("name", "")
                if name and isinstance(name, str):
                    result.append(name)
        return result

    def _parse_service_args(self, services: Any) -> List[str]:
        """The `command:` and `entrypoint:` words of all services. A
        `docker:dind` service is told to run without TLS this way
        (`command: ["--tls=false"]`)."""
        words: List[str] = []
        if isinstance(services, list):
            for service in services:
                if not isinstance(service, dict):
                    continue
                for key in ("entrypoint", "command"):
                    value = service.get(key)
                    if isinstance(value, str):
                        words.append(value)
                    elif isinstance(value, list):
                        words.extend(str(v) for v in value)
        return words

    def _parse_service_variables(self, services: Any) -> Dict[str, str]:
        """Variables set on the services themselves, all services
        together. `DOCKER_TLS_CERTDIR` for a `docker:dind` service is
        often set here and not under the job's `variables:`."""
        merged: Dict[str, str] = {}
        if isinstance(services, list):
            for service in services:
                if isinstance(service, dict) and isinstance(service.get("variables"), dict):
                    merged.update(self._parse_variables(service["variables"]))
        return merged

    def _parse_includes(self, include: Any) -> List[Dict[str, Any]]:
        """Normalise all include forms into a list of dicts."""
        if include is None:
            return []
        if isinstance(include, str):
            return [{"local": include}]
        if isinstance(include, dict):
            return [include]
        if isinstance(include, list):
            result: List[Dict[str, Any]] = []
            for item in include:
                if isinstance(item, str):
                    result.append({"local": item})
                elif isinstance(item, dict):
                    result.append(item)
            return result
        return []

    # ------------------------------------------------------------------
    # Job parser
    # ------------------------------------------------------------------

    def _parse_job(self, name: str, data: Dict[str, Any]) -> Job:
        job = Job(name=name)

        job.stage = data.get("stage", "test")
        job.image = self._parse_image(data.get("image"))
        job.services = self._parse_services(data.get("services", []))
        job.service_variables = self._parse_service_variables(data.get("services"))
        job.service_args = self._parse_service_args(data.get("services"))
        job.script = self._coerce_script(data.get("script", []))
        job.before_script = self._coerce_script(data.get("before_script", []))
        job.after_script = self._coerce_script(data.get("after_script", []))
        job.variables = self._parse_variables(data.get("variables", {}))
        job.rules = data.get("rules") or []
        job.only = data.get("only")
        # Pydantic alias handles "except" → "except_"
        job.except_ = data.get("except")
        job.when = data.get("when", "on_success")
        job.allow_failure = data.get("allow_failure", False)
        job.tags = self._coerce_list(data.get("tags", []))
        job.dependencies = self._coerce_list(data.get("dependencies", []))
        job.needs = data.get("needs") or []
        job.extends = data.get("extends")
        job.timeout = data.get("timeout")
        job.retry = data.get("retry")
        job.parallel = data.get("parallel")
        job.coverage = data.get("coverage")
        job.interruptible = bool(data.get("interruptible", False))
        job.resource_group = data.get("resource_group")
        job.trigger = data.get("trigger")
        job.id_tokens = data.get("id_tokens")
        job.secrets = data.get("secrets")
        job.cache = data.get("cache")

        env = data.get("environment")
        if env is not None:
            job.environment = self._parse_environment(env)

        artifacts = data.get("artifacts")
        if artifacts is not None and isinstance(artifacts, dict):
            job.artifacts = self._parse_artifacts(artifacts)

        return job

    def _parse_environment(self, env: Any) -> Environment:
        if isinstance(env, str):
            return Environment(name=env)
        if isinstance(env, dict):
            return Environment(
                name=env.get("name", ""),
                url=env.get("url"),
                action=env.get("action"),
                auto_stop_in=env.get("auto_stop_in"),
                on_stop=env.get("on_stop"),
                deployment_tier=env.get("deployment_tier"),
            )
        return Environment(name=str(env))

    def _parse_artifacts(self, artifacts: Dict[str, Any]) -> Artifact:
        return Artifact(
            paths=self._coerce_list(artifacts.get("paths", [])),
            exclude=self._coerce_list(artifacts.get("exclude", [])),
            expire_in=artifacts.get("expire_in"),
            name=artifacts.get("name"),
            when=artifacts.get("when"),
            reports=artifacts.get("reports") or {},
            untracked=bool(artifacts.get("untracked", False)),
            expose_as=artifacts.get("expose_as"),
        )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _coerce_script(self, value: Any) -> List[str]:
        """Normalise script blocks (string or list) to a flat list of strings."""
        if not value:
            return []
        if isinstance(value, str):
            return [value]
        if isinstance(value, list):
            result: List[str] = []
            for item in value:
                if isinstance(item, str):
                    result.append(item)
                elif isinstance(item, list):
                    result.extend(str(i) for i in item)
                else:
                    result.append(str(item))
            return result
        return [str(value)]

    def _coerce_list(self, value: Any) -> List[str]:
        if not value:
            return []
        if isinstance(value, str):
            return [value]
        if isinstance(value, list):
            return [str(i) for i in value]
        return [str(value)]
