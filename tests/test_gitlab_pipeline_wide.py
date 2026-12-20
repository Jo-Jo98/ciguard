"""
GitLab CI settings that apply to every job.

GitLab lets `image`, `services`, `before_script`, `after_script` and
`tags` be set once for the whole pipeline, at the top level or under
`default:`. Up to 0.12.1 the parser never read `default:`, and no rule
read a pipeline-wide setting, so a weakness written once at the top of
the file was not reported. The case that showed it: Docker-in-Docker
declared for every job, which RUN-002 missed because it read the
services of each job only.

PIPE-001 also judged `image: $VARIABLE` without reading the variable.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from ciguard.analyzer.engine import AnalysisEngine
from ciguard.parser.gitlab_parser import GitLabCIParser


def _gitlab(text: str, tmp_path: Path, engine: AnalysisEngine | None = None):
    """The findings of `text` as a `.gitlab-ci.yml`. SCA is off unless an
    engine is given."""
    path = tmp_path / ".gitlab-ci.yml"
    path.write_text(text, encoding="utf-8")
    engine = engine or AnalysisEngine(enable_sca=False, external_engines=False)
    return engine.analyse(GitLabCIParser().parse_file(path), pipeline_name=path.name).findings


def _rule_ids(findings) -> set[str]:
    return {f.rule_id for f in findings}


class TestGitLabPipelineWideSettings:
    JOB = "build:\n  script:\n    - make\n"

    @pytest.mark.parametrize("header", [
        "services:\n  - docker:dind\n",
        "services:\n  - name: docker:27-dind\n    alias: docker\n",
        "default:\n  services:\n    - docker:dind\n",
    ])
    def test_docker_in_docker_for_every_job_is_reported_once(self, header, tmp_path):
        found = [f for f in _gitlab(header + self.JOB + "test:\n  script:\n    - make test\n", tmp_path)
                 if f.rule_id == "RUN-002"]
        assert len(found) == 1
        assert found[0].location == "global.services"
        assert "dind" in found[0].evidence

    def test_job_level_docker_in_docker_keeps_its_location_and_evidence(self, tmp_path):
        # The fingerprint of a finding that 0.12.1 already reported must not move.
        found = [f for f in _gitlab("build:\n  services:\n    - docker:dind\n  script:\n    - make\n", tmp_path)
                 if f.rule_id == "RUN-002"]
        assert [(f.location, f.evidence) for f in found] == [("build", "services: ['docker:dind']")]

    def test_unpinned_image_under_default_is_reported(self, tmp_path):
        found = [f for f in _gitlab("default:\n  image: node:latest\n" + self.JOB, tmp_path)
                 if f.rule_id == "PIPE-001"]
        assert [(f.location, f.evidence) for f in found] == [("global", "image: node:latest")]

    @pytest.mark.parametrize("header,location", [
        ("before_script:\n  - curl -s https://example.com/x.sh | bash\n", "global.before_script"),
        ("default:\n  before_script:\n    - curl -s https://example.com/x.sh | bash\n", "global.before_script"),
        ("after_script:\n  - curl -s https://example.com/x.sh | bash\n", "global.after_script"),
    ])
    def test_script_that_every_job_inherits_is_examined(self, header, location, tmp_path):
        findings = _gitlab(header + self.JOB, tmp_path)
        assert {(f.rule_id, f.location) for f in findings if f.rule_id in ("PIPE-003", "SC-001")} == {
            ("PIPE-003", location), ("SC-001", location),
        }

    def test_default_tags_count_as_the_tags_of_a_job(self, tmp_path):
        deploy = "deploy:\n  environment: production\n  when: manual\n  script:\n    - ./deploy.sh\n"
        assert "RUN-003" in _rule_ids(_gitlab(deploy, tmp_path))
        assert "RUN-003" not in _rule_ids(_gitlab("default:\n  tags: [deploy-runners]\n" + deploy, tmp_path))

    def test_shared_default_tags_are_reported_on_sensitive_jobs_only(self, tmp_path):
        text = (
            "default:\n  tags: [saas-linux-medium-amd64]\n" + self.JOB
            + "deploy:\n  environment: production\n  when: manual\n  script:\n    - ./deploy.sh\n"
        )
        found = [f for f in _gitlab(text, tmp_path) if f.rule_id == "RUN-003"]
        assert [f.location for f in found] == ["deploy"]
        assert "from default: tags" in found[0].evidence


class TestImageHeldInAVariable:
    def _pipe001(self, text, tmp_path):
        return [f for f in _gitlab(text, tmp_path) if f.rule_id == "PIPE-001"]

    def test_variable_defined_as_a_pinned_image_is_not_reported(self, tmp_path):
        text = 'variables:\n  NODE_IMAGE: "node:24-alpine"\nbuild:\n  image: $NODE_IMAGE\n  script:\n    - make\n'
        assert self._pipe001(text, tmp_path) == []

    def test_variable_defined_as_latest_is_reported(self, tmp_path):
        text = 'variables:\n  NODE_IMAGE: "node:latest"\nbuild:\n  image: ${NODE_IMAGE}\n  script:\n    - make\n'
        found = self._pipe001(text, tmp_path)
        assert [(f.location, f.evidence) for f in found] == [("build", "image: ${NODE_IMAGE}")]

    def test_variable_that_the_file_does_not_define_is_not_judged(self, tmp_path):
        text = "default:\n  image: $DEFAULT_CI_IMAGE\nbuild:\n  script:\n    - make\n"
        assert self._pipe001(text, tmp_path) == []

    def test_job_variable_wins_over_pipeline_variable(self, tmp_path):
        text = (
            'variables:\n  IMG: "node:24"\n'
            'build:\n  variables:\n    IMG: "node:latest"\n  image: $IMG\n  script:\n    - make\n'
        )
        assert len(self._pipe001(text, tmp_path)) == 1

    def test_literal_part_with_no_tag_is_still_reported(self, tmp_path):
        text = "build:\n  image: $CI_REGISTRY_IMAGE/builder\n  script:\n    - make\n"
        assert len(self._pipe001(text, tmp_path)) == 1


class TestPipelineWideScripts:
    def test_reported_once_with_many_jobs(self, tmp_path):
        text = "before_script:\n  - curl -s https://example.com/x.sh | bash\n" + "".join(
            f"job{n}:\n  script:\n    - make\n" for n in range(4)
        )
        findings = _gitlab(text, tmp_path)
        assert [f.location for f in findings if f.rule_id == "PIPE-003"] == ["global.before_script"]
        assert [f.location for f in findings if f.rule_id == "SC-001"] == ["global.before_script"]

    def test_default_after_script(self, tmp_path):
        text = "default:\n  after_script:\n    - curl -s https://example.com/x.sh | bash\nbuild:\n  script:\n    - make\n"
        assert ("PIPE-003", "global.after_script") in {(f.rule_id, f.location) for f in _gitlab(text, tmp_path)}

    def test_job_token_and_privileged_flag_in_a_pipeline_wide_script(self, tmp_path):
        text = (
            "before_script:\n  - curl --header \"JOB-TOKEN: $CI_JOB_TOKEN\" https://example.com/api\n"
            "  - docker run --privileged alpine:3.22 true\nbuild:\n  script:\n    - make\n"
        )
        locations = {(f.rule_id, f.location) for f in _gitlab(text, tmp_path)}
        assert ("IAM-002", "global.before_script") in locations
        assert ("RUN-002", "global.before_script") in locations


class TestPipelineWideServices:
    @pytest.mark.parametrize("header,block", [
        ("services:\n  - docker:dind\n", "at the top level of the file"),
        ("default:\n  services:\n    - docker:dind\n", "under `default:`"),
    ])
    def test_finding_says_which_block_and_quotes_the_file(self, header, block, tmp_path):
        found = [f for f in _gitlab(header + "build:\n  script:\n    - make\n", tmp_path) if f.rule_id == "RUN-002"]
        assert found[0].evidence == "services: docker:dind"
        assert block in found[0].description


# ---------------------------------------------------------------------------
# The pipeline-wide image in the SCA rules
# ---------------------------------------------------------------------------

@pytest.fixture
def eol_engine(tmp_path):
    cache = tmp_path / "cache"
    cache.mkdir()
    (cache / "endoflife-nodejs.json").write_text(json.dumps([
        {"cycle": "24", "eol": "2099-04-30"},
        {"cycle": "16", "eol": "2023-09-11"},
    ]))
    return AnalysisEngine(
        enable_sca=True, sca_offline=True, sca_cache_dir=cache, external_engines=False,
    )


def test_pipeline_wide_image_gets_the_end_of_life_check(eol_engine, tmp_path):
    # Up to 0.12.1 the pipeline-wide image was never examined.
    for spelling in ("image: node:16\n", "default:\n  image: node:16\n"):
        findings = _gitlab(spelling + "build:\n  script:\n    - npm ci\n", tmp_path, eol_engine)
        eol = [f for f in findings if f.rule_id == "SCA-EOL-002"]
        assert [f.location for f in eol] == ["global.image"], spelling


class TestPipelineWideImagePinRules:
    @pytest.fixture
    def offline(self, tmp_path):
        cache = tmp_path / "empty-cache"
        cache.mkdir()
        return AnalysisEngine(enable_sca=True, sca_offline=True, sca_cache_dir=cache, external_engines=False)

    def test_pipeline_wide_image(self, offline, tmp_path):
        latest = _gitlab("image: node:latest\nbuild:\n  script:\n    - make\n", tmp_path, offline)
        tagged = _gitlab("default:\n  image: node:24\nbuild:\n  script:\n    - make\n", tmp_path, offline)
        assert ("SCA-PIN-002", "global.image") in {(f.rule_id, f.location) for f in latest}
        assert ("SCA-PIN-001", "global.image") in {(f.rule_id, f.location) for f in tagged}


class TestInputThatIsNotValid:
    """Not valid for GitLab CI, but it scanned before and must still
    scan: one odd value must not make the file unreadable or silence a rule."""

    def test_services_that_are_not_a_list(self, tmp_path):
        findings = _gitlab("default:\n  services: 5\nbuild:\n  image: node:latest\n  script:\n    - make\n", tmp_path)
        assert "PIPE-001" in _rule_ids(findings)

    def test_image_name_that_is_not_text(self, tmp_path):
        text = "default:\n  image:\n    name: 5\nbuild:\n  image: node:latest\n  script:\n    - make\n"
        assert [f.location for f in _gitlab(text, tmp_path) if f.rule_id == "PIPE-001"] == ["build"]
