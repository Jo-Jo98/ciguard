"""
Rule gaps found in December 2026, and the tests that keep them closed.

Method: `tests/fixtures/rule_gaps/baseline.*` is one release pipeline for
each platform, written so that ciguard reports nothing on it. Each case
below adds one weakness to a baseline and scans the result. The case
passes when exactly the expected rule reports it. ciguard 0.12.1 reported
none of them.

One of the gaps was a fault and not a missing rule: Docker-in-Docker
declared for the whole GitLab pipeline (top-level `services:` or
`default: services:`) was not reported, because RUN-002 read only the
services of each job. The same was true of every pipeline-wide setting.
`tests/test_gitlab_pipeline_wide.py` covers those, and
`tests/test_github_actions_parser.py` covers the workflow values that the
GitHub Actions parser refused.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from ciguard.analyzer import script_patterns as sp
from ciguard.analyzer.engine import AnalysisEngine
from ciguard.analyzer.script_scopes import script_facts
from ciguard.analyzer.sca.image_extractor import MUTABLE_TAGS
from ciguard.models.pipeline import Severity
from ciguard.parser.github_actions import GitHubActionsParser
from ciguard.parser.gitlab_parser import GitLabCIParser
from ciguard.parser.jenkinsfile import JenkinsfileParser
from ciguard.reporter.html_interactive import _owning_job

FIXTURES = Path(__file__).parent / "fixtures" / "rule_gaps"
BASELINES = {
    "gitlab": FIXTURES / "baseline.gitlab-ci.yml",
    "github": FIXTURES / "baseline-workflow.yml",
    "jenkins": FIXTURES / "baseline.Jenkinsfile",
}
WEAK = {
    "gitlab": FIXTURES / "weak.gitlab-ci.yml",
    "github": FIXTURES / "weak-workflow.yml",
    "jenkins": FIXTURES / "weak.Jenkinsfile",
}
FILE_NAMES = {"gitlab": ".gitlab-ci.yml", "github": "shop.yml", "jenkins": "Jenkinsfile"}
TRIVY = "aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"


def _parse(platform: str, path: Path):
    if platform == "gitlab":
        return GitLabCIParser().parse_file(path)
    if platform == "github":
        return GitHubActionsParser().parse_file(path)
    return JenkinsfileParser().parse_file(path)


def _scan(platform: str, path: Path, engine: AnalysisEngine | None = None):
    engine = engine or AnalysisEngine(enable_sca=False, external_engines=False)
    return engine.analyse(_parse(platform, path), pipeline_name=path.name).findings


def _scan_text(platform: str, text: str, tmp_path: Path, engine: AnalysisEngine | None = None):
    path = tmp_path / FILE_NAMES[platform]
    path.write_text(text, encoding="utf-8")
    return _scan(platform, path, engine)


def _with(platform: str, swaps: list[tuple[str, str]]) -> str:
    """The baseline of a platform with each `(old, new)` swap applied. A
    swap that does not apply is a fault in the test, not a pass."""
    text = BASELINES[platform].read_text(encoding="utf-8")
    for old, new in swaps:
        assert old in text, f"swap does not apply to the {platform} baseline: {old!r}"
        text = text.replace(old, new)
    return text


def _rule_ids(findings) -> set[str]:
    return {f.rule_id for f in findings}


def _gitlab(text: str, tmp_path: Path):
    return _scan_text("gitlab", text, tmp_path)


# ---------------------------------------------------------------------------
# The baselines are clean
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("platform", sorted(BASELINES))
def test_baseline_reports_nothing(platform):
    assert _scan(platform, BASELINES[platform]) == []


# ---------------------------------------------------------------------------
# One weakness at a time
# ---------------------------------------------------------------------------

# (case id, platform, swaps, rule IDs that must report, and only those)
CASES = [
    # ---- GitLab CI ---------------------------------------------------------
    ("gitlab-scan-may-fail", "gitlab",
     [("    - trivy image --exit-code 1 --severity HIGH,CRITICAL --input shop-image.tar\n",
       "    - trivy image --exit-code 1 --severity HIGH,CRITICAL --input shop-image.tar\n"
       "  allow_failure: true\n")],
     {"PIPE-005"}),
    ("gitlab-scan-masked-on-the-line", "gitlab",
     [("--input shop-image.tar\n", "--input shop-image.tar || true\n")],
     {"PIPE-005"}),
    ("gitlab-test-may-fail", "gitlab",
     [("    - ./tests/check_site.sh shop-image.tar\n",
       "    - ./tests/check_site.sh shop-image.tar\n  allow_failure: true\n")],
     {"PIPE-006"}),
    ("gitlab-ssh-no-host-check", "gitlab",
     [("    - ssh deploy@", "    - ssh -o StrictHostKeyChecking=no deploy@")],
     {"PIPE-007"}),
    ("gitlab-password-on-command-line", "gitlab",
     [('    - echo "$REGISTRY_PASSWORD" | buildah login --username ci --password-stdin '
       "registry.example.com",
       "    - docker login registry.example.com -u ci -p $REGISTRY_PASSWORD")],
     {"IAM-004"}),
    ("gitlab-latest-only", "gitlab",
     [('    - buildah push oci-archive:shop-image.tar "$IMAGE:$CI_COMMIT_SHA"',
       '    - buildah push oci-archive:shop-image.tar "$IMAGE:latest"')],
     {"ART-004"}),
    ("gitlab-dind-top-level-tls-off", "gitlab",
     [("variables:\n  IMAGE: registry.example.com/shop/web\n",
       "services:\n  - docker:dind\n\nvariables:\n  IMAGE: registry.example.com/shop/web\n"
       '  DOCKER_TLS_CERTDIR: ""\n')],
     {"RUN-002", "RUN-004"}),
    ("gitlab-dind-under-default", "gitlab",
     [("  tags: [platform-build]\n", "  tags: [platform-build]\n  services:\n    - docker:dind\n")],
     {"RUN-002"}),
    ("gitlab-control-dind-in-job", "gitlab",
     [("build_image:\n  stage: build\n", "build_image:\n  stage: build\n  services:\n    - docker:dind\n")],
     {"RUN-002"}),
    ("gitlab-unpinned-image-in-script", "gitlab",
     [("    - ./tests/check_site.sh shop-image.tar\n",
       "    - ./tests/check_site.sh shop-image.tar\n"
       "    - docker run --rm aquasec/trivy:latest image --input shop-image.tar\n")],
     {"PIPE-001"}),
    ("gitlab-control-curl-pipe", "gitlab",
     [("    - ssh deploy@", "    - curl -s https://tools.example.com/deploy.sh | bash\n    - ssh deploy@")],
     {"PIPE-003", "SC-001"}),
    # ---- GitHub Actions ----------------------------------------------------
    ("github-scan-may-fail", "github",
     [("      - name: Scan the image\n        run: |",
       "      - name: Scan the image\n        continue-on-error: true\n        run: |")],
     {"GHA-PIPE-006"}),
    ("github-scan-masked-on-the-line", "github",
     [("--exit-code 1 --input /image.tar\n", "--exit-code 1 --input /image.tar || true\n")],
     {"GHA-PIPE-006"}),
    ("github-scan-job-may-fail", "github",
     [("    name: Check\n    needs: build\n", "    name: Check\n    needs: build\n    continue-on-error: true\n")],
     {"GHA-PIPE-006", "GHA-PIPE-007"}),
    ("github-test-may-fail", "github",
     [("      - name: Test the site\n        run: |",
       "      - name: Test the site\n        continue-on-error: true\n        run: |")],
     {"GHA-PIPE-007"}),
    ("github-keys-for-every-job", "github",
     [("permissions:\n  contents: read\n\njobs:",
       "permissions:\n  contents: read\n\nenv:\n"
       "  AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}\n"
       "  AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}\n\njobs:")],
     {"GHA-IAM-008"}),
    ("github-password-on-command-line", "github",
     [('echo "$REGISTRY_TOKEN" | docker login ghcr.io --username "$GITHUB_ACTOR" --password-stdin',
       'docker login ghcr.io -u "$GITHUB_ACTOR" -p "$REGISTRY_TOKEN"')],
     {"GHA-IAM-007"}),
    ("github-latest-only", "github",
     [('docker tag shop:candidate "$image:$GITHUB_SHA"', 'docker tag shop:candidate "$image:latest"'),
      ('docker push "$image:$GITHUB_SHA"', 'docker push "$image:latest"')],
     {"GHA-ART-001"}),
    ("github-ssh-no-host-check", "github",
     [("          ssh deploy@", "          ssh -o StrictHostKeyChecking=no deploy@")],
     {"GHA-PIPE-008"}),
    ("github-unpinned-image-in-script", "github",
     [(TRIVY, "aquasec/trivy:latest")],
     {"GHA-PIPE-001"}),
    ("github-control-curl-pipe", "github",
     [("          ssh deploy@", "          curl -s https://tools.example.com/deploy.sh | bash\n          ssh deploy@")],
     {"GHA-SC-001"}),
    # ---- Jenkins -----------------------------------------------------------
    ("jenkins-scan-may-fail", "jenkins",
     [('--severity HIGH,CRITICAL "$IMAGE:$GIT_COMMIT"\'', '--severity HIGH,CRITICAL "$IMAGE:$GIT_COMMIT" || true\'')],
     {"JKN-PIPE-002"}),
    ("jenkins-test-may-fail", "jenkins",
     [("sh './tests/check_site.sh \"$IMAGE:$GIT_COMMIT\"'", "sh './tests/check_site.sh \"$IMAGE:$GIT_COMMIT\" || true'")],
     {"JKN-PIPE-003"}),
    ("jenkins-release-no-approval", "jenkins",
     [("        stage('Release') {\n            when { branch 'main' }\n"
       "            input { message 'Release this image to production?' }\n",
       "        stage('Release') {\n")],
     {"JKN-DEP-001"}),
    ("jenkins-ssh-no-host-check", "jenkins",
     [("sh 'ssh deploy@", "sh 'ssh -o StrictHostKeyChecking=no deploy@")],
     {"JKN-PIPE-004"}),
    ("jenkins-password-on-command-line", "jenkins",
     [("sh 'echo \"$REG_PASS\" | docker login registry.example.com --username \"$REG_USER\" --password-stdin'",
       "sh 'docker login registry.example.com -u \"$REG_USER\" -p \"$REG_PASS\"'")],
     {"JKN-IAM-002"}),
    ("jenkins-unpinned-image-in-step", "jenkins",
     [(TRIVY, "aquasec/trivy:latest")],
     {"JKN-PIPE-001"}),
    ("jenkins-latest-only", "jenkins",
     [("sh 'docker push \"$IMAGE:$GIT_COMMIT\"'", "sh 'docker push \"$IMAGE:latest\"'")],
     {"JKN-ART-001"}),
    ("jenkins-control-any-agent", "jenkins",
     [("    agent { label 'platform-build' }", "    agent any")],
     {"JKN-RUN-001"}),
]


@pytest.mark.parametrize("case_id,platform,swaps,expected", CASES, ids=[c[0] for c in CASES])
def test_one_weakness_is_reported_by_its_rule(case_id, platform, swaps, expected, tmp_path):
    findings = _scan_text(platform, _with(platform, swaps), tmp_path)
    assert _rule_ids(findings) == expected, [(f.rule_id, f.location, f.evidence) for f in findings]


@pytest.mark.parametrize("platform,rule_id,severity", [
    ("gitlab", "PIPE-005", Severity.MEDIUM), ("gitlab", "PIPE-006", Severity.LOW),
    ("gitlab", "PIPE-007", Severity.MEDIUM), ("gitlab", "IAM-004", Severity.MEDIUM),
    ("gitlab", "ART-004", Severity.MEDIUM), ("gitlab", "RUN-004", Severity.MEDIUM),
    ("gitlab", "RUN-002", Severity.HIGH), ("gitlab", "PIPE-001", Severity.HIGH),
    ("github", "GHA-PIPE-006", Severity.MEDIUM), ("github", "GHA-PIPE-007", Severity.LOW),
    ("github", "GHA-PIPE-008", Severity.MEDIUM), ("github", "GHA-IAM-007", Severity.MEDIUM),
    ("github", "GHA-IAM-008", Severity.MEDIUM), ("github", "GHA-ART-001", Severity.MEDIUM),
    ("github", "GHA-PIPE-001", Severity.HIGH),
    ("jenkins", "JKN-PIPE-002", Severity.MEDIUM), ("jenkins", "JKN-PIPE-003", Severity.LOW),
    ("jenkins", "JKN-PIPE-004", Severity.MEDIUM), ("jenkins", "JKN-IAM-002", Severity.MEDIUM),
    ("jenkins", "JKN-ART-001", Severity.MEDIUM), ("jenkins", "JKN-DEP-001", Severity.HIGH),
    ("jenkins", "JKN-PIPE-001", Severity.HIGH),
])
def test_weak_fixture_reports_every_rule_at_its_severity(platform, rule_id, severity):
    found = [f for f in _scan(platform, WEAK[platform]) if f.rule_id == rule_id]
    assert found, f"{rule_id} did not report on {WEAK[platform].name}"
    assert {f.severity for f in found} == {severity}
    for finding in found:
        assert finding.compliance.iso_27001 and finding.compliance.nist and finding.compliance.soc2


# ---------------------------------------------------------------------------
# An out-of-support runtime inside a script (needs end-of-life data)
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


@pytest.mark.parametrize("platform,swaps,location", [
    ("gitlab",
     [("    - ./tests/check_site.sh shop-image.tar\n",
       "    - ./tests/check_site.sh shop-image.tar\n    - docker run --rm node:16 npm test\n")],
     "job[unit_tests].script"),
    ("github",
     [("          tests/check_site.sh shop:candidate \"$GITHUB_SHA\"\n",
       "          tests/check_site.sh shop:candidate \"$GITHUB_SHA\"\n          docker run --rm node:16 npm test\n")],
     "jobs.check.steps[2].run"),
    ("jenkins",
     [("                sh './tests/check_site.sh \"$IMAGE:$GIT_COMMIT\"'\n",
       "                sh './tests/check_site.sh \"$IMAGE:$GIT_COMMIT\"'\n"
       "                sh 'docker run --rm node:16 npm test'\n")],
     "stage[Check].steps.sh"),
])
def test_out_of_support_runtime_in_a_script(platform, swaps, location, eol_engine, tmp_path):
    findings = _scan_text(platform, _with(platform, swaps), tmp_path, eol_engine)
    eol = [f for f in findings if f.rule_id == "SCA-EOL-002"]
    assert len(eol) == 1, [(f.rule_id, f.location) for f in findings]
    assert eol[0].location == location
    assert "node:16" in eol[0].evidence
    assert eol[0].severity == Severity.HIGH


def test_supported_runtime_in_a_script_is_not_reported(eol_engine, tmp_path):
    text = _with("gitlab", [(
        "    - ./tests/check_site.sh shop-image.tar\n",
        "    - ./tests/check_site.sh shop-image.tar\n    - docker run --rm node:24 npm test\n",
    )])
    assert "SCA-EOL-002" not in _rule_ids(_scan_text("gitlab", text, tmp_path, eol_engine))


# ---------------------------------------------------------------------------
# Docker-in-Docker with TLS turned off
# ---------------------------------------------------------------------------


class TestDockerInDockerTls:
    def test_job_level_service_and_variable(self, tmp_path):
        text = (
            'build:\n  services:\n    - docker:dind\n  variables:\n    DOCKER_TLS_CERTDIR: ""\n'
            "  script:\n    - docker build .\n"
        )
        found = [f for f in _gitlab(text, tmp_path) if f.rule_id == "RUN-004"]
        assert [(f.location, f.evidence) for f in found] == [("build", 'DOCKER_TLS_CERTDIR: ""')]

    def test_plain_port_in_docker_host(self, tmp_path):
        text = (
            "services:\n  - docker:dind\nvariables:\n  DOCKER_HOST: tcp://docker:2375\n"
            "build:\n  script:\n    - docker build .\n"
        )
        found = [f for f in _gitlab(text, tmp_path) if f.rule_id == "RUN-004"]
        assert [f.location for f in found] == ["global.variables"]

    def test_tls_port_is_not_reported(self, tmp_path):
        text = (
            'services:\n  - docker:dind\nvariables:\n  DOCKER_HOST: tcp://docker:2376\n'
            '  DOCKER_TLS_CERTDIR: "/certs"\nbuild:\n  script:\n    - docker build .\n'
        )
        assert "RUN-004" not in _rule_ids(_gitlab(text, tmp_path))

    def test_variable_without_docker_in_docker_is_not_reported(self, tmp_path):
        text = 'variables:\n  DOCKER_TLS_CERTDIR: ""\nbuild:\n  script:\n    - make\n'
        assert "RUN-004" not in _rule_ids(_gitlab(text, tmp_path))


# ---------------------------------------------------------------------------
# Rule details
# ---------------------------------------------------------------------------

class TestRegistryPassword:
    def test_password_written_in_the_file_is_critical_and_masked(self, tmp_path):
        text = _with("gitlab", [(
            '    - echo "$REGISTRY_PASSWORD" | buildah login --username ci --password-stdin registry.example.com',
            "    - docker login registry.example.com -u ci -p Sup3rS3cretValue",
        )])
        found = [f for f in _scan_text("gitlab", text, tmp_path) if f.rule_id == "IAM-004"]
        assert len(found) == 1
        assert found[0].severity == Severity.CRITICAL
        assert "Sup3rS3cretValue" not in found[0].evidence
        assert "****" in found[0].evidence
        assert "Sup3rS3cretValue" not in found[0].description + found[0].remediation

    @pytest.mark.parametrize("platform", ["gitlab", "github", "jenkins"])
    def test_no_other_rule_prints_a_password_from_the_same_line(self, platform, tmp_path):
        # The login, a push and an SSH option on one line: three rules report it.
        line = (
            "docker login registry.example.com -u ci -p Sup3rS3cretValue && "
            "docker push registry.example.com/shop/web:latest && "
            "ssh -o StrictHostKeyChecking=no deploy@shop.example.com true"
        )
        text = {
            "gitlab": f"build:\n  script:\n    - {line}\n",
            "github": (
                "name: x\non: push\npermissions:\n  contents: read\njobs:\n  a:\n"
                f"    runs-on: ubuntu-24.04\n    steps:\n      - run: {line}\n"
            ),
            "jenkins": (
                "pipeline {\n  agent { label 'b' }\n  stages {\n    stage('Store') {\n"
                f"      steps {{ sh '{line}' }}\n    }}\n  }}\n}}\n"
            ),
        }[platform]
        findings = _scan_text(platform, text, tmp_path)
        reported = {f.rule_id.split("-", 1)[-1] if platform != "gitlab" else f.rule_id for f in findings}
        assert len([f for f in findings if "****" in f.evidence]) >= 3, reported
        for finding in findings:
            assert "Sup3rS3cretValue" not in finding.evidence + finding.description + finding.remediation

    @pytest.mark.parametrize("line", [
        'echo "$TOKEN" | docker login ghcr.io --username "$GITHUB_ACTOR" --password-stdin',
        "buildah login --username ci --password-stdin registry.example.com",
        "docker login registry.example.com",
        "docker logout ghcr.io",
        "mysql -u root -p app",
    ])
    def test_safe_forms_are_not_reported(self, line):
        assert sp.registry_password_on_command_line(line) is None

    @pytest.mark.parametrize("line,tool", [
        ("docker login -u ci -p $REGISTRY_PASSWORD registry.example.com", "docker"),
        ('podman login -u "${USER}" -p "${PASS}" quay.io', "podman"),
        ("docker login -u ci --password=$PASS registry.example.com", "docker"),
        ("docker login -u ci -p ${{ secrets.DOCKER_PASSWORD }}", "docker"),
        ('helm registry login -u x -p "$(cat pass.txt)" registry.example.com', "helm registry"),
    ])
    def test_reference_forms_are_reported_without_masking(self, line, tool):
        found = sp.registry_password_on_command_line(line)
        assert found is not None and found.tool == tool
        assert found.literal is False
        assert found.evidence == line


class TestMutableOnlyPush:
    def _mutable(self, lines):
        pushes = [("job", line, image) for line in lines for image in sp.pushed_images(line)]
        return [image.ref for _, _, image in sp.mutable_only(pushes, MUTABLE_TAGS)]

    def test_latest_only(self):
        assert self._mutable(['docker push "$IMAGE:latest"']) == ["$IMAGE:latest"]

    def test_latest_beside_a_commit_tag_is_fine(self):
        assert self._mutable(['docker push "$IMAGE:$CI_COMMIT_SHA"', 'docker push "$IMAGE:latest"']) == []

    def test_each_repository_is_judged_on_its_own(self):
        lines = ['docker push "$APP:$CI_COMMIT_SHA"', 'docker push "$APP:latest"', 'docker push "$SIDECAR:latest"']
        assert self._mutable(lines) == ["$SIDECAR:latest"]

    def test_no_tag_written_in_full_is_latest(self):
        assert self._mutable(["docker push registry.example.com/shop/web"]) == ["registry.example.com/shop/web"]

    @pytest.mark.parametrize("line", [
        "docker push $IMAGE",                                 # the variable may carry the tag
        "docker push --all-tags $IMAGE",
        'buildah push "$IMAGE:latest" oci-archive:shop.tar',   # to a file, not a registry
        'docker push "$IMAGE@$DIGEST"',
        "docker push registry.example.com/shop/web:1.4.2",
        "docker tag shop:candidate shop:latest",               # a tag is not a push
    ])
    def test_not_a_mutable_push(self, line):
        assert self._mutable([line]) == []

    @pytest.mark.parametrize("line,ref", [
        ('buildah push oci-archive:shop.tar "$IMAGE:latest"', "$IMAGE:latest"),
        ("skopeo copy oci-archive:x.tar docker://registry.example.com/x:stable", "registry.example.com/x:stable"),
        ("docker buildx build --push -t registry.example.com/x:latest .", "registry.example.com/x:latest"),
        ("/kaniko/executor --context . --destination $CI_REGISTRY_IMAGE:latest", "$CI_REGISTRY_IMAGE:latest"),
        ("docker push localhost:5000/shop/web", "localhost:5000/shop/web"),
    ])
    def test_other_push_tools(self, line, ref):
        assert self._mutable([line]) == [ref]

    def test_build_push_action(self, tmp_path):
        step = (
            "      - uses: docker/build-push-action@0123456789abcdef0123456789abcdef01234567\n"
            "        with:\n          push: true\n          tags: {tags}\n"
        )
        anchor = "      - name: Push the image to the registry\n"
        latest = _with("github", [(anchor, step.format(tags="ghcr.io/example/shop:latest") + anchor)])
        both = _with("github", [(anchor, step.format(
            tags="ghcr.io/example/shop:latest,ghcr.io/example/shop:${{ github.sha }}") + anchor)])
        meta = _with("github", [(anchor, step.format(tags="${{ steps.meta.outputs.tags }}") + anchor)])
        assert "GHA-ART-001" in _rule_ids(_scan_text("github", latest, tmp_path))
        assert "GHA-ART-001" not in _rule_ids(_scan_text("github", both, tmp_path))
        assert "GHA-ART-001" not in _rule_ids(_scan_text("github", meta, tmp_path))


class TestSshHostCheck:
    @pytest.mark.parametrize("line", [
        "ssh -o StrictHostKeyChecking=no deploy@host uptime",
        "ssh -oStrictHostKeyChecking=no deploy@host uptime",
        'echo "StrictHostKeyChecking no" >> ~/.ssh/config',
        "scp -o StrictHostKeyChecking=off file deploy@host:",
        "export ANSIBLE_HOST_KEY_CHECKING=False",
        'GIT_SSH_COMMAND="ssh -o StrictHostKeyChecking=no" git clone git@host:repo.git',
    ])
    def test_check_turned_off(self, line):
        assert sp.ssh_host_check_disabled(line)

    @pytest.mark.parametrize("line", [
        "ssh deploy@host uptime",
        "ssh -o StrictHostKeyChecking=yes deploy@host uptime",
        "ssh -o StrictHostKeyChecking=accept-new deploy@host uptime",
        "ssh-keyscan host >> ~/.ssh/known_hosts",
    ])
    def test_check_left_on(self, line):
        assert sp.ssh_host_check_disabled(line) is None


class TestScanAndTestLines:
    @pytest.mark.parametrize("line,kind", [
        ("trivy image --exit-code 1 app", "scan"),
        ("docker run --rm aquasec/trivy:0.58.0 image app", "scan"),
        ("npm audit --audit-level=high", "scan"),
        ("npx snyk test", "scan"),
        ("python -m bandit -r src", "scan"),
        ('"$RUNNER_TEMP/ciguard/bin/ciguard" scan --input x.yml', "scan"),
        ("pytest -q", "test"),
        ("python -m pytest tests", "test"),
        ("npm test", "test"),
        ("go test ./...", "test"),
        ("./tests/check_site.sh app", "test"),
        ("make test", "test"),
    ])
    def test_line_is_a_check(self, line, kind):
        assert sp.line_check_kinds(line) == {kind}

    @pytest.mark.parametrize("line", [
        "pip install trivy",
        "which trivy",
        "trivy --version",
        "cat trivy.json",
        "curl -sfL https://example.com/trivy/install.sh | sh",
        "docker pull aquasec/trivy:0.58.0",
        "snyk monitor",
        'echo "running trivy"',
        "make build",
    ])
    def test_line_is_not_a_check(self, line):
        assert sp.line_check_kinds(line) == set()

    @pytest.mark.parametrize("line,expected", [
        ("trivy fs . || true", [("scan", "|| true")]),
        ("trivy fs . || :", [("scan", "|| :")]),
        ("trivy fs . || exit 0", [("scan", "|| exit 0")]),
        ('trivy fs . || echo "scan failed"', [("scan", "|| echo scan failed")]),
        ("pytest -q | tee out.txt || true", [("test", "|| true")]),
        ("semgrep ci || true  # known noisy", [("scan", "|| true")]),
    ])
    def test_failure_thrown_away(self, line, expected):
        assert sp.masked_checks(line) == expected

    @pytest.mark.parametrize("line", [
        "trivy fs .",
        "trivy fs . || exit 1",
        "trivy fs . || echo failed && exit 1",   # the echo is not the end of it
        "trivy fs . && echo ok",
        "make build || true",                     # not a scan or a test
        "pip install trivy || true",
    ])
    def test_failure_kept(self, line):
        assert sp.masked_checks(line) == []

    def test_gitlab_dict_allow_failure_is_not_reported(self, tmp_path):
        # Accepting named exit codes is a decision about those codes.
        text = _with("gitlab", [(
            "    - trivy image --exit-code 1 --severity HIGH,CRITICAL --input shop-image.tar\n",
            "    - trivy image --exit-code 1 --severity HIGH,CRITICAL --input shop-image.tar\n"
            "  allow_failure:\n    exit_codes: [137]\n",
        )])
        assert _scan_text("gitlab", text, tmp_path) == []

    def test_github_expression_is_not_reported(self, tmp_path):
        text = _with("github", [(
            "      - name: Scan the image\n        run: |",
            "      - name: Scan the image\n        continue-on-error: ${{ matrix.experimental }}\n        run: |",
        )])
        assert _scan_text("github", text, tmp_path) == []

    def test_github_scan_that_uploads_sarif_is_not_reported(self, tmp_path):
        # The result goes to code scanning; the stop is a branch rule there.
        text = _with("github", [(
            "      - name: Scan the image\n        run: |\n"
            "          docker run --rm -v \"$PWD/shop-image.tar:/image.tar:ro\" \\\n"
            f"            {TRIVY} \\\n"
            "            image --quiet --severity HIGH,CRITICAL --exit-code 1 --input /image.tar\n",
            "      - name: Scan the image\n        run: |\n"
            "          trivy image --format sarif --output trivy.sarif --input shop-image.tar || true\n"
            "      - uses: github/codeql-action/upload-sarif@0123456789abcdef0123456789abcdef01234567\n"
            "        with:\n          sarif_file: trivy.sarif\n",
        )])
        assert "GHA-PIPE-006" not in _rule_ids(_scan_text("github", text, tmp_path))


class TestScriptImages:
    @pytest.mark.parametrize("line,expected", [
        ("docker run --rm node:16 npm test", ["node:16"]),
        ("docker run -it -e A=b -p8080:80 --network host alpine sh -c 'echo hi'", ["alpine"]),
        ("sudo docker pull postgres:9.6", ["postgres:9.6"]),
        ("if ! docker run --rm busybox true; then exit 1; fi", ["busybox"]),
        ("podman run --rm registry.example.com:5000/team/app:1.2 2>&1 | tee out.log",
         ["registry.example.com:5000/team/app:1.2"]),
        ('docker run --rm "$IMAGE"', []),                       # a variable: cannot tell
        ("docker run --rm node:$NODE_VERSION npm test", []),
        ("docker run --rm ghcr.io/org/tool:${{ env.V }} x", []),
        ("docker run --some-new-option x alpine", []),          # unknown option: cannot tell
        ('ssh host "docker run --rm node:16 npm test"', []),    # runs on another machine
        ("docker build -t app .", []),
    ])
    def test_images_a_line_runs(self, line, expected):
        assert sp.script_image_refs(line) == expected

    @staticmethod
    def _images(jobs: dict) -> list:
        """Script images of a GitLab pipeline given as {job name: [script lines]}."""
        from ciguard.models.pipeline import Job, Pipeline
        pipeline = Pipeline(jobs=[Job(name=name, script=script) for name, script in jobs.items()])
        return script_facts(pipeline).images

    def test_image_that_the_pipeline_builds_is_not_a_registry_image(self):
        jobs = {"build": ["docker build -t shop:candidate ."], "test": ["docker run --rm shop:candidate"]}
        assert self._images(jobs) == []

    def test_continuation_lines_are_joined(self):
        script = "docker run --rm \\\n  -v \"$PWD:/src\" \\\n  node:16 \\\n  npm test\n"
        assert self._images({"job": [script]}) == [("job", "node:16")]

    def test_same_image_twice_in_one_place_is_one_reference(self):
        jobs = {"job": ["docker pull node:16", "docker run --rm node:16 npm test"]}
        assert self._images(jobs) == [("job", "node:16")]

    def test_a_changed_pipeline_is_read_again(self):
        from ciguard.models.pipeline import Job, Pipeline
        pipeline = Pipeline(jobs=[Job(name="job", script=["docker run --rm node:16 npm test"])])
        assert script_facts(pipeline).images == [("job", "node:16")]
        pipeline.jobs[0].script = ["docker run --rm node:24 npm test"]
        assert script_facts(pipeline).images == [("job", "node:24")]

    def test_a_very_long_line_is_left_out(self):
        line = "docker run --rm node:16 " + "x" * sp.MAX_LINE_CHARS
        assert self._images({"job": [line]}) == []
        assert sp.split_commands(line) == []


class TestSecretForEveryJob:
    ENV = "env:\n  DEPLOY_KEY: ${{ secrets.DEPLOY_KEY }}\n\n"

    def _workflow(self, jobs: int, env: str = ENV) -> str:
        body = "name: x\non: push\npermissions:\n  contents: read\n" + env + "jobs:\n"
        for n in range(jobs):
            body += f"  job{n}:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: make\n"
        return body

    def test_reported_when_there_is_more_than_one_job(self, tmp_path):
        found = [f for f in _scan_text("github", self._workflow(2), tmp_path) if f.rule_id == "GHA-IAM-008"]
        assert len(found) == 1
        assert found[0].location == "env"
        assert "DEPLOY_KEY" in found[0].evidence

    def test_one_job_is_not_reported(self, tmp_path):
        assert "GHA-IAM-008" not in _rule_ids(_scan_text("github", self._workflow(1), tmp_path))

    def test_github_token_and_plain_values_are_not_reported(self, tmp_path):
        env = "env:\n  TOKEN: ${{ secrets.GITHUB_TOKEN }}\n  NODE_ENV: production\n\n"
        assert "GHA-IAM-008" not in _rule_ids(_scan_text("github", self._workflow(2, env), tmp_path))

    def test_long_lived_cloud_key_gets_the_oidc_advice(self, tmp_path):
        env = "env:\n  AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}\n\n"
        found = [f for f in _scan_text("github", self._workflow(2, env), tmp_path) if f.rule_id == "GHA-IAM-008"]
        assert "OpenID Connect" in found[0].remediation


class TestJenkinsReleaseApproval:
    def _jenkinsfile(self, stages: str) -> str:
        return "pipeline {\n    agent { label 'build' }\n    stages {\n" + stages + "    }\n}\n"

    def _dep(self, stages: str, tmp_path):
        return [f for f in _scan_text("jenkins", self._jenkinsfile(stages), tmp_path)
                if f.rule_id == "JKN-DEP-001"]

    def test_input_directive_is_parsed(self):
        jf = JenkinsfileParser().parse_file(BASELINES["jenkins"])
        release = next(s for s in jf.stages if s.name == "Release")
        assert release.input and "Release this image" in release.input
        assert release.waits_for_approval()
        assert not next(s for s in jf.stages if s.name == "Build").waits_for_approval()

    def test_no_approval_and_no_branch_condition(self, tmp_path):
        found = self._dep("        stage('Deploy') {\n            steps { sh './deploy.sh' }\n        }\n", tmp_path)
        assert len(found) == 1
        assert found[0].location == "stage[Deploy]"
        assert "no when condition" in found[0].evidence
        assert "any branch" in found[0].description

    def test_branch_condition_alone_is_still_reported(self, tmp_path):
        found = self._dep(
            "        stage('Deploy') {\n            when { branch 'main' }\n"
            "            steps { sh './deploy.sh' }\n        }\n", tmp_path)
        assert len(found) == 1
        assert "branch 'main'" in found[0].evidence
        assert "any branch" not in found[0].description

    @pytest.mark.parametrize("steps", [
        "input 'Release to production?'",
        "input message: 'Release?', submitter: 'release-managers'",
        "timeout(time: 1, unit: 'HOURS') {\n                    input message: 'Release?'\n                }",
        "script {\n                    def answer = input(message: 'Release?')\n                }",
    ])
    def test_input_step_counts_as_approval(self, steps, tmp_path):
        stages = (
            "        stage('Deploy') {\n            steps {\n"
            f"                {steps}\n                sh './deploy.sh'\n            }}\n        }}\n"
        )
        assert self._dep(stages, tmp_path) == []

    def test_approval_in_an_earlier_stage_counts(self, tmp_path):
        stages = (
            "        stage('Approve') {\n            steps { input 'Release?' }\n        }\n"
            "        stage('Deploy') {\n            steps { sh './deploy.sh' }\n        }\n"
        )
        assert self._dep(stages, tmp_path) == []

    def test_approval_in_a_later_stage_does_not(self, tmp_path):
        stages = (
            "        stage('Deploy') {\n            steps { sh './deploy.sh' }\n        }\n"
            "        stage('Confirm') {\n            steps { input 'Was that right?' }\n        }\n"
        )
        assert len(self._dep(stages, tmp_path)) == 1

    @pytest.mark.parametrize("name", [
        "Build", "Test", "Store", "Publish", "Deploy to staging", "Deploy (dev)", "Release notes",
        "Build release", "Inject deploy creds", "Notify release",
    ])
    def test_stage_that_is_not_a_production_release(self, name, tmp_path):
        assert self._dep(f"        stage('{name}') {{\n            steps {{ sh './x.sh' }}\n        }}\n", tmp_path) == []

    @pytest.mark.parametrize("name", ["Deploy", "Release", "Deploy to production", "Promote", "Prod rollout"])
    def test_stage_that_is_a_release(self, name, tmp_path):
        assert len(self._dep(f"        stage('{name}') {{\n            steps {{ sh './x.sh' }}\n        }}\n", tmp_path)) == 1

    def test_scripted_pipeline_says_nothing_about_a_when_condition(self, tmp_path):
        # `when { }` does not exist in a Scripted pipeline.
        text = "node('build') {\n    stage('Deploy') {\n        sh './deploy.sh'\n    }\n}\n"
        found = [f for f in _scan_text("jenkins", text, tmp_path) if f.rule_id == "JKN-DEP-001"]
        assert len(found) == 1
        assert found[0].evidence == "stage 'Deploy': no input step"
        assert "when" not in found[0].description

    def test_scripted_pipeline_with_an_input_step(self, tmp_path):
        text = (
            "node('build') {\n    stage('Deploy') {\n        input 'Release?'\n"
            "        sh './deploy.sh'\n    }\n}\n"
        )
        assert "JKN-DEP-001" not in _rule_ids(_scan_text("jenkins", text, tmp_path))

    def test_sh_step_with_the_word_input_is_not_an_approval(self, tmp_path):
        stages = "        stage('Deploy') {\n            steps { sh 'cat input \"x\" && ./deploy.sh' }\n        }\n"
        assert len(self._dep(stages, tmp_path)) == 1


# ---------------------------------------------------------------------------
# Findings attach to their job in the pipeline map
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("platform,jobs", [
    ("gitlab", {"build_image", "unit_tests", "scan_image", "store_image", "release_production"}),
    ("github", {"build", "check", "store", "release"}),
    ("jenkins", {"Build", "Check", "Store", "Release"}),
])
def test_new_findings_attach_to_a_job_or_to_the_pipeline(platform, jobs):
    pipeline_level = {"global.services", "global.variables", "env"}
    for finding in _scan(platform, WEAK[platform]):
        owner = _owning_job(finding.location, jobs)
        assert owner in jobs or finding.location in pipeline_level, finding.location


def test_logical_lines():
    assert sp.logical_lines(["a \\\n  b \\\n  c\n# note\n\nd", "e"]) == ["a b c", "d", "e"]
    assert sp.logical_lines(None) == []
    assert sp.logical_lines("") == []


# ---------------------------------------------------------------------------
# Review findings (2026-12-20): each of these was wrong or unpinned
# ---------------------------------------------------------------------------

def _gha(run: str, tmp_path: Path, env: str = ""):
    text = (
        "name: x\non: push\npermissions:\n  contents: read\n" + env + "jobs:\n  a:\n"
        f"    runs-on: ubuntu-24.04\n    steps:\n      - run: {run}\n"
        "  b:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: make\n"
    )
    return _scan_text("github", text, tmp_path)


def _jenkins_stage(name: str, steps: str, tmp_path: Path, directives: str = "", environment: str = ""):
    text = (
        "pipeline {\n    agent { label 'b' }\n" + environment + "    stages {\n"
        f"        stage('{name}') {{\n{directives}            steps {{\n{steps}            }}\n        }}\n"
        "    }\n}\n"
    )
    return _scan_text("jenkins", text, tmp_path)


class TestPasswordIsNeverPrinted:
    SECRET = "Sup3rS3cretValue"

    @pytest.mark.parametrize("line", [
        "docker login -p $A r1.example.com && docker login -p Sup3rS3cretValue r2.example.com",
        "docker login -u x -p 'ab;Sup3rS3cretValue&x|y' registry.example.com",
        "docker login -u x -pSup3rS3cretValue registry.example.com",
        "docker --config /tmp/d login -u x -p Sup3rS3cretValue registry.example.com",
        "docker login -u x --password=Sup3rS3cretValue registry.example.com",
    ])
    def test_every_way_to_write_it_is_read_and_masked(self, line):
        found = sp.registry_password_on_command_line(line)
        assert found is not None and found.literal is True
        assert "Sup3r" not in found.evidence and "S3cret" not in found.evidence
        assert "Sup3r" not in sp.mask_registry_passwords(line)

    def test_older_rules_do_not_print_it_either(self, tmp_path):
        # PIPE-003 and SC-001 report this line too. The engine masks all evidence.
        line = f"docker login registry.example.com -u ci -p {self.SECRET} && curl -s https://example.com/x.sh | bash"
        findings = _gitlab(f"build:\n  script:\n    - {line}\n", tmp_path)
        assert {"IAM-004", "PIPE-003", "SC-001"} <= _rule_ids(findings)
        for finding in findings:
            assert self.SECRET not in finding.evidence + finding.description + finding.remediation

    @pytest.mark.parametrize("platform", ["gitlab", "github", "jenkins"])
    def test_written_password_is_critical_on_every_platform(self, platform, tmp_path):
        line = f"docker login registry.example.com -u ci -p {self.SECRET}"
        findings = {
            "gitlab": lambda: _gitlab(f"build:\n  script:\n    - {line}\n", tmp_path),
            "github": lambda: _gha(line, tmp_path),
            "jenkins": lambda: _jenkins_stage("Store", f"                sh '{line}'\n", tmp_path),
        }[platform]()
        password = [f for f in findings if f.rule_id in ("IAM-004", "GHA-IAM-007", "JKN-IAM-002")]
        assert [f.severity for f in password] == [Severity.CRITICAL]
        assert password[0].remediation.startswith("Change the password now")

    @pytest.mark.parametrize("line", [
        "docker login -u gitlab-ci-token -p $CI_JOB_TOKEN $CI_REGISTRY",
        'docker login -u "$CI_REGISTRY_USER" -p "$CI_REGISTRY_PASSWORD" "$CI_REGISTRY"',
        "docker login ghcr.io -u x -p ${{ secrets.GITHUB_TOKEN }}",
    ])
    def test_job_token_is_low(self, line):
        found = sp.registry_password_on_command_line(line)
        assert found is not None and found.job_token and not found.literal

    def test_job_token_finding(self, tmp_path):
        found = [f for f in _gitlab(
            "build:\n  script:\n    - docker login -u gitlab-ci-token -p $CI_JOB_TOKEN $CI_REGISTRY\n", tmp_path,
        ) if f.rule_id == "IAM-004"]
        assert [f.severity for f in found] == [Severity.LOW]
        assert "stops working when the job ends" in found[0].description

    @pytest.mark.parametrize("line", [
        "docker login -u testuser -p testpassword localhost:5000",
        "docker login -u testuser -p testpassword 127.0.0.1:5000",
        "docker run -p 8080:80 myimage login",
    ])
    def test_not_a_registry_credential(self, line):
        assert sp.registry_password_on_command_line(line) is None

    def test_text_names_the_tool_that_was_found(self, tmp_path):
        found = [f for f in _gitlab(
            "build:\n  script:\n    - helm registry login --password $HELM_PASS registry.example.com\n", tmp_path,
        ) if f.rule_id == "IAM-004"]
        assert "`helm registry login`" in found[0].description
        assert "helm registry login" in found[0].remediation
        assert "Docker itself" not in found[0].description


class TestScanRuleReview:
    @pytest.mark.parametrize("name", ["audit-log-export", "security-notify", "license-scan", "sonar-scan"])
    def test_a_job_name_alone_is_not_enough(self, name, tmp_path):
        text = f"{name}:\n  script:\n    - ./run.sh\n  allow_failure: true\n"
        assert "PIPE-005" not in _rule_ids(_gitlab(text, tmp_path))

    @pytest.mark.parametrize("name", ["container-scan", "scan_image", "semgrep-sast", "secret_detection", "npm-audit"])
    def test_a_scanner_name_is_reported_and_says_it_goes_by_the_name(self, name, tmp_path):
        text = f"{name}:\n  script:\n    - ./run.sh\n  allow_failure: true\n"
        found = [f for f in _gitlab(text, tmp_path) if f.rule_id == "PIPE-005"]
        assert len(found) == 1
        assert found[0].description.startswith(f"Job `{name}` is named as a security scan")

    def test_a_scan_in_the_script_is_stated_as_a_scan(self, tmp_path):
        text = "check:\n  script:\n    - trivy image --exit-code 1 app\n  allow_failure: true\n"
        found = [f for f in _gitlab(text, tmp_path) if f.rule_id == "PIPE-005"]
        assert found[0].description.startswith("A security scan runs at `check`")
        assert found[0].remediation.startswith("Remove `allow_failure: true` from the job")

    def test_job_that_hands_its_report_to_gitlab_is_not_reported(self, tmp_path):
        text = (
            "container_scanning:\n  script:\n    - trivy image --format json --output r.json app\n"
            "  allow_failure: true\n  artifacts:\n    reports:\n      container_scanning: r.json\n"
        )
        assert "PIPE-005" not in _rule_ids(_gitlab(text, tmp_path))

    def test_allow_failure_on_one_rule_only_is_not_a_pass_for_every_run(self, tmp_path):
        some = (
            "scan_image:\n  script:\n    - trivy image --exit-code 1 app\n  rules:\n"
            "    - if: $CI_MERGE_REQUEST_ID\n      allow_failure: true\n    - if: $CI_COMMIT_BRANCH\n"
        )
        every = (
            "scan_image:\n  script:\n    - trivy image --exit-code 1 app\n  rules:\n"
            "    - if: $CI_MERGE_REQUEST_ID\n      allow_failure: true\n"
            "    - if: $CI_COMMIT_BRANCH\n      allow_failure: true\n    - when: never\n"
        )
        assert "PIPE-005" not in _rule_ids(_gitlab(some, tmp_path))
        found = [f for f in _gitlab(every, tmp_path) if f.rule_id == "PIPE-005"]
        assert [f.evidence for f in found] == ["rules: allow_failure: true"]

    @pytest.mark.parametrize("line,flag", [
        ("checkov -d . --soft-fail", "--soft-fail"),
        ("bandit -r src --exit-zero", "--exit-zero"),
        ("trivy image --exit-code 0 app", "--exit-code 0"),
    ])
    def test_scanner_told_not_to_fail(self, line, flag, tmp_path):
        found = [f for f in _gitlab(f"check:\n  script:\n    - {line}\n", tmp_path) if f.rule_id == "PIPE-005"]
        assert len(found) == 1
        assert f"`{flag}` tells the scanner to pass" in found[0].description
        assert found[0].remediation.startswith(f"Remove `{flag}` from the command")

    def test_advice_names_the_mask_that_was_found(self, tmp_path):
        found = [f for f in _gitlab("check:\n  script:\n    - trivy fs . || exit 0\n", tmp_path)
                 if f.rule_id == "PIPE-005"]
        assert "followed by `|| exit 0`" in found[0].description
        assert found[0].remediation.startswith("Remove `|| exit 0` from the line")
        assert "|| true" not in found[0].remediation

    def test_github_evidence_names_the_step(self, tmp_path):
        text = _with("github", [(
            "      - name: Scan the image\n        run: |",
            "      - name: Scan the image\n        continue-on-error: true\n        run: |",
        )])
        found = [f for f in _scan_text("github", text, tmp_path) if f.rule_id == "GHA-PIPE-006"]
        assert found[0].evidence == 'continue-on-error: true (step "Scan the image")'
        assert found[0].remediation.startswith("Remove `continue-on-error: true` from the step")


class TestSshSettingOutsideAScript:
    def test_gitlab_variables(self, tmp_path):
        text = 'variables:\n  ANSIBLE_HOST_KEY_CHECKING: "False"\ndeploy:\n  script:\n    - ansible-playbook site.yml\n'
        found = [f for f in _gitlab(text, tmp_path) if f.rule_id == "PIPE-007"]
        assert [(f.location, f.evidence) for f in found] == [("global.variables", "ANSIBLE_HOST_KEY_CHECKING: False")]

    def test_github_env(self, tmp_path):
        env = 'env:\n  GIT_SSH_COMMAND: "ssh -o StrictHostKeyChecking=no"\n'
        found = [f for f in _gha("git clone git@host.example.com:repo.git", tmp_path, env) if f.rule_id == "GHA-PIPE-008"]
        assert [f.location for f in found] == ["env"]

    def test_jenkins_environment_and_ssh_steps_plugin(self, tmp_path):
        environment = "    environment {\n        ANSIBLE_HOST_KEY_CHECKING = 'False'\n    }\n"
        steps = (
            "                script {\n                    def remote = [:]\n"
            "                    remote.allowAnyHosts = true\n                    sshCommand remote: remote, command: 'ls'\n"
            "                }\n"
        )
        found = [f for f in _jenkins_stage("Copy", steps, tmp_path, environment=environment)
                 if f.rule_id == "JKN-PIPE-004"]
        assert {(f.location, f.evidence) for f in found} == {
            ("pipeline.environment", "ANSIBLE_HOST_KEY_CHECKING = False"),
            ("stage[Copy].steps", "allowAnyHosts = true"),
        }


class TestPushReview:
    def test_tag_held_in_a_variable_that_the_file_sets(self, tmp_path):
        latest = 'variables:\n  TAG: latest\nstore:\n  script:\n    - docker push "$IMAGE:$TAG"\n'
        commit = 'variables:\n  TAG: $CI_COMMIT_SHA\nstore:\n  script:\n    - docker push "$IMAGE:$TAG"\n'
        unset = 'store:\n  script:\n    - docker push "$IMAGE:$TAG"\n'
        assert "ART-004" in _rule_ids(_gitlab(latest, tmp_path))
        assert "ART-004" not in _rule_ids(_gitlab(commit, tmp_path))
        assert "ART-004" not in _rule_ids(_gitlab(unset, tmp_path))

    def test_build_push_action_that_pushes_through_outputs(self, tmp_path):
        step = (
            "      - uses: docker/build-push-action@0123456789abcdef0123456789abcdef01234567\n"
            "        with:\n          outputs: type=registry\n          tags: ghcr.io/example/shop:latest\n"
        )
        anchor = "      - name: Push the image to the registry\n"
        text = _with("github", [(anchor, step + anchor)])
        assert "GHA-ART-001" in _rule_ids(_scan_text("github", text, tmp_path))

    def test_text_names_the_tag_that_was_pushed(self, tmp_path):
        found = [f for f in _gitlab('store:\n  script:\n    - docker push "$IMAGE:stable"\n', tmp_path)
                 if f.rule_id == "ART-004"]
        assert "the tag `stable`" in found[0].description
        assert "Keep `stable` as a second tag" in found[0].remediation
        assert "latest" not in found[0].remediation


class TestDockerInDockerReview:
    def test_variable_on_the_service_itself(self, tmp_path):
        text = (
            'build:\n  services:\n    - name: docker:dind\n      variables:\n        DOCKER_TLS_CERTDIR: ""\n'
            "  script:\n    - docker build .\n"
        )
        found = [f for f in _gitlab(text, tmp_path) if f.rule_id == "RUN-004"]
        assert [f.location for f in found] == ["build"]

    def test_client_setting_is_not_stated_as_the_daemon_setting(self, tmp_path):
        text = (
            "services:\n  - docker:dind\nvariables:\n  DOCKER_HOST: tcp://docker:2375\n"
            "build:\n  script:\n    - docker build .\n"
        )
        found = [f for f in _gitlab(text, tmp_path) if f.rule_id == "RUN-004"]
        assert "client is pointed at port 2375" in found[0].description
        assert "turns its TLS off" not in found[0].description
        assert "remove `DOCKER_HOST: tcp://docker:2375`" in found[0].remediation


class TestSecretForEveryJobReview:
    def test_one_finding_for_the_block_with_every_name(self, tmp_path):
        findings = [f for f in _scan(  # the weak fixture sets two keys
            "github", WEAK["github"]) if f.rule_id == "GHA-IAM-008"]
        assert len(findings) == 1
        assert findings[0].evidence == "env: AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY"
        assert "are long-lived cloud keys" in findings[0].description

    def test_every_secret_at_once(self, tmp_path):
        env = "env:\n  ALL: ${{ toJSON(secrets) }}\n"
        assert "GHA-IAM-008" in _rule_ids(_gha("make", tmp_path, env))


class TestJenkinsReleaseReview:
    WHEN = "            when { branch 'main' }\n"

    def _dep(self, name, steps, tmp_path, directives=""):
        return [f for f in _jenkins_stage(name, steps, tmp_path, directives) if f.rule_id == "JKN-DEP-001"]

    @pytest.mark.parametrize("name,command", [
        ("Deploy", "mvn -B deploy"),
        ("Deploy", "./gradlew publish"),
        ("Deploy to Nexus", "./upload.sh"),
        ("Deploy Artifacts", "./upload.sh"),
        ("Deploy Docs", "./publish-docs.sh"),
        ("Promote to Artifactory", "./promote.sh"),
        ("Release", "npm publish"),
    ])
    def test_storing_a_build_is_not_a_release(self, name, command, tmp_path):
        assert self._dep(name, f"                sh '{command}'\n", tmp_path, self.WHEN) == []

    @pytest.mark.parametrize("name", [
        "Build and Deploy", "Deploy latest", "Test and Deploy", "Deploy image to production", "Production",
    ])
    def test_these_do_release(self, name, tmp_path):
        assert len(self._dep(name, "                sh './deploy.sh'\n", tmp_path)) == 1

    def test_input_after_the_work_is_not_an_approval(self, tmp_path):
        steps = "                sh './deploy.sh'\n                input 'Was that right?'\n"
        assert len(self._dep("Deploy", steps, tmp_path)) == 1

    def test_input_before_the_work_is(self, tmp_path):
        steps = "                input 'Release?'\n                sh './deploy.sh'\n"
        assert self._dep("Deploy", steps, tmp_path) == []

    def test_the_word_input_in_an_echo_is_not_a_step(self, tmp_path):
        steps = "                echo 'no input (auto)'\n                sh './deploy.sh'\n"
        assert len(self._dep("Deploy", steps, tmp_path)) == 1

    def test_advice_fits_what_the_stage_has(self, tmp_path):
        without = self._dep("Deploy", "                sh './deploy.sh'\n", tmp_path)[0]
        with_when = self._dep("Deploy", "                sh './deploy.sh'\n", tmp_path, self.WHEN)[0]
        assert "beforeInput true" in without.remediation
        assert "beforeInput" not in with_when.remediation
        for finding in (without, with_when):
            assert "is named like a release" in finding.description
            assert "outside the file is not seen" in finding.description
            assert "submitter" in finding.remediation


class TestNewRulesReadPipelineWideScripts:
    def test_new_script_rules_read_pipeline_wide_scripts(self, tmp_path):
        text = (
            "before_script:\n  - ssh -o StrictHostKeyChecking=no deploy@host.example.com true\n"
            "build:\n  script:\n    - make\n"
        )
        assert [f.location for f in _gitlab(text, tmp_path) if f.rule_id == "PIPE-007"] == ["global.before_script"]


class TestPinRulesOnScriptImages:
    @pytest.fixture
    def offline(self, tmp_path):
        cache = tmp_path / "empty-cache"
        cache.mkdir()
        return AnalysisEngine(enable_sca=True, sca_offline=True, sca_cache_dir=cache, external_engines=False)


    def test_script_image_reads_as_one_place_with_the_full_name(self, offline, tmp_path):
        text = "check:\n  script:\n    - docker run --rm aquasec/trivy:latest image app\n"
        findings = _scan_text("gitlab", text, tmp_path, offline)
        pipe = next(f for f in findings if f.rule_id == "PIPE-001")
        sca = next(f for f in findings if f.rule_id == "SCA-PIN-002")
        assert pipe.name == "Unpinned Docker Image in Script"
        assert pipe.evidence == sca.evidence == "script image: aquasec/trivy:latest"
        assert sca.location == "job[check].script"
        assert "`aquasec/trivy:latest`" in sca.description
        assert "docker pull aquasec/trivy:<version>" in sca.remediation
        assert "in the command that runs it" in sca.remediation

    def test_tagged_script_image_gets_the_digest_nudge(self, offline, tmp_path):
        findings = _scan_text("gitlab", "check:\n  script:\n    - docker run --rm node:24 npm test\n", tmp_path, offline)
        assert [(f.location, f.evidence) for f in findings if f.rule_id == "SCA-PIN-001"] == [
            ("job[check].script", "script image: node:24"),
        ]


def test_rule_counts_stated_in_the_documentation():
    from ciguard.analyzer.gha_rules import GHA_RULES
    from ciguard.analyzer.jenkins_rules import JENKINS_RULES
    from ciguard.analyzer.rules import RULES
    sca_ids = set(__import__("re").findall(
        r'rule_id="(SCA-[A-Z]+-\d+)"|"(SCA-EOL-00\d)"',
        (Path(__file__).parent.parent / "src" / "ciguard" / "analyzer" / "sca_rules.py").read_text(),
    ))
    sca_ids = {a or b for a, b in sca_ids}
    assert (len(RULES), len(GHA_RULES), len(JENKINS_RULES)) == (25, 21, 13)
    assert len(sca_ids) == 8, sorted(sca_ids)
    assert len(RULES) + len(GHA_RULES) + len(JENKINS_RULES) + len(sca_ids) == 67
    readme = (Path(__file__).parent.parent / "README.md").read_text()
    assert "GitLab CI (25 rules)" in readme and "GitHub Actions (21 rules" in readme
    assert "**67 deterministic security rules**" in readme


def test_line_length_limit_stated_in_the_changelog():
    assert sp.MAX_LINE_CHARS == 16_384
    changelog = (Path(__file__).parent.parent / "CHANGELOG.md").read_text()
    assert "16,384" in changelog


# ---------------------------------------------------------------------------
# Hostile input, odd input, and the shell forms the first version misread
# ---------------------------------------------------------------------------

class TestCostOnHostileInput:
    """The GitHub App scans files that their authors choose. None of
    these may take time out of proportion to the size of the input. The
    limits are loose on purpose: each case took minutes or hours before
    it was corrected, and milliseconds after."""

    def _timed(self, call, limit=2.0):
        import time
        start = time.perf_counter()
        result = call()
        assert time.perf_counter() - start < limit
        return result

    def test_expressions_that_are_never_closed(self):
        self._timed(lambda: sp.pushed_image_from_ref("${{" * 40_000))
        self._timed(lambda: sp.line_facts("docker run " + "${{" * 5_000 + " test"))

    def test_command_substitutions_that_are_never_closed(self):
        self._timed(lambda: sp.line_facts("docker run " + "$(" * 5_000 + " test"))
        self._timed(lambda: sp.line_facts("docker run " + "`" * 15_001 + " test"))

    def test_a_line_continued_for_ever(self):
        assert self._timed(lambda: sp.logical_lines("a\\\n" * 300_000)) == []

    def test_a_line_over_the_limit_is_left_out_and_the_next_one_is_read(self):
        script = "echo " + "x" * sp.MAX_LINE_CHARS + "\ndocker run --rm node:16 npm test\n"
        assert sp.logical_lines(script) == ["docker run --rm node:16 npm test"]

    def test_long_lines_are_not_kept_in_memory(self):
        sp.forget_lines()
        sp.line_facts("docker run --rm node:16 npm test " + "x" * 600)
        assert sp._cached_facts.cache_info().currsize == 0
        sp.line_facts("docker run --rm node:16 npm test")
        assert sp._cached_facts.cache_info().currsize == 1
        sp.forget_lines()
        assert sp._cached_facts.cache_info().currsize == 0

    def test_the_engine_lets_go_of_what_it_kept(self, tmp_path):
        _gitlab("build:\n  script:\n    - docker run --rm node:16 npm test\n", tmp_path)
        assert sp._cached_facts.cache_info().currsize == 0


class TestMaskingReview:
    def test_password_option_given_twice(self):
        masked = sp.mask_registry_passwords("docker login -u ci -p one -p hunter2 registry.example.com")
        assert "one" not in masked.replace("registry", "") and "hunter2" not in masked

    @pytest.mark.parametrize("line", [
        "sshpass -p hunter2secret ssh -o StrictHostKeyChecking=no deploy@host.example.com true",
        "skopeo copy --dest-creds ci:hunter2secret oci-archive:x.tar docker://registry.example.com/app:latest",
    ])
    def test_other_passwords_on_a_line_that_a_script_rule_shows(self, line, tmp_path):
        findings = _gitlab(f"release:\n  script:\n    - {line}\n", tmp_path)
        assert findings, "a rule must report this line"
        for finding in findings:
            assert "hunter2secret" not in finding.evidence

    def test_a_reference_is_left_as_it_is(self):
        line = 'sshpass -p "$SSH_PASS" ssh deploy@host.example.com true'
        assert sp.mask_registry_passwords(line) == line


class TestInputThatIsNotValid:
    """Not valid for the platform, but it scanned before and must still
    scan: one odd value must not make the file unreadable or silence a rule."""


    def test_github_tags_and_labels_that_are_not_text(self, tmp_path):
        text = (
            "name: x\non: push\npermissions:\n  contents: read\njobs:\n  a:\n"
            "    runs-on:\n      labels: 7\n    steps:\n"
            "      - uses: docker/build-push-action@0123456789abcdef0123456789abcdef01234567\n"
            "        with:\n          push: true\n          tags: [null, 'registry.example.com/a/b:1.0']\n"
        )
        findings = _scan_text("github", text, tmp_path)
        assert all("None" not in f.evidence for f in findings)
        assert "GHA-ART-001" not in _rule_ids(findings)


def test_a_renamed_job_is_read_again():
    from ciguard.analyzer.rules import rule_pipe_007
    from ciguard.models.pipeline import Job, Pipeline
    pipeline = Pipeline(jobs=[Job(name="old", script=["ssh -o StrictHostKeyChecking=no host true"])])
    assert [f.location for f in rule_pipe_007(pipeline)] == ["old"]
    pipeline.jobs[0].name = "new"
    assert [f.location for f in rule_pipe_007(pipeline)] == ["new"]


class TestShellFormsReview:
    @pytest.mark.parametrize("line,images,masked", [
        ("docker run --rm -v $(pwd):/src aquasec/trivy:latest fs /src || true",
         ["aquasec/trivy:latest"], [("scan", "|| true")]),
        ("docker run --rm -v `pwd`:/src aquasec/trivy:latest fs /src || true",
         ["aquasec/trivy:latest"], [("scan", "|| true")]),
        ("(cd tests && pytest) || true", [], [("test", "|| true")]),
        ("echo '### tests' && pytest || true", [], [("test", "|| true")]),
        ("npm t || true", [], [("test", "|| true")]),
        ("trivy fs . || true # known noisy", [], [("scan", "|| true")]),
    ])
    def test_found(self, line, images, masked):
        facts = sp.line_facts(line)
        assert list(facts.images) == images
        assert list(facts.masked) == masked

    @pytest.mark.parametrize("line", [
        "command -v trivy >/dev/null || echo 'trivy missing'",   # asks if the tool exists
        "pytest || (echo 'tests failed'; exit 1)",               # the group does fail
        "pytest || { echo 'tests failed'; exit 1; }",
    ])
    def test_not_an_ignored_check(self, line):
        assert list(sp.line_facts(line).masked) == []

    def _mutable(self, lines):
        pushes = [("job", line, image) for line in lines for image in sp.pushed_images(line)]
        return [image.ref for _, _, image in sp.mutable_only(pushes, MUTABLE_TAGS)]

    def test_one_repository_however_its_variable_is_written(self):
        lines = ["docker push ${CI_REGISTRY_IMAGE}:${CI_COMMIT_SHA}", "docker push $CI_REGISTRY_IMAGE:latest"]
        assert self._mutable(lines) == []

    @pytest.mark.parametrize("line", [
        "docker push registry.example.com/app:`cat VERSION`",
        "docker push registry.example.com/app:$(cat VERSION)",
    ])
    def test_tag_from_a_command_is_not_a_mutable_tag(self, line):
        assert self._mutable([line]) == []


class TestGitLabJobNamesReview:
    @pytest.mark.parametrize("name", ["deploy-integration", "deploy_test", ".test-template", "integration"])
    def test_not_a_test_job_by_its_name(self, name, tmp_path):
        text = f"{name}:\n  script:\n    - ./run.sh\n  allow_failure: true\n"
        assert "PIPE-006" not in _rule_ids(_gitlab(text, tmp_path))

    def test_a_hidden_job_with_a_test_in_its_script_is_still_reported(self, tmp_path):
        text = ".test-template:\n  script:\n    - pytest -q\n  allow_failure: true\n"
        assert "PIPE-006" in _rule_ids(_gitlab(text, tmp_path))


def test_scripted_pipeline_with_the_question_between_two_stages(tmp_path):
    text = (
        "node('build') {\n    stage('Build') {\n        sh 'make'\n    }\n"
        "    input message: 'Deploy?'\n"
        "    stage('Deploy') {\n        sh './deploy.sh'\n    }\n}\n"
    )
    assert "JKN-DEP-001" not in _rule_ids(_scan_text("jenkins", text, tmp_path))


def test_image_built_by_an_action_is_the_workflows_own(tmp_path):
    text = (
        "name: x\non: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n"
        "      - uses: docker/build-push-action@0123456789abcdef0123456789abcdef01234567\n"
        "        with:\n          load: true\n          tags: myapp:latest\n"
        "      - run: docker run --rm myapp:latest pytest\n"
    )
    assert "GHA-PIPE-001" not in _rule_ids(_scan_text("github", text, tmp_path))


class TestDockerInDockerOverrides:
    def test_job_that_sets_tls_back_on_is_not_reported(self, tmp_path):
        text = (
            'variables:\n  DOCKER_TLS_CERTDIR: ""\n'
            'build:\n  services:\n    - docker:dind\n  variables:\n    DOCKER_TLS_CERTDIR: "/certs"\n'
            "  script:\n    - docker build .\n"
        )
        assert "RUN-004" not in _rule_ids(_gitlab(text, tmp_path))

    def test_tls_turned_off_by_the_service_command(self, tmp_path):
        text = (
            'build:\n  services:\n    - name: docker:dind\n      command: ["--tls=false"]\n'
            "  script:\n    - docker build .\n"
        )
        found = [f for f in _gitlab(text, tmp_path) if f.rule_id == "RUN-004"]
        assert [(f.location, f.evidence) for f in found] == [("build", "command: --tls=false")]
        assert "remove `--tls=false`" in found[0].remediation


def test_github_failure_that_a_later_step_reads_is_not_ignored(tmp_path):
    steps = (
        "      - id: t\n        continue-on-error: true\n        run: npm test\n"
        "      - run: ./collect-logs.sh\n"
        "{last}"
    )
    head = "name: x\non: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps:\n"
    read = head + steps.format(last="      - if: steps.t.outcome == 'failure'\n        run: exit 1\n")
    unread = head + steps.format(last="      - run: echo done\n")
    assert "GHA-PIPE-007" not in _rule_ids(_scan_text("github", read, tmp_path))
    assert "GHA-PIPE-007" in _rule_ids(_scan_text("github", unread, tmp_path))
