FROM python:3.14-slim

LABEL org.opencontainers.image.title="ciguard"
LABEL org.opencontainers.image.description="Static security auditor for CI/CD pipelines"
LABEL org.opencontainers.image.source="https://github.com/Jo-Jo98/ciguard"
LABEL org.opencontainers.image.licenses="Apache-2.0"

WORKDIR /app

# Install package + deps via pyproject.toml so the `ciguard` CLI entry point
# is available on PATH and the package is importable as `ciguard`.
COPY pyproject.toml README.md LICENSE ./
COPY src/ ./src/
COPY policies/ ./policies/
RUN pip install --no-cache-dir .

# pip has done its job, and nothing at run time installs packages. Remove it,
# and the copy ensurepip keeps to reinstall it. pip carries its own copies of
# about twenty libraries, so image scanners report their advisories against
# this image: v0.12.0 failed its release scan on CVE-2025-47273, matched to
# the `setuptools 70.3.0` entry in pip's bundled parts list (pip vendors
# `pkg_resources` from that release). To add packages, build a new image
# FROM a python base and `pip install ciguard` there.
RUN python -m pip uninstall --yes pip \
    && rm -rf "$(python -c 'import ensurepip, os; print(os.path.join(os.path.dirname(ensurepip.__file__), "_bundled"))')"

# Output volumes (writable by the non-root user we'll switch to below)
RUN mkdir -p /reports /policies-mount

# Run as a non-root user (defence-in-depth against container-runtime CVEs).
# Port 8080 is fine for non-root since it's >1024.
RUN groupadd -r ciguard && useradd -r -g ciguard -d /home/ciguard -m -s /usr/sbin/nologin ciguard \
    && chown -R ciguard:ciguard /reports /policies-mount /app
USER ciguard

EXPOSE 8080

# Default: run the web server. Override for CLI use, e.g.:
#   docker run --rm -v $PWD:/work ghcr.io/jo-jo98/ciguard \
#     ciguard scan --input /work/.gitlab-ci.yml --output /work/report.html
CMD ["uvicorn", "ciguard.web.app:app", "--host", "0.0.0.0", "--port", "8080"]
