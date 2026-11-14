# syntax=docker/dockerfile:1

FROM python:3.12-slim@sha256:f77ac9e44ae96ef2c90b8053ea08c31f8be030f824196b0ae4db6d462c84e51f

ENV HOME=/var/lib/magic-glass-box \
    LANG=C \
    LC_ALL=C \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONNOUSERSITE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install --yes --no-install-recommends docker-cli git \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 65532 mgb-runner \
    && useradd --uid 65532 --gid 65532 --no-create-home \
        --home-dir /var/lib/magic-glass-box --shell /usr/sbin/nologin mgb-runner

WORKDIR /opt/magic-glass-box
COPY README.md pyproject.toml ./
COPY schemas/ schemas/
COPY src/ src/
RUN python -m pip install --no-cache-dir . \
    && rm -rf /opt/magic-glass-box/*

LABEL io.magicglassbox.component="remote-runner-controller" \
      io.magicglassbox.protocol-version="1" \
      io.magicglassbox.runner-config-version="2"

USER 65532:65532
WORKDIR /var/lib/magic-glass-box
ENTRYPOINT ["/usr/local/bin/magic-glass-box-remote-runner"]
CMD ["controller", "--config", "/etc/magic-glass-box/remote-runner.json"]
