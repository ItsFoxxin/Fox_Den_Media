# syntax=docker/dockerfile:1
# EXPERIMENT (Issue #76, evidence only, NOT authorized for adoption): Debian Trixie base; Bookworm-specific apt/OpenSSL guards removed.

FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ARG APP_UID=10001
ARG APP_GID=10001

ENV HOME=/config \
    XDG_CACHE_HOME=/config/cache \
    PATH=/usr/local/bin:$PATH \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN test "${APP_UID}" -gt 0 \
    && test "${APP_GID}" -gt 0 \
    && apt-get -o Acquire::Retries=0 update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        ffmpeg \
    && apt-get install -y --no-install-recommends --only-upgrade openssl libssl3t64 openssl-provider-legacy libzstd1 \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libzstd1)" ge '1.5.7+dfsg-1+deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' openssl)" ge '3.5.10-1~deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libssl3t64)" ge '3.5.10-1~deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' openssl-provider-legacy)" ge '3.5.10-1~deb13u1' \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid "${APP_GID}" foxden \
    && useradd --uid "${APP_UID}" --gid "${APP_GID}" \
        --home-dir /config --no-create-home --shell /usr/sbin/nologin foxden \
    && install -d -o foxden -g foxden -m 0750 \
        /app /config /config/cache /staging /music

WORKDIR /app

COPY requirements.txt pyproject.toml README.md ./
RUN python -m pip install --no-cache-dir --requirement requirements.txt

COPY --chown=foxden:foxden src/ ./src/
COPY --chown=foxden:foxden scripts/ ./scripts/
RUN python -m pip install --no-cache-dir --no-deps .

USER foxden:foxden

EXPOSE 8000
STOPSIGNAL SIGTERM

# The wrapper imports supported *_FILE secrets, applies the configured umask,
# and immediately execs the selected service. It does not remain as a root or
# supervisor process.
ENTRYPOINT ["python", "-m", "foxden_music.healthcheck", "exec", "--"]
CMD ["foxden-music-web"]
