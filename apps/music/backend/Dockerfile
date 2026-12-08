# syntax=docker/dockerfile:1

FROM python:3.12.15-slim-bookworm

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
    && apt-get -o Acquire::Retries=0 install -y --no-install-recommends --only-upgrade apt libapt-pkg6.0 \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' apt)" ge '2.6.2' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libapt-pkg6.0)" ge '2.6.2' \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        ffmpeg \
    && apt-get install -y --no-install-recommends --only-upgrade openssl libssl3 libpam0g libpam-modules libpam-modules-bin libpam-runtime libzstd1 zlib1g \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' openssl)" ge '3.0.22-1~deb12u2' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libssl3)" ge '3.0.22-1~deb12u2' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libpam0g)" ge '1.5.2-6+deb12u3' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libpam-modules)" ge '1.5.2-6+deb12u3' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libpam-modules-bin)" ge '1.5.2-6+deb12u3' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libpam-runtime)" ge '1.5.2-6+deb12u3' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libzstd1)" ge '1.5.4+dfsg2-5+deb12u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' zlib1g)" ge '1:1.2.13.dfsg-1+deb12u1' \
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
