# EXPERIMENT (Issue #76, evidence only, NOT authorized for adoption): Debian Trixie base; Bookworm-specific apt/OpenSSL guards removed.
FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ARG APP_UID=10001
ARG APP_GID=10001
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN test "$APP_UID" -gt 0 && test "$APP_GID" -gt 0 \
    && apt-get -o Acquire::Retries=0 update \
    && apt-get install -y --no-install-recommends ffmpeg ca-certificates \
    && apt-get install -y --no-install-recommends --only-upgrade openssl libssl3t64 openssl-provider-legacy libzstd1 \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libzstd1)" ge '1.5.7+dfsg-1+deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' openssl)" ge '3.5.10-1~deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libssl3t64)" ge '3.5.10-1~deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' openssl-provider-legacy)" ge '3.5.10-1~deb13u1' \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g "$APP_GID" foxden && useradd -u "$APP_UID" -g "$APP_GID" -M foxden
WORKDIR /app
COPY apps/media/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY apps/media/app/ ./app/
COPY apps/portal/src/foxden_identity/ ./foxden_identity/
COPY apps/media/VERSION ./VERSION
# NAS source copies may have mode 0700; keep application code readable by the non-root runtime.
RUN chmod -R a+rX /app
USER foxden:foxden
EXPOSE 8010
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8010", "--workers", "1", "--no-proxy-headers"]
