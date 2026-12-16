FROM python:3.12.15-slim-bookworm
ARG APP_UID=10001
ARG APP_GID=10001
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
# Debian DLA-4880-1: bootstrap APT without retry-based verification bypass.
RUN set -eu; \
    apt-get -o Acquire::Retries=0 update; \
    apt-get -o Acquire::Retries=0 install -y --no-install-recommends --only-upgrade apt libapt-pkg6.0; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' apt)" ge '2.6.2'; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libapt-pkg6.0)" ge '2.6.2'; \
    rm -rf /var/lib/apt/lists/*
# Debian Bookworm DTLS security fix (CVE-2026-84782); fail closed for stale mirrors.
RUN set -eu; \
    apt-get update; \
    apt-get install -y --no-install-recommends --only-upgrade openssl libssl3 libpam0g libpam-modules libpam-modules-bin libpam-runtime libzstd1 zlib1g libc6 libc-bin bsdutils libblkid1 libmount1 libsmartcols1 libuuid1 mount util-linux util-linux-extra login passwd; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' openssl)" ge '3.0.22-1~deb12u2'; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libssl3)" ge '3.0.22-1~deb12u2'; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libpam0g)" ge '1.5.2-6+deb12u3'; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libpam-modules)" ge '1.5.2-6+deb12u3'; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libpam-modules-bin)" ge '1.5.2-6+deb12u3'; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libpam-runtime)" ge '1.5.2-6+deb12u3'; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libzstd1)" ge '1.5.4+dfsg2-5+deb12u1'; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' zlib1g)" ge '1:1.2.13.dfsg-1+deb12u1'; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libc6)" ge '2.36-9+deb12u15'; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libc-bin)" ge '2.36-9+deb12u15'; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' bsdutils)" ge '1:2.38.1-5+deb12u4'; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libblkid1)" ge '2.38.1-5+deb12u4'; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libmount1)" ge '2.38.1-5+deb12u4'; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libsmartcols1)" ge '2.38.1-5+deb12u4'; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libuuid1)" ge '2.38.1-5+deb12u4'; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' mount)" ge '2.38.1-5+deb12u4'; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' util-linux)" ge '2.38.1-5+deb12u4'; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' util-linux-extra)" ge '2.38.1-5+deb12u4'; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' login)" ge '1:4.13.1+dfsg1-0+deb12u1'; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' passwd)" ge '1:4.13.1+dfsg1-0+deb12u1'; \
    dpkg-query -W -f='installed-package ${Package} ${Version}\n' login passwd; \
    apt-cache policy login passwd; \
    rm -rf /var/lib/apt/lists/*
RUN test "$APP_UID" -gt 0 && test "$APP_GID" -gt 0 \
    && groupadd -g "$APP_GID" foxden \
    && useradd -u "$APP_UID" -g "$APP_GID" -M foxden
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src/ ./src/
RUN pip install --no-cache-dir .
USER foxden:foxden
EXPOSE 8020
CMD ["uvicorn", "foxden_portal.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8020", "--workers", "1", "--no-proxy-headers"]
