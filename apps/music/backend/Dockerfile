# syntax=docker/dockerfile:1

# Debian-source FFmpeg rebuilt WITHOUT librist (Issue #150) and WITHOUT libxml2, libbluray, librsvg, SDL2 and OpenGL (Issue #76,
# CVE-2026-6653). Same signed Debian source package (apt-get source verifies the archive signatures); only those configure flags
# and their -dev build dependencies are removed, version suffix +fdm1. Removes librist4, libmbedcrypto16 (CVE-2026-115490/-116375),
# libcjson1, libxml2 and everything only they pulled in (librsvg2, libbluray2, libsdl2, mesa/libllvm19, gdk-pixbuf, shared-mime-info)
# from the runtime closure; package names and every audio/video codec, demuxer, muxer and protocol the applications use are
# unchanged. Dropped: DASH/IMF demuxers (XML), SVG decoder, bluray protocol, SDL/OpenGL output devices, and (Issue #76, 0.16.0) libssh,
# libpulse, xlib/xcb, vdpau, librabbitmq, fontconfig, openjpeg, libass, libzmq and pocketsphinx, which pulled krb5, sndfile, dbus and the libzmq/libass/sphinxbase stacks and, in 0.18.0, libtheora (encoder only; the native Theora decoder stays) with the cairo/X11/fontconfig/expat closure it pulled in, plus the setts bitstream filter. The runtime stage asserts
# FFmpeg filters are an allowlist (Issue #76, 0.17.0): --disable-filters plus the 19 filters ffmpeg/ffprobe insert for the applications' own
# commands (see security/ffmpeg-filter-allowlist.txt); the runtime stage fails if `ffmpeg -filters` differs from that list. OpenCL and glslang (Vulkan shader compiler, filters only) are disabled.
# the result and fails closed. --disable-vdpau drops six public VDPAU symbols (av_vdpau_*, av_alloc_vdpaucontext), which are removed from the libavcodec symbols template (dpkg-gensymbols stays a hard check for every other symbol).
FROM python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS ffmpeg-builder
RUN set -eux; \
    sed 's/^Types: deb$/Types: deb-src/' /etc/apt/sources.list.d/debian.sources > /etc/apt/sources.list.d/debian-src.sources; \
    dpkg-query -W -f='builder-package ${Package} ${Version}\n' apt libapt-pkg7.0; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' apt)" ge '3.0.4'; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libapt-pkg7.0)" ge '3.0.4'; \
    apt-get -o Acquire::Retries=3 update; \
    apt-get -o Acquire::Retries=3 install -y --no-install-recommends build-essential devscripts dpkg-dev fakeroot ca-certificates; \
    apt-get -o Acquire::Retries=3 build-dep -y ffmpeg; \
    mkdir /build /out; cd /build; \
    apt-get -o Acquire::Retries=3 source ffmpeg; \
    cd ffmpeg-*/; \
    version="$(dpkg-parsechangelog -S Version)"; \
    dpkg --compare-versions "$version" ge '7:7.1.6-0+deb13u1'; \
    sed -i -e '/--enable-librist/d' -e 's/--enable-\(libtheora\|libxml2\|libbluray\|librsvg\|sdl2\|opengl\|libssh\|libpulse\|librabbitmq\|libfontconfig\|libopenjpeg\|libass\|libzmq\|pocketsphinx\)\b/--disable-\1/' -e 's/^CONFIG += --disable-sndio$/& --disable-xlib --disable-libxcb --disable-vdpau --disable-bsf=setts/' debian/rules; \
    sed -i -e '/^ librist-dev/d' -e '/^ libtheora-dev/d' -e '/^ libxml2-dev/d' -e '/^ libbluray-dev/d' -e '/^ librsvg2-dev/d' -e '/^ libsdl2-dev/d' -e '/^ libgl-dev/d' -e '/^ libssh-dev/d' -e '/^ libpulse-dev/d' -e '/^ librabbitmq-dev/d' -e '/^ libfontconfig-dev/d' -e '/^ libopenjp2-7-dev/d' -e '/^ libxcb[a-z0-9-]*-dev/d' -e '/^ libxv-dev/d' -e '/^ libass-dev/d' -e '/^ libzmq3-dev/d' -e '/^ libpocketsphinx-dev/d' -e '/^ libvdpau-dev/d' debian/control; \
    sed -i -e '/ av_vdpau_/d' -e '/ av_alloc_vdpaucontext@/d' debian/libavcodec61.symbols.in; \
    sed -i -e 's/--enable-\(opencl\|libglslang\)\b/--disable-\1/' -e '/^CONFIG += --disable-sndio/a CONFIG += --disable-filters --enable-filter=aformat,anull,aresample,atrim,color,crop,format,hflip,null,rotate,scale,sine,transpose,trim,vflip' debian/rules; \
    grep -q -- '--disable-filters --enable-filter=aformat,anull,aresample,atrim,color,crop,format,hflip,null,rotate,scale,sine,transpose,trim,vflip$' debian/rules; \
    grep -q -- '--disable-opencl' debian/rules; grep -q -- '--disable-libglslang' debian/rules; ! grep -n -E -- '--enable-(opencl|libglslang)' debian/rules; \
    grep -q -- '--disable-xlib --disable-libxcb --disable-vdpau --disable-bsf=setts' debian/rules; grep -q -- '--disable-libtheora' debian/rules; \
    ! grep -n -i -E 'enable-(librist|libtheora|libxml2|libbluray|librsvg|sdl2|opengl|libssh|libpulse|librabbitmq|libfontconfig|libopenjpeg|libass|libzmq|pocketsphinx)' debian/rules; \
    ! grep -n -i -E '^ (librist|libtheora|libxml2|libbluray|librsvg2|libsdl2|libgl|libssh|libpulse|librabbitmq|libfontconfig|libopenjp2-7|libxv|libass|libzmq3|libpocketsphinx|libvdpau|libxcb[a-z0-9-]*)-dev' debian/control; \
    dch --force-bad-version --newversion "${version}+fdm1" --distribution trixie 'Rebuild without librist, libtheora, libxml2, libbluray, librsvg, sdl2, opengl, libssh, libpulse, xlib/xcb, vdpau, librabbitmq, fontconfig, openjpeg, libass, libzmq and pocketsphinx (Fox Den Media Issues #150, #76).'; \
    DEB_BUILD_OPTIONS="nocheck nodoc noautodbgsym parallel=$(nproc)" dpkg-buildpackage -b -uc -us -j"$(nproc)"; \
    cd /build; \
    cp ffmpeg_*.deb libavcodec[0-9]*.deb libavdevice[0-9]*.deb libavfilter[0-9]*.deb libavformat[0-9]*.deb libavutil[0-9]*.deb libpostproc[0-9]*.deb libswresample[0-9]*.deb libswscale[0-9]*.deb /out/; \
    ls -l /out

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

# Debian 13 Trixie (Issue #152, parent #76). Signed APT only (Signed-By debian-archive-keyring); every upgrade is narrow and fail closed:
# the minimums are the reviewed fixed versions (OpenSSL CVE-2026-84782/-107494/-124709, zstd CVE-2026-124851, zlib CVE-2026-85091,
# PAM CVE-2025-6020, glibc CVE-2026-136270, shadow CVE-2026-150246, util-linux 2.41.5). A stale mirror fails the build.
RUN --mount=type=bind,from=ffmpeg-builder,source=/out,target=/ffmpeg-debs \
    test "${APP_UID}" -gt 0 \
    && test "${APP_GID}" -gt 0 \
    && apt-get -o Acquire::Retries=0 update \
    && apt-get -o Acquire::Retries=0 install -y --no-install-recommends --only-upgrade apt libapt-pkg7.0 \
    && apt-get install -y --no-install-recommends ca-certificates /ffmpeg-debs/*.deb \
    && apt-get -o Acquire::Retries=0 install -y --no-install-recommends --only-upgrade openssl libssl3t64 openssl-provider-legacy libpam0g libpam-modules libpam-modules-bin libpam-runtime libzstd1 zlib1g libc6 libc-bin login.defs passwd bsdutils libblkid1 libmount1 libsmartcols1 libuuid1 liblastlog2-2 mount util-linux util-linux-extra \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' apt)" ge '3.0.4' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libapt-pkg7.0)" ge '3.0.4' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' openssl)" ge '3.5.10-1~deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libssl3t64)" ge '3.5.10-1~deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' openssl-provider-legacy)" ge '3.5.10-1~deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libpam0g)" ge '1.7.0-5' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libpam-modules)" ge '1.7.0-5' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libpam-modules-bin)" ge '1.7.0-5' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libpam-runtime)" ge '1.7.0-5' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libzstd1)" ge '1.5.7+dfsg-1+deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' zlib1g)" ge '1:1.3.dfsg+really1.3.1-1+deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libc6)" ge '2.41-12+deb13u6' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libc-bin)" ge '2.41-12+deb13u6' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' login.defs)" ge '1:4.17.5-0+deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' passwd)" ge '1:4.17.5-0+deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' bsdutils)" ge '1:2.41.5-0+deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libblkid1)" ge '2.41.5-0+deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libmount1)" ge '2.41.5-0+deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libsmartcols1)" ge '2.41.5-0+deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libuuid1)" ge '2.41.5-0+deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' liblastlog2-2)" ge '2.41.5-0+deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' mount)" ge '2.41.5-0+deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' util-linux)" ge '2.41.5-0+deb13u1' \
    && dpkg --compare-versions "$(dpkg-query -W -f='${Version}' ffmpeg)" ge '7:7.1.6-0+deb13u1+fdm1' \
    && test "$(dpkg-query -W -f='${Version}\n' ffmpeg libavformat61 libavcodec61 | grep -c -- '+fdm1$')" = 3 \
    && ! { dpkg-query -W -f='${Package} ${Status}\n' 'librist*' 'libmbed*' 'libcjson*' 'libxml2*' 'libbluray*' 'librsvg*' 'libsdl2*' 'libllvm*' 'libssh-*' 'libssh2*' 'libpulse*' 'librabbitmq*' 'libopenjp2*' 'libass[0-9]*' 'libzmq*' 'libvdpau*' 'libsphinxbase*' 'libpocketsphinx*' 'libkrb5*' 'libgssapi-krb5*' 'libk5crypto*' 'libtheora*' 'libcairo*' 2>/dev/null | grep -q 'install ok installed'; } \
    && test "$(ffmpeg -hide_banner -filters | awk '$1 ~ /^[TSC.][TSC.][TSC.]$/ && $2 != "=" {print $2}' | sort | tr '\n' ' ')" = "abuffer abuffersink aformat anull aresample atrim buffer buffersink color crop format hflip null rotate scale sine transpose trim vflip " \
    && ! ffmpeg -hide_banner -bsfs | grep -qx setts \
    && ! ffmpeg -hide_banner -encoders | grep -qw libtheora \
    && ffmpeg -hide_banner -decoders | grep -qw theora \
    && dpkg-query -W -f='installed-package ${Package} ${Version}\n' apt libapt-pkg7.0 openssl libssl3t64 openssl-provider-legacy libpam0g libpam-modules libpam-modules-bin libpam-runtime libzstd1 zlib1g libc6 libc-bin login.defs passwd bsdutils libblkid1 libmount1 libsmartcols1 libuuid1 liblastlog2-2 mount util-linux \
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
