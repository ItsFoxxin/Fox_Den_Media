# EXPERIMENT #150 (DO NOT MERGE, adoption NOT authorized). Throw-away "apt layer" images used only to compare
# FFmpeg dependency closures and scanner identities. This is NOT a production Dockerfile.
# ARG FFMPEG_MODE=apt   -> distribution ffmpeg exactly as the first-party Dockerfiles install it
# ARG FFMPEG_MODE=local -> the librist-free .deb files built by build_ffmpeg_without_librist.sh (debs/ in context)
ARG BASE
FROM ${BASE}
ARG FFMPEG_MODE=apt
COPY debs/ /tmp/debs/
RUN apt-get -o Acquire::Retries=2 update \
    && if [ "${FFMPEG_MODE}" = local ]; then \
         apt-get install -y --no-install-recommends ca-certificates openssl \
           /tmp/debs/ffmpeg_*.deb /tmp/debs/libavcodec[0-9]*.deb /tmp/debs/libavdevice[0-9]*.deb \
           /tmp/debs/libavfilter[0-9]*.deb /tmp/debs/libavformat[0-9]*.deb /tmp/debs/libavutil[0-9]*.deb \
           /tmp/debs/libpostproc[0-9]*.deb /tmp/debs/libswresample[0-9]*.deb /tmp/debs/libswscale[0-9]*.deb; \
       else apt-get install -y --no-install-recommends ca-certificates openssl ffmpeg; fi \
    && rm -rf /var/lib/apt/lists/* /tmp/debs
