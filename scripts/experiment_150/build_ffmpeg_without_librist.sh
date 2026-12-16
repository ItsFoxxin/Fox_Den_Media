#!/usr/bin/env bash
# Experimental: rebuild Debian's ffmpeg source package without librist. Runs inside a debian:<suite> container.
set -euxo pipefail
SUITE="$1"; SUFFIX="$2"
. /etc/os-release
cat > /etc/apt/sources.list.d/debian.sources <<EOF
Types: deb deb-src
URIs: http://deb.debian.org/debian
Suites: ${SUITE} ${SUITE}-updates
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb deb-src
URIs: http://deb.debian.org/debian-security
Suites: ${SUITE}-security
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
EOF
rm -f /etc/apt/sources.list
apt-get update -q
apt-get install -y -q --no-install-recommends devscripts dpkg-dev build-essential fakeroot ca-certificates
apt-get build-dep -y -q ffmpeg
mkdir -p /build && cd /build
apt-get source ffmpeg 2>&1 | tee /out/apt-source.log
cd ffmpeg-*/
sha256sum debian/rules debian/control > /out/pre-edit-sha256.txt
grep -n -i "rist" debian/rules debian/control debian/*.install debian/*.symbols debian/*.shlibs 2>/dev/null | tee /out/rist-references.txt || true
# remove librist from configure and build-deps
sed -i '/--enable-librist/d' debian/rules
sed -i '/librist-dev/d' debian/control
grep -n -i "rist" debian/rules debian/control > /out/rist-references-after.txt || true
cur=$(dpkg-parsechangelog -S Version)
dch --force-bad-version --newversion "${cur}${SUFFIX}" --distribution "${SUITE}" "EXPERIMENT #150: rebuild without librist (DO NOT ADOPT)"
export DEB_BUILD_OPTIONS="nocheck nodoc noautodbgsym parallel=$(nproc)"
dpkg-buildpackage -b -uc -us -j$(nproc) > /out/build.log 2>&1
cp /build/*.deb /build/*.buildinfo /build/*.changes /out/
ls -l /out/*.deb | tee /out/DONE
