#!/usr/bin/env bash
# EXPERIMENT #150 (DO NOT MERGE). Usage: run_evidence.sh <suite: bookworm|trixie> <base image ref> <workdir>
# Builds librist-free FFmpeg .debs from the signed Debian source package, builds baseline and candidate layer
# images, then prints identity, capability, runtime and same-DB Trivy evidence for both. Needs docker and trivy.
set -euo pipefail
SUITE=$1; BASE=$2; W=$3; HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd)
mkdir -p "$W/out" "$W/ctx/debs" "$W/res"
echo "##### build librist-free ffmpeg for $SUITE"
docker run --rm -v "$HERE/build_ffmpeg_without_librist.sh:/b.sh:ro" -v "$W/out:/out" "mirror.gcr.io/library/debian:${SUITE}-slim" /b.sh "$SUITE" "+fdm1"
cp "$W"/out/*.deb "$W/ctx/debs/"; rm -f "$W"/ctx/debs/*-dev_* "$W"/ctx/debs/*-doc_* "$W"/ctx/debs/*-extra*
sha256sum "$W"/ctx/debs/*.deb | sed "s|$W/||" | tee "$W/res/deb-sha256.txt"
cp "$HERE/Dockerfile" "$W/ctx/Dockerfile"
docker build -q --build-arg BASE="$BASE" --build-arg FFMPEG_MODE=apt   -t "exp150-$SUITE-baseline"  "$W/ctx"
docker build -q --build-arg BASE="$BASE" --build-arg FFMPEG_MODE=local -t "exp150-$SUITE-candidate" "$W/ctx"
for v in baseline candidate; do
  I="exp150-$SUITE-$v"; mkdir -p "$W/res/$v/lists"
  echo; echo "=================== $SUITE $v ($I)"
  docker run --rm -e FFMPEG_LIST_DIR=/l -v "$W/res/$v/lists:/l" -v "$HERE:/s:ro" "$I" bash /s/ffmpeg_probe.sh | tee "$W/res/$v/probe.log" | grep -v '^configuration'
  echo "##### runtime probes + music test-suite in $I"
  docker run --rm -v "$REPO:/src" -w /src "$I" bash -ec '
    python -m venv /tmp/v1 && /tmp/v1/bin/pip install -q -r apps/music/backend/requirements-dev.txt
    python -m venv /tmp/v2 && /tmp/v2/bin/pip install -q -r apps/media/requirements-dev.txt
    cd /tmp; P=/src/scripts/experiment_150/runtime_probe.py
    PYTHONPATH=/src/apps/music/backend/src /tmp/v1/bin/python $P music
    PYTHONPATH=/src/apps/media:/src/apps/portal/src /tmp/v2/bin/python $P media
    python $P tls
    cd /src/apps/music/backend && PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src /tmp/v1/bin/python -m pytest -c pyproject.toml tests ../ci/test_gates.py -q -p no:cacheprovider 2>&1 | tail -4' | tee "$W/res/$v/runtime.log"
  trivy image --scanners vuln --format json --exit-code 0 --output "$W/res/$v/trivy.json" "$I" >/dev/null 2>&1
done
echo; echo "##### same-DB Trivy comparison ($SUITE) $(cat "${TRIVY_CACHE_DIR:-$HOME/.cache/trivy}/db/metadata.json" 2>/dev/null)"
python3 "$HERE/compare_trivy.py" "$W/res/baseline/trivy.json" "$W/res/candidate/trivy.json"
for k in decoders encoders demuxers muxers filters bsfs; do
  echo "$k diff baseline->candidate: $(diff "$W/res/baseline/lists/$k.txt" "$W/res/candidate/lists/$k.txt" | tr '\n' ' ')"
done
