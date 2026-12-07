#!/bin/bash
# Replicate publish.py relabel() for one lab image (classic builder).
# Uses the LOCAL freshly-built image; overwrites hub tags.
# Usage: relabel_push.sh <plain-image-name>
set -e
export DOCKER_BUILDKIT=0
IMG="$1"
REG=taamne
BASE_IMG="labtainers/labtainer.network2"
BASE_ID="dce020738181"
VER="3"
D=$(mktemp -d)
printf 'FROM %s\nARG version\nLABEL version=%s\nLABEL base=%s.%s\n' "$IMG" "$VER" "$BASE_IMG" "$BASE_ID" > "$D/dfile"
docker build -f "$D/dfile" -t "$IMG.tmp" "$D"
docker tag "$IMG.tmp" "$REG/$IMG:latest"
docker push "$REG/$IMG:latest"
docker tag "$IMG.tmp" "$REG/$IMG:base_image$BASE_ID"
docker push "$REG/$IMG:base_image$BASE_ID"
rm -rf "$D"
echo "DONE $IMG"
