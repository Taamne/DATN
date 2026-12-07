#!/bin/bash
# Convert hub image manifest to true Docker schema2 (v2s2) without rebuilding:
# pull -> working container -> set labels -> commit --format docker -> push.
# Usage: schema2_push.sh <namespace/repo>  (e.g. taamne/foo.student)
set -e
IMG="$1"
BASE_ID="dce020738181"
PAT="$DOCKER_PAT"
if [ -z "$PAT" ]; then echo "DOCKER_PAT env required"; exit 1; fi
buildah rm wip_fix >/dev/null 2>&1 || true
buildah from --name wip_fix --creds "taamne:$PAT" "docker://$IMG:latest" >/dev/null
buildah config --label "base=labtainers/labtainer.network2.$BASE_ID" --label 'version=3' wip_fix
buildah commit --format docker --quiet wip_fix "$IMG:fixed" >/dev/null
buildah tag "$IMG:fixed" "$IMG:latest"
buildah tag "$IMG:fixed" "$IMG:base_image$BASE_ID"
buildah push --creds "taamne:$PAT" "$IMG:latest" "docker://$IMG:latest" >/dev/null
buildah push --creds "taamne:$PAT" "$IMG:base_image$BASE_ID" "docker://$IMG:base_image$BASE_ID" >/dev/null
buildah rm wip_fix >/dev/null
echo "DONE $IMG"
