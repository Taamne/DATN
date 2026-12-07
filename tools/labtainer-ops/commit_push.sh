#!/bin/bash
# Fix hub images: re-push with container_config ABSENT (docker commit
# drops that legacy section) so Labtainer getCreated() reads labels
# from the config section. Preserves all layers + config.
# Usage: commit_push.sh <full-image-name-without-tag>
# e.g. commit_push.sh taamne/web-attk-email-hijacking.victim-mail.student
set -e
IMG="$1"
BASE_ID="dce020738181"
docker pull "$IMG:latest" >/dev/null 2>&1 || true
docker rm -f tmpc_fix >/dev/null 2>&1 || true
docker run -d --name tmpc_fix "$IMG:latest" sleep 300 >/dev/null
docker commit --change "LABEL base=labtainers/labtainer.network2.$BASE_ID" --change 'LABEL version=3' tmpc_fix "$IMG:latest" >/dev/null
docker tag "$IMG:latest" "$IMG:base_image$BASE_ID"
docker push "$IMG:latest" >/dev/null
docker push "$IMG:base_image$BASE_ID" >/dev/null
docker rm -f tmpc_fix >/dev/null
echo "DONE $IMG"
