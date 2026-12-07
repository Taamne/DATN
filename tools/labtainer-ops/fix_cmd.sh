#!/bin/bash
# Restore proper init CMD clobbered by earlier sleep-based commits.
# Preserves labels/container_config (verified after push).
set -e
IMG="$1"
docker pull "$IMG:latest" >/dev/null 2>&1
docker rm -f tmpcmd >/dev/null 2>&1 || true
docker run -d --name tmpcmd "$IMG:latest" sleep 300 >/dev/null
docker commit --change 'CMD ["/bin/bash","-c","exec /sbin/init --log-target=journal 3>&1"]' tmpcmd "$IMG:latest" >/dev/null
docker tag "$IMG:latest" "$IMG:base_imagedce020738181"
docker push "$IMG:latest" >/dev/null
docker push "$IMG:base_imagedce020738181" >/dev/null
docker rm -f tmpcmd >/dev/null
echo "DONE $IMG"
