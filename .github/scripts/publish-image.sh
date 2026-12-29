#!/usr/bin/env bash
set -euo pipefail

local_image="${1:?usage: publish-image.sh LOCAL_IMAGE}"
: "${GH_TOKEN:?GH_TOKEN is required}"
image="ghcr.io/${GITHUB_REPOSITORY,,}"
tag="$image:$GITHUB_SHA"

printf '%s' "$GH_TOKEN" | docker login ghcr.io --username "$GITHUB_ACTOR" --password-stdin
trap 'docker logout ghcr.io >/dev/null 2>&1 || true' EXIT
docker tag "$local_image" "$tag"

push_image() {
  local reference="$1"
  if docker push "$reference"; then return 0; fi
  echo "::warning::Docker push failed; retrying with skopeo."
  sudo apt-get update -qq
  sudo apt-get install -y -qq skopeo
  local diagnostic
  diagnostic="$(mktemp)"
  if skopeo --debug copy --dest-authfile "$HOME/.docker/config.json" \
    "docker-daemon:$reference" "docker://$reference" >"$diagnostic" 2>&1; then
    rm -f "$diagnostic"
    return 0
  fi
  # Never print raw debug output because it may contain credentials.
  python3 - "$diagnostic" <<'PY'
import re, sys
from pathlib import Path
log = Path(sys.argv[1]).read_text(errors="replace")
codes = sorted(set(re.findall(r'\b(?:401|403|404|409|429|500|502|503)\b', log)))
errors = sorted(set(re.findall(r'\b(?:DENIED|UNAUTHORIZED|MANIFEST_UNKNOWN|NAME_UNKNOWN|TOOMANYREQUESTS|BLOB_UNKNOWN)\b', log)))
print("Registry HTTP status codes:", ", ".join(codes) or "unavailable")
print("Registry error codes:", ", ".join(errors) or "unavailable")
PY
  rm -f "$diagnostic"
  return 1
}

push_image "$tag"
main_sha="$(gh api "repos/$GITHUB_REPOSITORY/git/ref/heads/main" --jq '.object.sha')"
if [[ "$GITHUB_SHA" == "$main_sha" ]]; then
  docker tag "$tag" "$image:latest"
  push_image "$image:latest"
else
  echo "main has advanced; leaving latest to the newer build"
fi
