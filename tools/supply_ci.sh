#!/usr/bin/env bash
set -euo pipefail
test "$GITHUB_REPOSITORY" = Zykis1024/ModelShield-CPP
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
work=$(mktemp -d "$RUNNER_TEMP/inventory.XXXXXXXX")
fetch() {
  curl -q -fsSL --retry 3 --proto '=https' --proto-redir '=https' --max-time 120 "$1" -o "$2"
  echo "$3  $2" | sha256sum -c -
}
fetch https://github.com/anchore/grype/releases/download/v0.124.0/grype_0.124.0_linux_amd64.tar.gz \
  "$work/grype.tar.gz" eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe
tar -xzf "$work/grype.tar.gz" -C "$work" grype
fetch https://raw.githubusercontent.com/CycloneDX/specification/55343ba19dee1785acf1ce9191540d5fd7b590db/schema/bom-1.6.schema.json \
  "$work/bom.json" 3e92dddbc30cf7f6a02b80f0942b1a4cfd4fb1c26f1dfc4310afa9d613cafb93
export GRYPE_CHECK_FOR_APP_UPDATE=false GRYPE_DB_CACHE_DIR="$work/database"
"$work/grype" db update
export GRYPE_DB_AUTO_UPDATE=false
/usr/bin/python3 -I tools/supply.py "$work/grype"
/usr/bin/python3 -I - "$work/bom.json" <<'PY'
import json, sys
from pathlib import Path
from jsonschema import Draft7Validator

validator = Draft7Validator(json.loads(Path(sys.argv[1]).read_bytes()))
for arch in ("amd64", "arm64"):
    validator.validate(json.loads((Path("delivery") / arch / "bom.cdx.json").read_bytes()))
PY
