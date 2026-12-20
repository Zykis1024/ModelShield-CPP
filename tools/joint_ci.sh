#!/usr/bin/env bash
# Run from the checked-out ModelShield root. All expected digests come from job outputs.
set -euo pipefail
test "$GITHUB_REPOSITORY" = Zykis1024/ModelShield-CPP
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
test "$(dpkg --print-architecture)" = "$ARCH"
test "$BUILD_ATTEMPT" = "$GITHUB_RUN_ATTEMPT"
python=/usr/bin/python3
gate=("$python" -I tools/joint_gate.py)
archive=build/candidate-linux-${ARCH}.tar.gz
dist=build/frozen
proof=build/evidence
common=(--revision "$GITHUB_SHA" --arch "$ARCH" --dist "$dist")
bundle=(--archive "$archive" --sha256 "$CANDIDATE_SHA")
file_sha256() { sha256sum "$1" | cut -d' ' -f1; }

sudo apt-get -o Acquire::Retries=3 update
sudo apt-get -o Acquire::Retries=3 install -y python3-jsonschema python3-cryptography binutils openssl
"${gate[@]}" restore "${common[@]}" "${bundle[@]}"
if [[ "$1" != audit ]]; then
  static=(--evidence "$proof" --static-sha "$STATIC_SHA")
  "${gate[@]}" check-static "${common[@]}" "${static[@]}"
fi
if [[ "$1" != verify ]]; then
  asset=binaryguard-0.5.0-linux-${ARCH}.tar.gz
  curl -q -fsSL --retry 3 --proto '=https' --proto-redir '=https' --max-filesize 16777216 \
    "https://github.com/Zykis1024/BinaryGuard/releases/download/v0.5.0/$asset" -o build/tool.tar.gz
  "${gate[@]}" install build/tool.tar.gz build/binaryguard
  audit=("$python" -I tools/release_gate.py audit --dist "$dist" --target-architecture "$ARCH"
         --revision "$GITHUB_SHA" --tool "$PWD/build/binaryguard")
fi
if [[ "$1" = audit ]]; then
  "${audit[@]}" --out "$proof/static"
  receipt=$(file_sha256 "$proof/static/receipt.json")
  "${gate[@]}" check-static "${common[@]}" --evidence "$proof" --static-sha "$receipt"
  echo "receipt=$receipt" >> "$GITHUB_OUTPUT"
  exit 0
fi
if [[ "$1" = live ]]; then
  gateway=$("$python" -I -c 'import json;print(json.load(open("contracts/joint.json"))["gateway_revision"])')
  "$python" -I tools/prepare_inference.py --model
  "$python" -I integration/modelshield/current.py --gateway build/gateway --dist "$dist" \
    --revision "$GITHUB_SHA" --output "$proof/joint.json" | tee build/live.log
  GATEWAY_IMAGE=$(sed -n 's/^gateway_image=//p' build/live.log)
  "$python" -I tools/inventory.py build/gateway "$GATEWAY_IMAGE"
  OBSERVATIONS_SHA=$(file_sha256 "$proof/joint.json")
  "${audit[@]}" --joint "$proof/joint.json" --gateway-image "$GATEWAY_IMAGE" \
    --gateway-revision "$gateway" --joint-sha256 "$OBSERVATIONS_SHA" --out "$proof/final"
fi
inputs=("${common[@]}" "${static[@]}" "${bundle[@]}" --gateway-image "$GATEWAY_IMAGE"
        --observations-sha "$OBSERVATIONS_SHA" --run "$GITHUB_RUN_ID:$GITHUB_RUN_ATTEMPT")
case "$1" in
  live)
    "${gate[@]}" seal "${inputs[@]}"
    {
      echo "key=$(file_sha256 "$proof/public.pem")"
      echo "image=$GATEWAY_IMAGE"
      echo "observations=$OBSERVATIONS_SHA"
    } >> "$GITHUB_OUTPUT"
    ;;
  verify)
    "${gate[@]}" verify "${inputs[@]}" --key-sha "$SIGNER_SHA" | tee build/checked-decision.log
    decision=$(sed -n 's/^decision_sha256=//p' build/checked-decision.log)
    "$python" -I tools/request_trace.py "$proof" "$decision" > build/request-trace.json
    "$python" -I tests/joint_gate.py "$proof" "$dist" "$archive"
    {
      echo '### Joint verification passed'
      echo "Run $GITHUB_RUN_ID, attempt $GITHUB_RUN_ATTEMPT, revision $GITHUB_SHA"
      echo
      echo '~~~'
      sha256sum "$archive" "$proof/public.pem" "$proof/decision.json"
      cat "$proof/decision.json"
      sha256sum build/request-trace.json
      echo '~~~'
    } >> "$GITHUB_STEP_SUMMARY"
    ;;
  *) exit 2 ;;
esac
