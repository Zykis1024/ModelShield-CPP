#!/bin/sh
# Build only the CLI. Keep the normal developer and inference presets untouched.
set -eu
cd "$(dirname "$0")/.."
cmake -S . -B build/quickstart -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DBUILD_TESTING=OFF -DMODELSHIELD_INFERENCE=OFF
cmake --build build/quickstart --target modelshield-cli --parallel 2
exec python3 -I examples/sealed_demo.py --cli build/quickstart/modelshield-cli
