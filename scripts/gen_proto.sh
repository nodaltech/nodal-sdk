#!/usr/bin/env bash
# Regenerate nodal_sdk/pb from proto/. Needs grpcio-tools (pip install grpcio-tools==1.86.1).
# The result is committed, so that a clone works without it.
# protoc emits absolute imports ("from cb.common.v1 import ..."); they are
# rewritten to live under nodal_sdk.pb so the SDK doesn't claim a top-level "cb".
set -euo pipefail
cd "$(dirname "$0")/.."
PY="${PYTHON:-python3}"
OUT=nodal_sdk/pb
rm -rf "$OUT"
mkdir -p "$OUT"
"$PY" -m grpc_tools.protoc -I proto \
  --python_out="$OUT" --pyi_out="$OUT" --grpc_python_out="$OUT" \
  proto/cb/common/v1/common.proto \
  proto/cb/components/v1/mitigator.proto proto/cb/components/v1/feeder.proto \
  proto/cb/components/v1/reporter.proto
find "$OUT" -type d -exec touch {}/__init__.py \;
find "$OUT" -name '*.py' -o -name '*.pyi' | xargs sed -i.bak -E 's/^from cb\./from nodal_sdk.pb.cb./; s/^import cb\./import nodal_sdk.pb.cb./'
find "$OUT" -name '*.bak' -delete
echo "generated into $OUT"
