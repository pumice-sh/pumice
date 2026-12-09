#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SDK_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${SDK_DIR}/../.." && pwd)"
PROTO_ROOT="${REPO_ROOT}/crates/pumice-proto/proto"
OUT_DIR="${SDK_DIR}/src/pumice/_proto"

PYTHON_BIN="${PYTHON_BIN:-python3}"

mkdir -p "${OUT_DIR}"
"${PYTHON_BIN}" -m grpc_tools.protoc \
    -I "${PROTO_ROOT}" \
    --python_out="${OUT_DIR}" \
    --pyi_out="${OUT_DIR}" \
    --grpc_python_out="${OUT_DIR}" \
    "${PROTO_ROOT}/pumice/v1/sandbox.proto"

touch "${OUT_DIR}/__init__.py" \
      "${OUT_DIR}/pumice/__init__.py" \
      "${OUT_DIR}/pumice/v1/__init__.py"

"${PYTHON_BIN}" - "${OUT_DIR}/pumice/v1/sandbox_pb2_grpc.py" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
text = p.read_text(encoding="utf-8")
old = "from pumice.v1 import sandbox_pb2 as pumice_dot_v1_dot_sandbox__pb2"
new = "from pumice._proto.pumice.v1 import sandbox_pb2 as pumice_dot_v1_dot_sandbox__pb2"
if old not in text and new not in text:
    raise SystemExit(f"expected import line not found in {p}")
p.write_text(text.replace(old, new), encoding="utf-8")
PY

echo "Generated Python gRPC stubs in ${OUT_DIR}/pumice/v1/"
