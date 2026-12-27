#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CS_DIR="$(python3 -c 'import capstone, pathlib; print(pathlib.Path(capstone.__file__).resolve().parent)')"
CS_INC="${CS_DIR}/include"
CS_LIB="${CS_DIR}/lib"

mkdir -p "${HERE}/build"
ln -sf "${CS_LIB}/libcapstone.dylib" "${HERE}/build/libcapstone.5.dylib"
clang -arch arm64 -O2 -Wall -Wextra -Werror \
  -I"${CS_INC}" \
  -L"${CS_LIB}" \
  -Wl,-rpath,"${HERE}/build" \
  -lcapstone \
  "${HERE}/census_scan.c" \
  -o "${HERE}/build/census_scan"

echo "Built ${HERE}/build/census_scan"
