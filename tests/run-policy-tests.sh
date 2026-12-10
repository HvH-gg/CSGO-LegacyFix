#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build/policy-tests

for policy in egress_policy mdl_policy challenge_policy config; do
  c++ -std=c++17 -Isrc "tests/${policy}_test.cpp" "src/${policy}.cpp" \
    -o "build/policy-tests/${policy}_test"
  "build/policy-tests/${policy}_test"
done
