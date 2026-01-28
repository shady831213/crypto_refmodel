#!/bin/sh
set -e
CUR_DIR=${PWD}
cargo build --release

RUST_LOG=debug \
xrun ${CUR_DIR}/etc/sv_test.sv \
    -incdir  ${CUR_DIR}/sv \
    -top sv_test \
    -sv_lib ${CUR_DIR}/target/release/crypto_refmodel.so