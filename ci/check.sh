#!/usr/bin/env bash
# The full check matrix: tests for each chip and feature set, Clippy with
# every lint group on the host and the chip's target, formatting and docs.
# Exits non-zero on the first failure; prints one line per step.
set -u
cd "$(dirname "$0")/.."
FAILED=0
run() {
    if "$@" >/tmp/nrf-ll-check.log 2>&1; then
        echo "ok    $*"
    else
        echo "FAIL  $*"
        tail -40 /tmp/nrf-ll-check.log
        FAILED=1
    fi
}
ALL=defmt,event-timing,directed-advertising,extended-advertising,embassy-crypto
SETS52="data-length event-timing directed-advertising extended-advertising extended-advertising,directed-advertising embassy-crypto"
run cargo test
for set in $SETS52; do run cargo test --features "$set"; done
run cargo test --no-default-features --features nrf52833
for set in $SETS52; do run cargo test --no-default-features --features "nrf52833,$set"; done
run cargo test --no-default-features --features nrf52833,coded-phy
for set in $SETS52; do run cargo test --no-default-features --features "nrf52833,coded-phy,$set"; done
run cargo test --no-default-features --features nrf51
for set in event-timing directed-advertising extended-advertising extended-advertising,directed-advertising; do
    run cargo test --no-default-features --features "nrf51,$set"
done
for chip in nrf52832,data-length nrf52833,data-length nrf52833,coded-phy,data-length nrf51; do
    case $chip in nrf51*) target=thumbv6m-none-eabi ;; *) target=thumbv7em-none-eabihf ;; esac
    run cargo clippy --workspace --all-targets --no-default-features --features "$chip,$ALL"
    run cargo clippy --workspace --lib --target $target --no-default-features --features "$chip,$ALL"
    base=${chip%%,data-length}
    run cargo clippy --workspace --lib --target $target --no-default-features --features "$base"
    run cargo clippy --workspace --lib --target $target --no-default-features --features "$base,defmt"
    run cargo clippy --workspace --all-targets --no-default-features --features "$base"
done
for set in $SETS52; do
    run cargo clippy --workspace --all-targets --no-default-features --features "nrf52832,$set"
    run cargo clippy --workspace --lib --target thumbv7em-none-eabihf --no-default-features --features "nrf52832,$set,defmt"
done
if cargo check --features coded-phy >/dev/null 2>&1; then
    echo "FAIL  coded-phy builds without the chip feature nrf52833"
    FAILED=1
else
    echo "ok    coded-phy needs the chip feature nrf52833"
fi
run cargo build --release --target thumbv7em-none-eabihf
run cargo build --release --target thumbv7em-none-eabihf --no-default-features --features nrf52833,coded-phy
run cargo build --release --target thumbv6m-none-eabi --no-default-features --features nrf51
run cargo fmt --check
run cargo doc --no-deps
run cargo doc --no-deps --no-default-features --features nrf52833,coded-phy,extended-advertising,embassy-crypto
exit $FAILED
