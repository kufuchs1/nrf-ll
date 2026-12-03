#!/usr/bin/env bash
# The full check matrix: tests for each chip and feature set, with and
# without the HCI transport (feature hci), Clippy with every lint group on
# the host and the chip's target, formatting and docs.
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
# With the HCI transport (feature hci, on by default).
run cargo test
for set in $SETS52; do run cargo test --features "$set"; done
run cargo test --no-default-features --features nrf52833,hci
for set in $SETS52; do run cargo test --no-default-features --features "nrf52833,hci,$set"; done
run cargo test --no-default-features --features nrf52833,hci,coded-phy
for set in $SETS52; do run cargo test --no-default-features --features "nrf52833,hci,coded-phy,$set"; done
run cargo test --no-default-features --features nrf51,hci
for set in event-timing directed-advertising extended-advertising extended-advertising,directed-advertising; do
    run cargo test --no-default-features --features "nrf51,hci,$set"
done
# The link layer alone, for a host on the link API: no hci, a resolving
# list of two.
NOHCI=defmt,event-timing,directed-advertising,extended-advertising
for chip in nrf52832 nrf52832,data-length nrf52833,coded-phy,data-length nrf51; do
    run cargo test --no-default-features --features "$chip"
    run cargo test --no-default-features --features "$chip,$NOHCI"
done
for chip in nrf52832,data-length nrf52833,data-length nrf52833,coded-phy,data-length nrf51; do
    case $chip in nrf51*) target=thumbv6m-none-eabi ;; *) target=thumbv7em-none-eabihf ;; esac
    run cargo clippy --workspace --all-targets --no-default-features --features "$chip,$ALL"
    run cargo clippy --workspace --lib --target $target --no-default-features --features "$chip,$ALL"
    run cargo clippy --workspace --all-targets --no-default-features --features "$chip,$NOHCI"
    run cargo clippy --workspace --lib --target $target --no-default-features --features "$chip,$NOHCI"
    base=${chip%%,data-length}
    for hci in "" ",hci"; do
        run cargo clippy --workspace --lib --target $target --no-default-features --features "$base$hci"
        run cargo clippy --workspace --lib --target $target --no-default-features --features "$base$hci,defmt"
        run cargo clippy --workspace --all-targets --no-default-features --features "$base$hci"
    done
done
for set in $SETS52; do
    for hci in "" ",hci"; do
        run cargo clippy --workspace --all-targets --no-default-features --features "nrf52832$hci,$set"
        run cargo clippy --workspace --lib --target thumbv7em-none-eabihf --no-default-features --features "nrf52832$hci,$set,defmt"
    done
done
# The constructors and seams for a host's tests, with legacy and extended
# advertising.
for set in nrf52832,testing nrf52832,testing,directed-advertising nrf52833,testing,directed-advertising,extended-advertising; do
    run cargo test --no-default-features --features "$set"
    run cargo clippy --workspace --all-targets --no-default-features --features "$set"
    run cargo clippy --workspace --lib --target thumbv7em-none-eabihf --no-default-features --features "$set"
done
run cargo clippy --workspace --lib --target thumbv7em-none-eabihf --no-default-features --features nrf52833,coded-phy,testing
run cargo clippy --workspace --lib --target thumbv6m-none-eabi --no-default-features --features nrf51,testing
if cargo check --features coded-phy >/dev/null 2>&1; then
    echo "FAIL  coded-phy builds without the chip feature nrf52833"
    FAILED=1
else
    echo "ok    coded-phy needs the chip feature nrf52833"
fi
run cargo build --release --target thumbv7em-none-eabihf
run cargo build --release --target thumbv7em-none-eabihf --no-default-features --features nrf52832
run cargo build --release --target thumbv7em-none-eabihf --no-default-features --features nrf52833,coded-phy
run cargo build --release --target thumbv7em-none-eabihf --no-default-features --features nrf52833,hci,coded-phy
run cargo build --release --target thumbv6m-none-eabi --no-default-features --features nrf51
run cargo build --release --target thumbv6m-none-eabi --no-default-features --features nrf51,hci
run cargo fmt --check
run cargo doc --no-deps
run cargo doc --no-deps --no-default-features --features nrf52833,coded-phy,extended-advertising,embassy-crypto
run cargo doc --no-deps --no-default-features --features nrf52832,directed-advertising,extended-advertising
exit $FAILED
