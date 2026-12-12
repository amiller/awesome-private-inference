# dstack-0.5.15 boot registers, derived by Phala on 2026-12-11

This repository's daily adapter rejects the RedPill/Phala gateway because
`verifiers/dstack_boot_registers.json` has no entry for the gateway's OS image
`4597735f…` (dstack-0.5.15). `proposed-entry.json` is the entry we propose, in
that file's format. This pull request does not add it to the policy, so merging
the pull request does not change what the adapter accepts. Adding it is the
maintainer's decision.

## Inputs

- **Image:** `dstack-0.5.15.tar.gz` from `Dstack-TEE/meta-dstack` release `v0.5.15`.
  - The GitHub asset digest and the local `sha256` are both `6f74f48f6d7aaf6fd17b952cd556f6709a70a5eb5c36086e3478b9bafa723a52`.
  - `sha256(sha256sum.txt)` is `4597735f…`, the `os-image-hash` the gateways log
    in RTMR3.
  - `sha256sum -c` passes for `ovmf.fd`, `bzImage`, `initramfs.cpio.gz` and `metadata.json`.
  - `metadata.json` reports version 0.5.15, `is_dev: false` and `ovmf_variant: pre202505`.
- **VM shape:** `vm_config-tee.redpill.ai.json`, the `vm_config` served with the
  2026-12-11 tee.redpill.ai attestation. It specifies 16 vCPU, 32 GiB, QEMU 8.2.2,
  no GPUs, hotplug on, 9p and `pci_hole64_size` 0. The rapid gateway serves the
  same shape. `vm_config-qemu-9.1.0-variant.json` changes only the QEMU version,
  to obtain the single-pass MRTD.

## Results

Two independent tools give the same values:

| Register | This repository's harness (dstack-mr 0.6.3 at `d7e15dc`) | dstack-mr from dstack `v0.5.15` | Live quotes (5 hosts) and `gateway-stable-2026-12-07` `measurements.json` |
|---|---|---|---|
| MRTD, two-pass (QEMU 8.x) | `20038376…` | `20038376…` | equal |
| MRTD, single-pass (QEMU 9.x) | `e107136c…` | `e107136c…` | n/a |
| RTMR0, gateway shape | `d6118f0e…` | `d6118f0e…` (harness; the CLI gives `31252b76…` because it has no `host_share_mode` input) | equal |
| RTMR1 | `786417fa…` | `786417fa…` | equal |
| RTMR2 | `255b32bf…` | `255b32bf…` | equal |

- **This repository's harness:** `research/dstack-mr-derivation-2026-11-05`,
  unchanged except for the dependency paths. It needs no container.
  Outputs: `repo-harness-d7e15dc-*.json`.
- **The dstack v0.5.15 run:** follows the dstack-0.5.15 recipe in
  [13rac1/teep#271](https://github.com/13rac1/teep/pull/271)
  (`docs/measurement_allowlists.md` at `e8eb30d`). That pull request is
  Phala's own and is still open. Outputs: `v0.5.15-*.json`.
- **Independent check in teep:** teep's `main` branch (`3f3f951a`) already
  lists the single-pass MRTD `e107136c…` for dstack-nvidia-0.5.15
  (`internal/attestation/dstack_defaults.go`).
- **RTMR0** `d6118f0e…` equals the RTMR0 already in the policy for the same
  shape under dstack 0.5.12.

## Reproduce

Use absolute paths: dstack-mr passes the firmware path to QEMU.

```sh
gh release download v0.5.15 -R Dstack-TEE/meta-dstack -p dstack-0.5.15.tar.gz
echo "6f74f48f6d7aaf6fd17b952cd556f6709a70a5eb5c36086e3478b9bafa723a52  dstack-0.5.15.tar.gz" | sha256sum -c
tar -xzf dstack-0.5.15.tar.gz && (cd dstack-0.5.15 && sha256sum -c sha256sum.txt) && sha256sum dstack-0.5.15/sha256sum.txt
IMG=$PWD/dstack-0.5.15 EV=<this repository>/data/evidence/phala-2026-12-11/dstack-mr-0.5.15

# 1. This repository's harness, dstack-mr 0.6.3 at d7e15dc (no container)
git clone https://github.com/Dstack-TEE/dstack dstack && git -C dstack checkout d7e15dc
mkdir -p repo-harness/src && cp <this repository>/research/dstack-mr-derivation-2026-11-05/main.rs repo-harness/src/
sed "s#/data/amiller/api-lanes/cache/#$PWD/#" <this repository>/research/dstack-mr-derivation-2026-11-05/Cargo.toml > repo-harness/Cargo.toml
(cd repo-harness && cargo build --release)
repo-harness/target/release/glm-mr-harness "$IMG" $EV/vm_config-tee.redpill.ai.json
repo-harness/target/release/glm-mr-harness "$IMG" $EV/vm_config-qemu-9.1.0-variant.json

# 2. dstack v0.5.15; its RTMR0 path runs dstack-acpi-tables, provided by harness/dstack-acpi-tables (Docker)
git clone --depth 1 --branch v0.5.15 https://github.com/Dstack-TEE/dstack dstack-v0.5.15
(cd dstack-v0.5.15 && cargo build --release -p dstack-mr-cli)
cp -r $EV/harness harness && (cd harness && cargo build --release)   # Cargo.toml expects ../dstack-v0.5.15
export DSTACK_IMAGE_DIR=$IMG PATH=$PWD/harness:$PATH
dstack-v0.5.15/target/release/dstack-mr measure --cpu 16 --memory 34359738368 --qemu-version 8.2.2 \
  --pci-hole64-size 0 --num-gpus 0 --num-nvswitches 0 --hotplug-off false --two-pass-add-pages true --json "$IMG/metadata.json"
# same with --two-pass-add-pages false for the single-pass MRTD
harness/target/release/dstack-0-5-15-mr-harness "$IMG" $EV/vm_config-tee.redpill.ai.json
```

Both recipes were run in a fresh directory on 2026-12-11.

- **`harness/src/main.rs`** passes the same `Machine::builder()` inputs as
  `compute_measurement_details` in v0.5.15's verifier.
- **`harness/dstack-acpi-tables`** runs dstack's patched QEMU from
  `dstacktee/dstack-verifier@sha256:06a20b77…` (tag 0.5.11). That image is
  built with the same `QEMU_REV` (`dbcec07c`) as v0.5.15's verifier.

## Checks against the adapter

`tests/test_aci_boot_registers.py` replays capture `274f5f60…`, which this
repository retained on 2026-12-08 (api.redpill.ai, dstack-0.5.15). The capture
withholds the compose, so the test uses `gateway-stable-2026-12-02-2`'s
`app_compose.json`, whose SHA-256 equals the capture's `app_compose_sha256`.

- **Current policy:** the capture is rejected as `no pinned derivation`.
- **With the proposed entry** (patched in for the test only): the capture is
  verified, with boot config and hardware config both true.
- **Negative controls:** flipping a bit in MRTD, RTMR0, RTMR1 or RTMR2 is
  rejected.

We also called `verifiers.aci.verify` against the live stable hosts on
2026-12-11 at 20:01 UTC, with the entry temporarily added to a local copy of
the policy. All three returned `verified`.
