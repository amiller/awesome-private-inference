# dstack-0.5.15 boot registers, derived by Phala on 2026-12-11

This derivation backs the proposed `4597735f…` entry in
`verifiers/dstack_boot_registers.json`. It follows the method in
`research/dstack-mr-derivation-2026-11-05/` and the dstack-0.5.15 recipe in
teep (`13rac1/teep` commit `e8eb30d`, `docs/measurement_allowlists.md`). Phala
operates the gateway being measured, so the maintainer's own derivation should
decide acceptance.

## Inputs

- **Image:** `dstack-0.5.15.tar.gz` from `Dstack-TEE/meta-dstack` release `v0.5.15`
  (GitHub asset digest and local `sha256`
  `6f74f48f6d7aaf6fd17b952cd556f6709a70a5eb5c36086e3478b9bafa723a52`).
  - `sha256(sha256sum.txt)` = `4597735f1a38ad8ec9f781356b88737fc052062deb7c9aaa4be89bf1b35643ca`,
    the `os-image-hash` the gateways log in RTMR3.
  - `sha256sum -c` passes for `ovmf.fd`, `bzImage`, `initramfs.cpio.gz` and
    `metadata.json`.
  - `metadata.json`: version 0.5.15, `is_dev: false`, `ovmf_variant: pre202505`,
    `git_revision` `ee82bd6a…`.
  - Its `ovmf.fd` is byte-identical to the one in `mr_4597735f….tar.gz` on
    download.dstack.org.
- **Tool:** `dstack-mr` from `Dstack-TEE/dstack` tag `v0.5.15`
  (`95f2351ad6cb9419569c7f59ffac02b7e6d2cbc5`), used two ways:
  - The `dstack-mr measure` CLI.
  - `harness/main.rs`, which calls `Machine::builder()` with the same inputs as
    v0.5.15's verifier (`verifier/src/verification.rs`,
    `compute_measurement_details`).

  The CLI does not take `host_share_mode`, which RTMR0 depends on. The harness
  takes it from `vm_config`, so RTMR0 comes from the harness.
- **ACPI tables:** RTMR0 needs `dstack-acpi-tables`, dstack's patched QEMU.
  `harness/dstack-acpi-tables.sh` runs it from
  `dstacktee/dstack-verifier@sha256:06a20b777e59196c7f54b0cd02ffe567df6d05ae39a0b2fea9cb0642fb23c1fd`
  (tag `0.5.11`). That image's builder uses the same `QEMU_REV` (`dbcec07c`) as
  v0.5.15's `verifier/builder/Dockerfile`.
- **VM shape:** `vm_config-tee.redpill.ai.json`, the `vm_config` served with the
  2026-12-11 tee.redpill.ai attestation in `../attestation/`. It specifies
  16 vCPU, 32 GiB, QEMU 8.2.2, no GPUs, no NVSwitches, hotplug on, 9p,
  `pci_hole64_size` 0 and OVMF `pre202505`. The rapid gateway serves the same
  shape. As in the existing entries, the served `vm_config` is derivation
  input. The quote's RTMR0 is what authenticates it.

## Commands

```sh
git clone https://github.com/Dstack-TEE/dstack && cd dstack && git checkout v0.5.15
cargo build --release -p dstack-mr-cli
gh release download v0.5.15 -R Dstack-TEE/meta-dstack -p dstack-0.5.15.tar.gz
tar -xzf dstack-0.5.15.tar.gz
(cd dstack-0.5.15 && sha256sum -c sha256sum.txt) && sha256sum dstack-0.5.15/sha256sum.txt
# dstack-acpi-tables on PATH (harness/dstack-acpi-tables.sh)
dstack-mr measure --cpu 16 --memory 34359738368 --qemu-version 8.2.2 --pci-hole64-size 0 \
  --num-gpus 0 --num-nvswitches 0 --hotplug-off false --two-pass-add-pages true  --json dstack-0.5.15/metadata.json
dstack-mr measure ... --two-pass-add-pages false --json dstack-0.5.15/metadata.json
# harness: Cargo path dependencies on the v0.5.15 checkout
harness dstack-0.5.15 vm_config-tee.redpill.ai.json
```

## Results

| Register | Derived | Live quotes 2026-12-11 (5 hosts) | `gateway-stable-2026-12-07` `measurements.json` |
|---|---|---|---|
| MRTD, two-pass (QEMU 8.x) | `20038376…` (CLI and harness) | equal | equal |
| MRTD, single-pass (QEMU 9.x) | `e107136c…` (CLI with `--two-pass-add-pages false`; harness with `qemu_version` 9.1.0) | n/a (gateways run QEMU 8.2.2) | n/a |
| RTMR0, gateway shape | `d6118f0e…` (harness) | equal | equal |
| RTMR1 | `786417fa…` (CLI and harness) | equal | equal |
| RTMR2 | `255b32bf…` (CLI and harness) | equal | equal |

The CLI's RTMR0, `31252b76…`, does not match the quote, because the CLI omits
`host_share_mode: 9p`. The proposed entry does not use it.

RTMR0 `d6118f0e…` equals the RTMR0 already pinned for the same shape under
dstack 0.5.12. RTMR0 depends on the VM shape and ACPI tables, not on the kernel
or initrd.

Outputs:
- `derived-gateway-shape.json` and `derived-qemu-9.1.0-variant.json` (harness).
- `dstack-mr-cli-two-pass-true.json` and `dstack-mr-cli-two-pass-false.json` (CLI).

## Adapter check

`verifiers.aci.verify` was called directly against the live hosts (nothing was
written to `data/observations`).

- **Before the entry** (2026-12-11T20:01Z, tee.redpill.ai): `rejected`,
  `os image 4597735f… has no pinned derivation`.
- **After the entry** (20:01Z, all three stable hosts): `verified`, with
  `tee_boot_config` and `tee_hardware_config` true, policy `2026-12-11.1`.

`tests/test_aci_boot_registers.py` adds a replay of the captured quote. It
also has negative controls: flipping MRTD, RTMR0, RTMR1 or RTMR2 is rejected.
