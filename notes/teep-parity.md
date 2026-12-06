# teep parity

A living table. It compares the checks in our daily probe with the factors in [teep](https://github.com/13rac1/teep) (`internal/attestation/report.go`). Last full rebuild: 2026-11-15, against teep `6548996` and branch `refresh/2026-11-15`. The previous rebuild was 2026-11-05.

## What we check that teep doesn't

| Factor | near-ai | aci | chutes | tinfoil | venice | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| NEAR cloud every instance | n/a | ✓ | n/a | n/a | n/a | Every instance appraised; instance id bound to RTMR3; shared key required; cap 8 (teep c1f253a, da6cbcf). We bind the id on single-instance models too. |
| tls_key_binding | n/a | ✗ | n/a | ✓ | ✓ | N: #29. |
| e2ee_usable, aci_session / receipt | ✗ | ✗ | ✗ | ✗ | ✗ | Not in the daily probe. teep captures from zed are retained instead (`data/evidence/teep-2026-11-15/`, `/data/amiller/teep-refresh-20261115/run.sh`). |
| measured_model_weights | ✗ | ✗ | ✗ | ✗ | ✗ | teep passes this only on Tinfoil direct (dm-verity), which teep disabled on 2026-11-12. |
| cpu_gpu_chain, cpu_id_registry | ✗ | ✗ | ✗ | ✗ | ✗ | |

## Where we check something teep doesn't

- On-chain compose authorization for NEAR, checked at a recorded Base block.
- The AMD-bulletin TCB minimum for Tinfoil.
- Tinfoil's model → repo pin sweep.
- The Chutes golden set, fetched live (teep pins a static copy).
- A human audit ledger.
- Observed reference values, exported daily as `docs/reference-values.json`. teep could diff these against its allowlists, for example NEAR's 2026-11-04 OS measurements (teep #233).

## Pending

The daily beat appends a dated line here whenever teep changes a factor or a gap doc. Each line names the factor and our matching check, if we have one. Pending lines are folded into the table at the next rebuild.

- 2026-11-30: teep `5d5b98ef` (#246, mikeperry-tor) adds reproduced `dstack-nvidia-0.5.15` (NEAR model hosts) and `dstack-0.5.12` (NearCloud/ACI gateways) MRTD/RTMR values to the compiled allowlists, moves `FactorTEEMeasurement` into the NEAR default `allow_fail` set (`d77fc468` — unlisted NEAR model measurements are now reported but no longer block requests by default), parses NVIDIA EAT per-GPU nonces and NearCloud model auxiliary fields, and updates NEAR signer policy for OpenTelemetry's keyless Fulcio signing; edits `docs/attestation_gaps/dstack_integrity.md` and `docs/attestation_gaps/aci_gateway.md`. Our matching check: daily observed os-image/compose values in `docs/reference-values.json` and the machine archives; none of our lanes evaluates teep's new default `allow_fail` policy.
- 2026-12-02: teep `b8661aed` (#252, merged `9bcbd377`) extends the Chutes MRSEAM allowlist with TDX module versions 2.0.12, 2.0.14 and 2.0.16 (Granite Rapids, from intel/confidential-computing README at `859989ac`) for Chutes instances including the Chutes sessions of phalacloud, and edits `docs/attestation_gaps/sek8s_integrity.md` to match. Our matching check: none — our Chutes adapter checks golden attestation sets and per-GPU appraisal, not MRSEAM module versions.
- 2026-12-04: teep `cc5286a5` (#245, amiller) verifies NEAR's compose-manager deployment log for the first time: enforced factors `compose_manager_quote` (second TDX quote chain/signature/debug checks, measurements equal to the instance quote, REPORTDATA bound to the canonical action-list hash and teep's nonce) and `compose_manager_tcb` (Intel PCS UpToDate), plus reported factor `compose_manager_actions` (each logged compose file re-fetched from `nearai/cvm-compose-files` at its commit and checked for digest-pinned images, no `build`/`extends`/`include`); edits `internal/attestation/report.go`/`compose_manager.go` and adds `docs/attestation_gaps/near_compose_manager.md`. Our matching check: none — our near-ai lanes are adapter attestation/rejection reports and never read `compose_manager_attestation`.
- 2026-12-04: teep `dec7b1aa` (#239, amiller) verifies Phala Cloud model CVMs on dstack 0.6: adds `VerifyComposeBindingV3` (MRConfigID version 3 document including `gpu_policy_hash`), a Phala model-CVM measurement policy (dstack-0.6.3/0.6.4 MRTD `83baf004…`, TDX module 2.0.20 MRSEAM `eddfa0c1…`, release-image RTMR1/RTMR2 pairs) scoped to that audit only, and edits `docs/attestation_gaps/aci_gateway.md` and `docs/measurement_allowlists.md`. Our matching check: none — our ACI adapter checks gateway boot registers and has no Phala model-CVM session audit, so dstack-0.6 model CVM sessions stay outside our observed values.
- 2026-12-03: teep `88d30392` (#237, ai-13rac1) is a docs-accuracy wave over `docs/attestation_gaps/` (titles, anchors, rewraps in aci_gateway, dstack_integrity, near_image_provenance, gpu_cpu_binding and the gap index) with no factor change. Our matching check: none needed.
- 2026-12-04: teep `4b13cb72` (#175, ai-13rac1, merged by mikeperry-tor) restructures the ACI/1 gap documents `docs/attestation_gaps/aci_gateway.md` and `aci_specification.md` (sectioned anchors replacing the "residual exposure N" numbering); companion `2cf6f737` (#258) adds a source-review process for gap/provider documents and reworks `TEMPLATE.md`. No factor change (the matching `report.go`/`keyset.go` edits in #254 are comment anchors only). Our matching check: none needed.
- 2026-12-05: teep `a4766e2c` (#254, mikeperry-tor) adds `docs/attestation_gaps/dstack_kms_key_custody.md` (local vs delegated KMS checks, shared-key derivation across replicas, `cvm-ingress` S3 TLS key backup) and `near_gateway_integrity.md` (what clients lose when Direct retires: gateway-terminated OHTTP, hosted web_search/auto_redact plaintext paths, weak backend admission, the E2EE v1-v3 tool-result defect, v4 whole-body passthrough), plus documented inference retry contracts for all providers. Our matching check: none — our lanes do not model gateway KMS custody or retry behavior; the NEAR-side E2EE defect is tracked by open teep #255 and our reference-value captures cannot see it.
- 2026-12-05: teep `6d7c25ed` (#188, kkoci, closes #163) reclassifies SEV-SNP failure causes without changing the factor set: a failed retrieval of the VCEK certificate or its AMD signing chain (network/TLS error, 5xx, 408, 429, capacity limit) now fails `tee_cert_chain`/`tee_quote_signature` (and the `gateway_` pair) with a FetchErr-class "SEV-SNP certificate retrieval failed" detail instead of the same text as a forged report, and model-capacity failures surface as `FetchErr` in the Tinfoil path; touches `internal/attestation/report.go`, `report_errors.go`, `sev.go` and `internal/provider/tinfoil/kds.go`. Our matching check: none — our lanes carry no SEV-SNP session evidence and never inspect teep error classes.
