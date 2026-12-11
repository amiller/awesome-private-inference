# Evidence provided by Phala, 2026-12-11

Phala operates the RedPill/Phala ACI gateway (`tee.redpill.ai`,
`inference.phala.com`, `api.redpill.ai`, and the rapid channel's
`rapid.inference.phala.com` and `venice.phala.com`) and the Phala direct model
machines behind it. We captured these files on 2026-12-11 between 18:50 and
19:30 UTC so the maintainer can re-check statements about our deployment that
have changed since they were written. This is the audited party's evidence. It
is not an assessment and proposes no change to any cell, grade or verdict.

## How it was captured

- `curl` for the public endpoints, with a fresh 64-hex nonce per host
  (`attestation/<host>.nonce.txt`).
- `pap` from npm `private-ai-proxy@0.14.0` (source:
  `Dstack-TEE/private-ai-gateway` tag `desktop-v0.14.0`, `apps/desktop/cli`).
  `pap verify` fetches its own attestation with its own nonce in the same
  minute; the quotes saved under `attestation/` were not appraised separately.
- `cast` 1.7.1 against `https://mainnet.base.org` for contract state.
- `gh attestation verify` (gh 2.106.1) for the signed accepted-releases list, and
  `gh release download` for confidential-models release assets.
- `gateway-attestation-extracts.txt` and `phala-direct-sessions.txt` are field
  extracts from the saved responses, made with Python and PyYAML.
- Gateway source is cited at the running commit `be2eb416` (from the
  attestation's `source_provenance`) and at `main` `7a129d44`.

Not done here: no prompt was sent and no receipt was checked (no API key was
used); no launcher or gateway rebuild (Phala's 2026-12-02 rebuild is in
[devproof-audits-guide `evidence/2026-12-02/provenance-rebuild.txt`](https://github.com/amiller/devproof-audits-guide/blob/6424a8321f56384211103b58542b52e8defadbe4/case-studies/redpill-phala-aci-gateway/evidence/2026-12-02/provenance-rebuild.txt));
no full event history of the app contracts (public RPCs refused `eth_getLogs`
over the needed range), so the on-chain check covers only the compose hashes
listed in `chain/allowed-compose-hashes.txt`.

## Statements that have changed

| Where | Statement | What the evidence shows on 2026-12-11 | Files |
|---|---|---|---|
| `providers/redpill.md` Current gaps; `data/audit-synthesis.json` `aci-gateway-model-scope` (already marked historical) | `/v1/attestation/report` returns a passing attestation for any `model` | Unlisted and unknown models get 404 on all four hosts tried; a model in the host's catalog gets 200. Change: [#738](https://github.com/Dstack-TEE/private-ai-gateway/pull/738). | `legacy-attestation-report.txt` |
| `providers/redpill.md`, `providers/phala.md` | Measured config sets `public_logs: true` and `RUST_LOG=info,request_outcome=debug` | `public_logs: false`, `RUST_LOG=info`. The compose still ships the guest journal to Phala's Loki (`alloy-cvm-runtime`, `cvm-log-collector`), so logs remain operator-visible. | `gateway-attestation-extracts.txt`, `attestation/*.json` (`app_compose`) |
| `providers/redpill.md`, `providers/phala.md` | `DSTACK_ROOT_PUBLIC_KEY` is in `allowed_envs` and a measured pre-launch script writes it to `authorized_keys` | Not in `allowed_envs`; the measured compose has no `pre_launch_script`. | `gateway-attestation-extracts.txt` |
| `data/routes.json` `aci-gateway-api-redpill` (`acceptance`, `plaintext_holders`); `data/assessments/routes.json` `aci-gateway-api-redpill` operator and downstream; `venice-phala` operator; `providers/redpill.md` | `api.redpill.ai` is not TEE-only | Since `gateway-stable-2026-12-02-2`, every host is TEE-only unless the measured gateway config lists it in `allow_non_tee_domains` ([#739](https://github.com/Dstack-TEE/private-ai-gateway/pull/739); `src/aggregator/service/mod.rs:258`, default empty at `src/main.rs:195`, both at `be2eb416`). The running config has no such list. All five hosts report `service_capabilities.tee_only: true` and serve the same 36-model catalog. This repository's adapter already records `attested_serving_enforced: true` for `api.redpill.ai` (event `chg-fdd0e9a2134405d19451258d133cabc7`, 2026-12-08). Venice's relay attestation still names `api.redpill.ai` as its downstream. | `gateway-attestation-extracts.txt`, `models.json`, `models.sha256.txt`, `venice-relay-attestation-e2ee-glm-5-3-p.json` |
| `providers/redpill.md`, `providers/phala.md` | OS image `dstack-0.5.9-bd369a8c`; reproduce with `cargo run --bin aci -- verify … --require-production-os` | OS image `dstack-0.5.15`, hash `4597735f…`, `is_dev: false` through the `sha256sum.txt` chain. The repository no longer has an `aci` binary at its root, and `--require-production-os` was removed in [#446](https://github.com/Dstack-TEE/private-ai-gateway/pull/446). The client is now `npx private-ai-proxy verify <url>` (`pap`; `aci` is a legacy alias). It has no OS check. | `os-image-4597735f.txt`, `gateway-attestation-extracts.txt` |
| `providers/redpill.md` Live ACI verification; `data/assessments/routes.json` `reference_baselines.aci-gateway` | Compose `0fcdf7fa…` (August); baselines `f08fdd34…`, `dstack-0.5.9-bd369a8c`, commit `24a31ff1…`, keyset `f41362b5…` | Running stable values: compose `86024c7a…` (release `gateway-stable-2026-12-07`), commit `be2eb416…`, keyset `d9abe218…`. Rapid: compose `d34c56c5…` (`gateway-rapid-2026-12-07`), keyset `401dc3f6…`. The baselines are the maintainer's reviewed values. We list the running values only so the difference is visible. | `gateway-attestation-extracts.txt`, `release/` |
| `providers/redpill.md` Current gaps (release provenance); `providers/phala.md` Remaining gaps (`dstack-verifier:0.5.11`) | Report's image provenance is empty; the gateway binary is bound only by a git commit | `source_provenance` now carries `launcher_source`, `source_sha256` (also the measured `PRIVATE_AI_GATEWAY_SOURCE_SHA256`, checked before the build) and `build_output_sha256`. `image_digest` is still `null`. All seven images are pinned by digest, including `dstack-verifier:0.6.5`. | `gateway-attestation-extracts.txt` |
| `providers/redpill.md` Stage 1 table (immutable history, upgrade process) | No on-chain or equivalent deployment history | Both app contracts on Base (`0x89c51ab8…` stable, `0x6c752eeb…` rapid) are owned by a 2-of-3 Safe (v1.4.1, no modules, no guard, so no timelock), with `requireTcbUpToDate` true. Of the 25 compose hashes that were published in a gateway release or observed by this repository, each contract allows only its running one. GitHub reports 12 of the 19 gateway releases as immutable, including every release since `gateway-rapid-2026-12-01-2`. Seven earlier releases are not immutable, and eight earlier `gateway-prod-*`/`gateway-stable-*` tags have no release. | `chain/`, `release/` |
| `providers/redpill.md` Current gaps (session integrity) | All 135 Chutes session records failed the section 9.2 audit | `pap sessions` accepted all 75 sessions, including 42 Chutes. | `pap-verify/tee.redpill.ai.sessions-summary.txt` |
| `research/operator-review-2026-11-15/aci.md` finding 1 (dated research, not edited) | `phala-direct` needs only debug off, a nonce match, an SPKI and a compose match; `os_image_is_dev` unused | The measured verifier now also requires a production OS, TCB `UpToDate`, a KMS root on the published allowlist, an app ID, and boot-time GPU attestation for every GPU. It also reports `num_nvswitches` and `hotplug_off`. Pinning the workload through a signed release list is merged but not yet deployed (see below). All 27 live Phala direct sessions: 25 on dstack 0.6.7 with the Fast Ethereum KMS, 2 on 0.6.5 with the Phala KMS; all `hotplug_off: true`, TCB `UpToDate`, `no_unattested_accelerators: asserted`. Sessions no longer carry `gpu_attested`. | `phala-direct-sessions.txt`, `sessions-tee.redpill.ai.json` |
| `data/clients.json` `verifier-ts` (pinned `e9b6ae8a`) | Replays RTMR3 from stored digests, then trusts the compose-hash payload unhashed | Since [#531](https://github.com/Dstack-TEE/private-ai-gateway/pull/531) (2026-11-24) the replay recomputes each event digest from its name and payload and rejects a mismatch (`clients/verifier-ts/src/dstack-event-log.ts:106-144` at `7a129d44`). The cell describes `e9b6ae8a` correctly. | source |
| `data/clients.json` `private-ai-gateway` (pinned `e9b6ae8a`) | NEAR: model attestations not fetched. Tinfoil: one session cached for an hour. Notes: blocks only requests marked required | NEAR model attestations are fetched and must be present, but the per-model check does not block ([#627](https://github.com/Dstack-TEE/private-ai-gateway/pull/627)); there is still no workload pin. The Tinfoil verification cache is `verifier_cache_seconds`, default 300 s. The required-only rule is unchanged, but every host is now TEE-only, so every request on these hosts is required. | source |

The `pap` cell (custody only with two flags, receipt checked after the reply
is printed) is still accurate for `pap` 0.14.0; see the gaps below.

This repository's daily adapter has rejected all three stable hosts since
2026-12-08: `os image 4597735f… has no pinned derivation`. `verifiers/dstack_boot_registers.json`
(policy `2026-11-15.1`) has no `dstack-0.5.15` entry. For the maintainer's own
derivation:

- The published image is `mr_4597735f….tar.gz` at `download.dstack.org` or
  `dstack-0.5.15.tar.gz` in meta-dstack release `v0.5.15`.
- The VM shape is in each attestation's `vm_config`: 16 vCPU, 32 GiB,
  qemu 8.2.2, `pre202505` OVMF, no GPUs, hotplug on.
- `release/gateway-stable-2026-12-07.measurements.json` is our published
  MRTD and RTMR0-2. The live quotes match it (`gateway-attestation-extracts.txt`).
- RTMR0 `d6118f0e…` equals the RTMR0 already pinned for the same shape under
  `dstack 0.5.12`.

These are our published values. We do not propose adding them to the policy.
If it helps, Phala can share its `dstack-mr` derivation of dstack-0.5.15 from
the published release, the same rebuild that reproduced MRTD, RTMR1 and RTMR2
for teep.

## What is still open

- **Workload pinning for Phala direct ships with the next gateway release.**
  Today the gateway's Phala direct check pins the platform: production OS, TCB
  `UpToDate`, a published KMS root and boot-time GPU attestation. It does not
  pin the workload. The mechanism that does is merged and published. Gateway
  [#750](https://github.com/Dstack-TEE/private-ai-gateway/pull/750) (merged
  2026-12-08) holds Phala direct upstreams to a Sigstore-signed list of
  accepted releases built from the public, reviewed repository
  [Phala-Network/confidential-models](https://github.com/Phala-Network/confidential-models).
  Its `accepted-releases.json` (sequence 26) passes `gh attestation verify`
  against that repository's `accepted-releases.yml` workflow. The running
  gateway (`be2eb416`) predates #750, and `/v1/accepted-releases` returns 404
  on both channels. After deployment, enforcement is switched on per workload.
  The list marks all 8 workloads `enforce: false` today, and the gateway docs
  say to turn it on once every node of a workload runs an accepted release.
  Until then, a client can match a session's compose hash against the list.
  Files: `accepted-releases/`.
- **Route choice is bounded only by the platform check, for now.** The control
  plane that picks routes is outside the TCB by design. The upstream table is
  pulled from `service.redpill.ai` every 300 s or replaced through the admin
  API. The control plane chooses only among upstreams that the measured gateway
  verifies. On a TEE-only host, each request is refused before any upstream I/O
  unless the chosen upstream has a verified result (cached for up to 300 s)
  with a channel binding (`src/aggregator/service/forward.rs:713-768` at
  `be2eb416`). Until the signed release list is enforced, that check pins the
  platform, not the workload. The control and pull credentials are dstack
  encrypted environment variables, and the app compose sets no launch-token
  requirement.
- **`tee_only` is reported outside the signed keyset.** The
  `service_capabilities.tee_only` field is not part of the signed keyset. The
  policy it reports is fixed by measured config. The gateway config in the
  compose, whose hash is in RTMR3, has no `allow_non_tee_domains`. The measured
  source treats every other host as TEE-only
  (`src/aggregator/service/mod.rs:258`), reports that as `tee_only`
  (`src/aggregator/service/e2ee.rs:227`), and requires upstream verification
  for every request on such a host (`src/http/app/handlers.rs:1136-1152`), all
  at `be2eb416`. A client can derive the policy from the attested compose, as
  this repository's adapter does.
- **Gateway hotplug is on** (`hotplug_off: false`; the gateway has no GPUs).
- **Keys are shared across instances.** The keyset keys derive from the app
  identity through the KMS, so any instance of the app holds them. Eight probes
  of `tee.redpill.ai` saw one instance, `59a9f570…`.
- **Weights are checked at start, but the gateway does not yet appraise them.**
  Phala's [visibility page](https://phala-network.github.io/visibility/) (read
  2026-12-11 19:19 UTC) shows 19 of 21 Phala-hosted models on accepted
  releases. For those, the measured compose holds a SHA-256 manifest of every
  weight file, and the serving container checks the model directory against
  it on each start, before the engine runs. The manifests are published with
  each confidential-models release and are tied to its compose hash. We checked
  `ath-maas/ovisocr3` end to end (`weights/ovisocr3-end-to-end.txt`):
  - The live session's measured compose (`74a670b5…`; event log replayed to
    the quote with this repository's `probes/phala_machines.check`) is
    byte-identical to the compose in release `qwen4-35b-a3b-cohost/2026-12-09`.
  - Its `weights-ovisocr3` config equals the release's
    `weights.ovisocr3.sha256` (37 files).
  - The vLLM entrypoint runs `check.sh` against that manifest before
    `exec vllm serve`.

  What is still open:
  - The gateway's session claim `model_weights_provenance` still reports
    `unknown`, and Phala direct sessions report
    `serving_software_known_good: unknown`.
  - Two endpoints run code that is not tracked yet.
  - The check runs at start: files on persistent disk are re-hashed on each
    start, not on each read.
- **Legacy E2EE is still accepted.** `supported_e2ee_versions` is
  `["2", "2.1"]`. Phala plans to retire v2 on 2027-02-10, the end of the
  compatibility window in `spec/e2ee-v2.md:31`. That window promises v2
  "through at least" that date; the retirement notice has not been published
  yet.
- **`pap` defaults.** Custody is skipped unless both custody flags are given,
  and a skip still yields `VERIFIED`
  (`pap-verify/tee.redpill.ai.control-no-policy.json`). The reply is printed
  before the receipt check. `pap` does not read `tee_only`, has no OS check,
  and sends plaintext over the pinned TLS connection. With a wrong compose, a
  wrong app ID or a wrong KMS root, it rejects
  (`pap-verify/*.control-*.json`).
- **No timelock** on compose allowlist changes. Seven releases up to
  `gateway-rapid-2026-12-01` are not immutable, and eight tags have no release.

## Values that change this month

We plan to move both gateway channels to dstack 0.6.7 with the Fast Ethereum
KMS under new app IDs. When we do, these change:

- The app IDs (`0x89c51ab8…`, `0x6c752eeb…`).
- The KMS root, from Base to Fast Ethereum (`ca_pubkey` `…04ea1c6e…`).
- The chain to query for allowlists and owners, from Base to Ethereum mainnet.
- The OS image hash, MRTD and RTMR0-2, which will need a `dstack-0.6.7` entry
  in the boot-register policy for the new VM shape.
- The keyset keys and digest.
- The compose hashes.
- Any custody or app-ID pins taken from this file.

The hostnames stay the same. New measurements are published as
`gateway-stable-*` and `gateway-rapid-*` releases.

## Reproduce

```bash
H=tee.redpill.ai
curl -s "https://$H/v1/aci/attestation?nonce=$(openssl rand -hex 32)" | jq '.service_capabilities'
npx -y private-ai-proxy@0.14.0 verify https://$H \
  --accept-compose 86024c7ab23ad594a0dd03dbb89868e028b048f6819f6863c03c7f15acefacc1 \
  --accept-subject app-id:0x89c51ab856bee41efe78c40309a4deb277a02a0f \
  --accept-dstack-kms-root-public-key 02a335aea3df11d46ae0a373d3f26fbd1d208572ecc87e630e618dac693b7af721
curl -s -o /dev/null -w '%{http_code}\n' "https://$H/v1/attestation/report?model=does/not-exist-xyz&nonce=$(openssl rand -hex 32)"
cast call 0x89c51ab856bee41efe78c40309a4deb277a02a0f 'allowedComposeHashes(bytes32)(bool)' \
  0x86024c7ab23ad594a0dd03dbb89868e028b048f6819f6863c03c7f15acefacc1 --rpc-url https://mainnet.base.org
```
