# Evidence provided by Phala, 2026-12-11

Phala operates the RedPill/Phala ACI gateway and the Phala direct model machines
behind it. The gateway has a stable channel (`tee.redpill.ai`,
`inference.phala.com`, `api.redpill.ai`) and a rapid channel
(`rapid.inference.phala.com`, `venice.phala.com`). We captured these files on
2026-12-11 and 2026-12-12 (UTC) to help the maintainer re-check statements about
our deployment. This is the audited party's evidence, not an assessment. It
proposes no change to any cell, grade or verdict.

## How it was captured

- `curl` against the public endpoints, with a fresh nonce per request
  (`attestation/<host>.nonce.txt`, `venice-relay-attestation-*.request.txt`).
- `pap` from npm `private-ai-proxy@0.14.0`. Its exact commands are in
  `pap-verify/COMMANDS.txt`. `pap verify` fetched its own attestation. The
  quotes saved under `attestation/` were not appraised separately.
- `cast` against `https://mainnet.base.org` for contract state, and
  `gh release`/`gh attestation verify` for GitHub releases.
- Gateway source is cited at the running commit `be2eb416` and at `main` `7a129d44`.

What we did not do:
- No prompt was sent and no receipt was checked.
- We did not rebuild the gateway.
- We did not read the app contracts' event history; public RPCs refused the
  range. The on-chain results therefore cover only the hashes listed in
  `chain/allowed-compose-hashes.txt`.

## Statements Phala believes are out of date

| Where | Statement | Evidence | Files |
|---|---|---|---|
| `providers/redpill.md` Current gaps | `/v1/attestation/report` passes for any `model` | Unlisted and unknown models now get 404 ([#738](https://github.com/Dstack-TEE/private-ai-gateway/pull/738)). The August finding still holds for models in the host's catalog: they get 200 with the gateway's own quote, which is not an attestation of the model's machine. | `legacy-attestation-report.txt` |
| `providers/redpill.md`, `providers/phala.md` | `public_logs: true`, `RUST_LOG=info,request_outcome=debug` | `public_logs: false`, `RUST_LOG=info`. The guest journal still goes to Phala's Loki (`alloy-cvm-runtime`, `cvm-log-collector`). | `gateway-attestation-extracts.txt` |
| `providers/redpill.md`, `providers/phala.md` | `DSTACK_ROOT_PUBLIC_KEY` in `allowed_envs`; a pre-launch script writes it | Absent; the compose has no `pre_launch_script`. | `gateway-attestation-extracts.txt` |
| `data/routes.json` and `data/assessments/routes.json` for `aci-gateway-api-redpill`; `venice-phala` operator cell; `providers/redpill.md` | `api.redpill.ai` is not TEE-only | Since `gateway-stable-2026-12-02-2`, every host is TEE-only unless the measured config lists it in `allow_non_tee_domains` ([#739](https://github.com/Dstack-TEE/private-ai-gateway/pull/739); `src/aggregator/service/mod.rs:258`, default empty at `src/main.rs:195`). The running config has no such list. All five hosts report `tee_only: true` and the same 36 models. This repository's adapter read the same policy on 2026-12-08: event `chg-fdd0e9a2…`, `trust: untrusted_report`, inside an observation the adapter rejected for the boot-register reason below. Venice's relay still names `api.redpill.ai` as its downstream. | `gateway-attestation-extracts.txt`, `models.json`, `venice-relay-attestation-*` |
| `providers/redpill.md`, `providers/phala.md` | OS `dstack-0.5.9-bd369a8c`; reproduce with `cargo run --bin aci … --require-production-os` | OS `dstack-0.5.15` (`4597735f…`, `is_dev: false`). The `aci` binary and that flag were removed ([#446](https://github.com/Dstack-TEE/private-ai-gateway/pull/446)). Use `npx private-ai-proxy verify <url>`, which has no OS check. | `os-image-4597735f.txt` |
| `providers/redpill.md`, `providers/phala.md` (provenance, `dstack-verifier:0.5.11`) | Image provenance empty; the gateway is bound only by a git commit | `source_provenance` adds `launcher_source`, `source_sha256` (also measured as `PRIVATE_AI_GATEWAY_SOURCE_SHA256`) and `build_output_sha256`. `image_digest` is still `null`. All seven images are pinned by digest, including `dstack-verifier:0.6.5`. | `gateway-attestation-extracts.txt` |
| `providers/redpill.md` Current gaps (sessions) | All 135 Chutes records failed section 9.2 | `pap sessions` accepted 75 of 75 sessions, including 42 Chutes. | `pap-verify/` |
| `research/operator-review-2026-11-15/aci.md` finding 1 (dated; not edited) | `phala-direct` checks only debug, nonce, SPKI and compose | It also requires a production OS, TCB `UpToDate`, a KMS root on the published list and boot-time attestation of every GPU. It requires an app ID to be present, but does not check the app ID against any list: the running config has no `accepted_dstack_app_ids`. Of the 27 live sessions, 25 run 0.6.7 with the Fast Ethereum KMS and 2 run 0.6.5 with the Phala KMS. All have `hotplug_off: true`. | `phala-direct-sessions.txt` |
| `data/clients.json` `verifier-ts` (pinned `e9b6ae8a`) | Trusts the compose-hash payload unhashed | Since [#531](https://github.com/Dstack-TEE/private-ai-gateway/pull/531), the replay recomputes each event digest and rejects a mismatch (`clients/verifier-ts/src/dstack-event-log.ts:106-144` at `7a129d44`). | source |
| `data/clients.json` `private-ai-gateway` (pinned `e9b6ae8a`) | NEAR model attestations not fetched; Tinfoil cached for an hour | NEAR model attestations are fetched, but the per-model check does not block requests ([#627](https://github.com/Dstack-TEE/private-ai-gateway/pull/627)). The verification cache defaults to 300 s (see below). | source |

The registry cell for `pap` is still accurate for 0.14.0.

`providers/redpill.md` says no immutable deployment history was demonstrated.
We show only the current on-chain state:
- Both app contracts are UUPS proxies, so their code can be replaced.
- Their owner is a 2-of-3 Safe with no modules, no guard and no timelock.
- `requireTcbUpToDate` is true on both.
- Of 28 compose hashes checked, each contract allows only its running one
  (`chain/`).

## Deleted gateway releases

Eight gateway releases were published and later deleted. Seven tags were
deleted with them, and `gateway-prod-2026-11-28` kept its tag. Phala's
explanation: some releases were tagged for a planned rollout and then
superseded before launch, because more commits had to go in. We deleted the old
release and its tag and tagged a new one.

`release/deleted-releases.txt` lists, for each deleted release:
- when it was published;
- its compose hash, recovered from this repository's `watch/beat` digests and
  Phala's public changelog;
- whether it ever ran;
- its on-chain status.

In summary:
- Three deleted releases carried the same compose as the release that replaced
  them, which ran.
- `gateway-prod-2026-11-28` ran for 20 minutes on 2026-11-29. A DCAP-verified
  quote from that deployment is public.
- Four never ran. Two of these, `gateway-prod-2026-11-29` and
  `gateway-stable-2026-12-02`, have composes we could not recover from public
  sources.
- No recovered compose is allowed on-chain today.

On immutable releases:
- Every gateway release published since 2026-12-01 12:37 UTC is immutable.
- Seven of the deleted releases predate that. `gateway-stable-2026-12-02`
  (published at 12:06 UTC) falls between the last non-immutable release and the
  first one of the continuous run, so we cannot tell whether it was immutable.
- GitHub's documentation says an immutable release can still be deleted. Its
  tag can then be deleted too, but the tag name cannot be reused. Immutability
  therefore prevents a published release from being changed. It does not
  prevent deletion.

## Boot registers for dstack-0.5.15

This repository's daily adapter has rejected the stable hosts since
2026-12-08: `os image 4597735f… has no pinned derivation`.
`dstack-mr-0.5.15/` derives MRTD, RTMR0 (gateway shape), RTMR1 and RTMR2 for
that image. Two tools give the same values, which match the live quotes and our
`release/gateway-stable-2026-12-07.measurements.json`:
- this repository's harness (`research/dstack-mr-derivation-2026-11-05`);
- dstack-mr from dstack `v0.5.15`.

The folder also holds a proposed policy entry. It is not added to
`verifiers/dstack_boot_registers.json`, so merging this pull request does not
change the policy.

## What is still open

- **Workload pinning for Phala direct is merged but not deployed.**
  - **Today:** the gateway's check pins the platform: OS, TCB, KMS root and GPU
    attestation. It does not pin which workload runs.
  - **The fix:** [#750](https://github.com/Dstack-TEE/private-ai-gateway/pull/750)
    (merged 2026-12-08) holds upstreams to a Sigstore-signed list of accepted
    releases built from the public repository
    [Phala-Network/confidential-models](https://github.com/Phala-Network/confidential-models).
    The list passes `gh attestation verify`.
  - **Status:** the running gateway predates #750, and `/v1/accepted-releases`
    returns 404 on both channels. Enforcement ships with the next gateway
    release. It is then switched on per workload; all 8 workloads in the list
    are `enforce: false` today. Files: `accepted-releases/`.
- **Route choice is bounded only by the platform check, for now.**
  - The upstream table comes from `service.redpill.ai` (pulled every 300 s)
    or from the admin API. It is outside the TCB. Its credentials are dstack
    encrypted environment variables.
  - The gateway serves a request only through an upstream with a verified
    result and a channel binding (`src/aggregator/service/forward.rs:713-768`).
    The result is cached for 300 s by default. An upstream's
    `verifier_cache_seconds` in the pulled config replaces that default, with
    no upper bound (`src/aggregator/upstream_config/builders.rs:320`).
  - Until the release list is enforced, that check pins the platform, not the
    workload.
- **`tee_only` is reported outside the signed keyset.** The policy it reports
  comes from the measured compose, which the measured source enforces
  (`mod.rs:258`, `e2ee.rs:227`, `handlers.rs:1136-1152`). A client can derive
  the policy from the attested compose.
- **Gateway hotplug is on**, and its keys are shared by every instance of the
  app.
- **Weights are checked at start; the gateway does not appraise them yet.**
  - Phala's [visibility page](https://phala-network.github.io/visibility/)
    shows 19 of 21 models on accepted releases. For those, the measured compose
    carries a SHA-256 manifest of every weight file. The serving container
    checks the files against it on each start.
  - `weights/ovisocr3-end-to-end.txt` traces one model through this
    repository's own archive of that machine: the compose matches the release,
    and the manifest equals the published one.
  - Still open: the gateway's `model_weights_provenance` claim reads `unknown`;
    two endpoints are not tracked yet; files are re-hashed on each start, not
    on each read.
- **Legacy E2EE v2 is still accepted.** Phala plans to retire it on 2027-02-10,
  the end of the compatibility window in `spec/e2ee-v2.md:32`. That window
  promises v2 "through at least" that date, and no retirement notice has been
  published yet.
- **`pap` defaults.**
  - Without both custody flags it skips the custody check and still says
    `VERIFIED`.
  - It prints the reply before checking the receipt.
  - It does not read `tee_only` and has no OS check.

## Phala's plan for this month

We plan to move both gateway channels to dstack 0.6.7 with the Fast Ethereum KMS
under new app IDs. These values will change then:
- app IDs;
- KMS root;
- the chain that holds the allowlist (Base to Ethereum mainnet);
- OS hash, MRTD and RTMR0-2 (the policy will need a `dstack-0.6.7` entry);
- keyset and compose hashes.

The hostnames stay the same.
