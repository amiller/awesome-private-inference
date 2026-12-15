# ZeroSignal: an operator network with optional attested nodes

**Status:** Candidate, submitted by TxnLab, which makes ZeroSignal. The adapter,
route cards and assessment cells below were written by the submitter and need
independent review. Nothing here is an observatory verdict. Evidence was
captured on 2026-11-30 (node 1/3) and 2026-12-01 (node 1/4), and both nodes
were captured again on 2026-12-02 (zs-node 0.38.0), 2026-12-04 (zs-node
0.39.0), 2026-12-11 (zs-node 0.42.0) and 2026-12-14 (zs-node 0.43.1).

## Claim

ZeroSignal is a protocol rather than a hosted service. Nodes run by independent
operators register in an Algorand escrow contract. The payer's own software (the
`zs-proxy` CLI, or the web client at zerosignal.ai) picks a node and seals each
prompt to that node's ephemeral age key. The request travels through a relay node
run by a different operator: the relay sees the payer's IP address and
ciphertext, and the answering node sees the prompt and the relay's address
([privacy page](https://docs.zerosignal.ai/for-users/privacy)).

Most nodes are standard nodes: they handle prompts in plaintext, so their
operators could read or keep them, and nothing a client can check rules that out.
A node can instead run inside a dstack Intel TDX CVM and publish evidence that
binds its sealing key. The payer SDKs route only to such nodes when the user
turns that on, which is off by default.

## Routes

| Route | Client mode | Plaintext holders |
|---|---|---|
| [`zerosignal-attested`](../data/routes.json) | zs-proxy with `zs.tee.require_for_models` or `X-Zs-Require-TEE`; web client with **Only use attested nodes** | The payer's client before sealing; zs-node inside the CVM; api.x.ai (node 1/3); built-in tool endpoints, only for tool types the caller lists |
| [`zerosignal-attested-tinfoil`](../data/routes.json) | As above, with a model node 1/4 serves | The payer's client before sealing; zs-node inside the CVM; the Tinfoil model enclave Tinfoil's gateway picks among those the node admitted (by zs-node's source, the gateway relays ciphertext); built-in tool endpoints, only for tool types the caller lists |
| [`zerosignal-default`](../data/routes.json) | Defaults | The payer's client; the selected node and its operator; any hosted provider that node forwards to |

Which attested route a request takes depends on the model: attested-only routing
admits both nodes.

### Registry census

Read with the provider's own discovery example (`go/examples/discovery` at
TxnLab/zerosignal 7bd45fe0, then 56ce592f) against escrow app 3628061142,
unauthenticated:

- 2026-11-30: 8 registered nodes from 3 operators. 7 were reachable. One, node
  1/3 (`e7bc5fd7…-9090.dstack-pha1-prod5.phala.network`, zs-node 0.36.0,
  protocol 9.14), advertised `dstack-tdx` and passed the SDK's verifier. The
  other seven advertised no TEE.
- 2026-12-01: 9 registered nodes from the same 3 operators. 8 were reachable. Two
  advertised `dstack-tdx` and passed the SDK's verifier, both run by operator 1
  (TxnLab) on zs-node 0.37.0: node 1/3, and the new node 1/4
  (`7b5169ab…-9090.dstack-pha1-prod5.phala.network`).
- 2026-12-02 (the two attested nodes only, not a full census): both report
  zs-node `0.38.0+c71db35`, and both measured composes name
  `ghcr.io/txnlab/zs-node@sha256:6a923b79…`, the image the v0.38.0 release
  workflow pushed. Same OS image, postures and model lists as on 2026-12-01.
- 2026-12-04 (the two attested nodes only): both report zs-node
  `0.39.0+55bd67c`, and both measured composes name
  `ghcr.io/txnlab/zs-node@sha256:9d388f61…`, the image the v0.39.0 release
  workflow pushed. Node 1/4's config now pins Tinfoil's model enclaves by
  config-registry project (below). Same OS image, postures, model lists and
  operator inputs as on 2026-12-02.
- 2026-12-11 (the two attested nodes only): both report zs-node
  `0.42.0+4ccd961`, and both measured composes name
  `ghcr.io/txnlab/zs-node@sha256:361b764c…`, the image the v0.42.0 release
  workflow pushed. Node 1/4 now forwards through Tinfoil's gateway (below).
  Same OS image, model lists and operator inputs as on 2026-12-04; node 1/3's
  posture is unchanged.
- 2026-12-14 (the two attested nodes only): both report zs-node
  `0.43.1+13d3e9e`, and both measured composes name
  `ghcr.io/txnlab/zs-node@sha256:cb14c37e…`, the image the v0.43.1 release
  workflow pushed. By its source, v0.43.1 adds a check of each Tinfoil model
  enclave's NVIDIA GPUs (below). Node 1/4's measured compose differs from
  2026-12-11 only in that image digest. Same OS image, postures, model lists,
  pins and operator inputs as on 2026-12-11.
- Testnet (app 765860477), 2026-11-30: 2 registered nodes, neither reachable.

Node 1/3's bound posture is `named_upstream` to `https://api.x.ai/v1` with
`zero_retention: true`. It served `grok-4.6`, `grok-4.7` and
`grok-imagine-image-2.0` on 2026-11-30, and `grok-4.7` and
`grok-imagine-image-2.0` on 2026-12-01.

Node 1/4 serves `kimi-k3-1-pro`, `deepseek-v4-1-flash`, `glm-5-3` and
`gpt-oss-120b` from Tinfoil, with `upstream_attested: true` in its bound
posture, and its measured compose pins the Tinfoil model enclaves it may use
(`require_model_repos`). Through 2026-12-04 the posture named
`https://inference.tinfoil.sh/v1`. As zs-node's source described it then, the
node appraised Tinfoil's router (its front enclave) and pinned its connection
to it, and the router picked and appraised the model enclave; no router
evidence from the node is retained here. On zs-node 0.38.0 and earlier the
pins were GitHub repositories (`tinfoilsh/confidential-*`), matched against
the `repo` in the router's model map. By 2026-12-03 the router's published
model map named a config-registry `project` for each model instead (as the
submitter read it then; not retained), so the repository pins no longer
constrained what it checked. From 0.39.0 (the
2026-12-04 capture) the node matches the project, and its config pins the four
projects (`tinfoil-inference/*`).

On 2026-12-11 (zs-node 0.42.0) the posture names
`https://inference-gateway.tinfoil.sh/v1` and the measured compose names
`protocol: tinfoil-gateway/v1` with the same four projects. As zs-node's
source describes that protocol, the node appraises every model enclave the
gateway lists for its models and seals each request body to the HPKE key of
one that passed (Tinfoil's Encrypted HTTP Body Protocol), so the gateway would
relay ciphertext and the router is off the path. The bundle's
`upstream_attestation` block lists the enclaves the node says it admitted, as
`{model, host, keyset_digest}`. It is unsigned, and no enclave's own report or
GPU evidence is retained here.

All models on both nodes have `weights_state` 3 (unverifiable from the node).
Both advertise the egress built-ins `zs_web_search` and `zs_web_read`. No node
observed ran a model inside its own enclave.

## Evidence surface

- **Details:** `GET <base>/v1/zs/details`. Plaintext JSON carrying the operator
  and node ids, the on-chain `signing_addr`, and the ephemeral recipient with its
  `ephemeral_sig_v2`, window and deployment.
- **Attestation:** `GET <base>/v1/zs/attestation?nonce=<64 hex>`. The TDX quote,
  the full dstack event log, the `app_compose` preimage, `posture`,
  `app_models`, the echoed nonce and Intel collateral. No API key is needed. A
  node with `upstream_attested` also returns an `upstream_attestation` block (the
  protocol, the upstream's report URL, keyset digest and time of its last
  appraisal, and under `tinfoil-gateway/v1` the admitted enclaves). It is not in
  `report_data`, so it is the node's statement, not evidence. Each listed
  enclave's own document can be re-fetched with a fresh nonce at the report URL
  with `&enclave=<host>`.
- **Registry:** the escrow box `"n:" + be64(operator_id) + be64(node_id)` on
  any public Algorand node API.

```bash
curl "https://e7bc5fd7c3956c26bb35c4a4045ae7729e0ee0fb-9090.dstack-pha1-prod5.phala.network/v1/zs/attestation?nonce=$(openssl rand -hex 32)"
```

## What the adapter checks

[`verifiers/zerosignal.py`](../verifiers/zerosignal.py) (shape
`zerosignal-dstack`) reuses this repository's `dstack_tdx` and
`dstack_boot_registers`. Each check is altered on its own in
[`tests/test_zerosignal.py`](../tests/test_zerosignal.py):

1. **Registry.** The node's box contains the advertised signing key and the exact
   fetched base URL, as a whole field. It is matched by containment rather than
   decoded by offset. A node with no box is rejected.
2. **Recipient.** `ephemeral_sig_v2` verifies under that key for this operator,
   node and escrow deployment, inside a window of at most 40 minutes, and
   `report_data[0:32] = sha256(recipient ‖ be64(operator_id))`.
3. **Freshness and context.** `report_data[32:64]` binds our nonce, the node id
   taken from the registry key, the attested model list and the forwarding
   posture. A requested model outside that list is rejected.
4. **Quote.** Intel PCS appraisal through dcap-qvl, with a current TCB
   required, the TDATTRIBUTES debug byte, a replay of all four RTMRs, and
   `sha256(app_compose)` against the replayed `compose-hash`.
5. **Boot registers.** MRTD and RTMR0-2 are compared with this repository's
   dstack-mr derivations.

A posture's `upstream_attested` claim is bound but not appraised: an appraisal
of the upstream fetched by this repository would not be tied to the node's
connection, so the backend layer stays unknown.

The appraisal tests mock the live Intel PCS fetch. Each retained quote is also
verified offline against the collateral bundled with it, at the bundle's
`generated_at`.

The `report_data` arithmetic and the ephemeral verdicts also replay against an
excerpt of the provider's own golden vectors
([`provider-vectors-7bd45fe0.json`](../tests/fixtures/zerosignal/provider-vectors-7bd45fe0.json)).
That shows agreement with the provider's code, not that the design is sound.

### Result on the retained captures

On both nodes, in all ten captures: quote UpToDate against its bundled collateral, debug byte `0x00`, four RTMRs replay, compose
preimage hashes to the measured value, storage-encrypted `1`, registry match,
recipient verified, nonce bound. Node 1/4's measured key provider is Phala's
current KMS root (`e8e325a4…`). Both rows are **rejected on boot-register
policy**: both nodes run dstack-0.6.5 (`os-image-hash 4771a29e…`), for which this repository has no
dstack-mr derivation. ZeroSignal's SDKs pin their own values for that image,
measured by booting it rather than derived. Those values match this quote, but
they are the provider's reference, not this repository's. The test suite uses
them only as a positive control. For the two images both sides cover (dstack
0.5.9 `bd369a8c…` and 0.5.12 `8db40cb2…`), the provider's measured MRTD
(two-pass), RTMR1 and RTMR2 equal this repository's derivations.

Even with a derived row the verdict would be `not_checked`, never `verified`:

- **Code.** Each node's measured compose names a zs-node release image by
  digest. Since 2026-12-02 those releases are built from public source at
  [TxnLab/zs-node](https://github.com/TxnLab/zs-node) (FSL-1.1-ALv2), including
  node 1/4's appraisal of Tinfoil's enclaves (`internal/upstreamattest`), by a
  release workflow designed to rebuild byte for byte. The submitter rebuilt each
  release seen in a capture and got its measured index digest; [Rebuild](#rebuild)
  says how and lists them. This repository has not repeated those rebuilds, and
  the adapter does not check them, so
  `code_measurement_reproducible` is unknown, not true. The earlier captures'
  images (`@sha256:f5de8598…` on node 1/3, `@sha256:cad1953a…` on node 1/4)
  were built before the source was published and cannot be rebuilt from it.
- **Downstream, node 1/3.** The node forwards plaintext over TLS to api.x.ai,
  which presents no attestation. The posture naming it is bound into
  `report_data`. The per-response zero-retention check is the node's own code,
  not anything xAI attests.
- **Downstream, node 1/4.** Since 2026-12-11 the measured compose names
  Tinfoil's gateway protocol (`tinfoil-gateway/v1`), under which, by its source,
  the node appraises Tinfoil's model enclaves itself
  ([SPEC.md § 3e](https://github.com/TxnLab/zerosignal/blob/e751103c1386439e3e7124d844fbc5364d66da12/SPEC.md)).
  None of that appraisal is established here. The captures hold no enclave
  reports or GPU evidence, only the node's unsigned list of admitted enclaves,
  and the only measured change between the 2026-12-11 and 2026-12-14 captures
  is the zs-node image digest. What follows therefore rests on that digest,
  the submitter's rebuild of it, and the source at
  [`13d3e9e5`](https://github.com/TxnLab/zs-node/tree/13d3e9e5d36d869f0f679dce951465bd29473bbc/internal/upstreamattest).
  As zs-node's
  [`docs/tee.md`](https://github.com/TxnLab/zs-node/blob/13d3e9e5d36d869f0f679dce951465bd29473bbc/docs/tee.md)
  and ZeroSignal's
  [operator docs](https://docs.zerosignal.ai/concepts/confidential-compute#using-tinfoils-gateway)
  describe it, at startup and on a timer the node checks, for every enclave the gateway
  lists (up to 64 per model), with its own nonce: the TDX quote at an
  up-to-date TCB, or the Turin SEV-SNP report at or above a pinned floor (SNP
  7, microcode 0x75, below AMD's newest fixes); the config, endorsed by
  Tinfoil's config registry under a key the release pins, logged in Rekor,
  timestamped, approved within seven days, from a pinned project, and equal to
  the quote's MRCONFIGID or the report's HOST_DATA; the runtime image,
  platform and containers against Tinfoil's signed releases; and the HPKE key
  the quote commits to. From 0.43.1 it also checks each NVIDIA GPU's SPDM
  measurement report, collected for the node's nonce and committed to by the
  quote: signed by a key chaining to NVIDIA's pinned device root, every
  measurement equal to NVIDIA's signed driver and VBIOS RIMs (under NVIDIA's
  pinned RIM root), no certificate revoked (OCSP), the driver at or above a
  per-branch floor from NVIDIA's December 2026 bulletin, and one Hopper GPU or
  any number of Blackwell GPUs per enclave. The GPU report is not bound to the
  CPU beside it, so the node relies on the appraised enclave code to collect it
  from its own GPUs, and NVIDIA's firmware is closed, so it is matched to
  NVIDIA's signed values rather than to source. The source seals each request
  to one admitted enclave's key. The tests recompute the block's
  `keyset_digest` from its enclave list as § 3e defines. This repository does
  not appraise the enclaves: the adapter records the node's upstream claim as
  `not_checked` with `backend_attested` unknown, and
  `verifiers/tinfoil_sev.parse` does not take Turin reports. The enclave list
  is outside `report_data`, and the per-request sealing is observable only by
  the node. The payer SDKs take the node's bound bit; neither fetches
  Tinfoil's evidence itself. Before 2026-12-11 the node forwarded to Tinfoil's
  router, which [tinfoil.md](tinfoil.md) assesses.
- **Operator inputs.** `allowed_envs` carries host-supplied values
  (`NODE_LLM_OPENAI_API_KEY`, `NODE_IMAGE_LLM_OPENAI_API_KEY`,
  `ZS_MNEMONIC_URLS`) on both nodes. The measured Phala pre-launch script
  (v0.0.20 on node 1/3, v0.0.21 on node 1/4) appends
  `/dstack/user_config` `ssh_authorized_keys` to root's `authorized_keys`, an
  unmeasured path. It has nothing to reach on a dstack-0.6.5 production image:
  dstack's build fails if that image contains `sshd`, `login`, a getty, a debug
  shell or `logind`
  ([`prod_forbidden_paths`](https://github.com/Dstack-TEE/dstack/blob/mkosi-os-v0.6.5/os/mkosi/parity.json),
  enforced by
  [`check-parity.py`](https://github.com/Dstack-TEE/dstack/blob/mkosi-os-v0.6.5/os/mkosi/tests/check-parity.py#L75-L77)).
  This submission did not scan the image itself. `public_logs` is on. On
  2026-12-02 node 1/3 also runs pre-launch script v0.0.21.
- **Not exercised:** the SDK's release-skeleton and image match, an encrypted
  request and reply, the relay hop, and GPU evidence from a node's own CVM (no
  node observed ran a local model). Tinfoil's enclave and GPU evidence is,
  by zs-node's source, checked by node 1/4; none of it is retained or checked
  here.

## Who changes what the client accepts

The SDKs accept only compose skeletons, zs-node image digests, OS images and boot
chains compiled into a TxnLab/zerosignal release (SPEC.md §3e at 7bd45fe0), so
TxnLab alone authorizes updates. On node 1/4, which Tinfoil model enclaves the
node accepts follows Tinfoil: configs its config registry endorses, under a key
pinned in the zs-node release, and runtime images and containers from its
Sigstore-logged releases, with Sigstore's keys pinned in the zs-node release.
Which GPU firmware it accepts follows NVIDIA's signed reference values, under
NVIDIA roots pinned in the release, above a driver floor the release sets. The web client is served from zerosignal.ai or
its IPFS copy. `zs-proxy` and zs-node are built from public source.

## Rebuild

zs-node's release workflow
([`release-docker.yml`](https://github.com/TxnLab/zs-node/blob/main/.github/workflows/release-docker.yml))
sets `SOURCE_DATE_EPOCH` to the tagged commit's time, exports with
`rewrite-timestamp=true` and turns provenance off; from v0.39.0 it also pins
the BuildKit image by digest. From v0.43.1 a separate job logs signed SLSA
build provenance for the pushed index in Rekor, kept beside the image so it
cannot move the digest. The Dockerfile pins its Go base image (and from
v0.39.0 its syntax frontend) by digest and builds `FROM scratch`. To rebuild
the release a node measures, take the version from its `/v1/zs/details` and
repeat the workflow from a fresh clone:

```bash
TAG=v0.43.1   # the release to rebuild
git clone https://github.com/TxnLab/zs-node && cd zs-node && git checkout "$TAG"
# A fresh builder on the BuildKit image the tag's workflow pins
# (v0.38.0 and earlier pin none; see below).
docker buildx create --name rb --driver docker-container --driver-opt \
  "image=$(sed -n 's/^ *driver-opts: *image=//p' .github/workflows/release-docker.yml)"
SOURCE_DATE_EPOCH=$(git log -1 --pretty=%ct) docker buildx build --builder rb --no-cache \
  --platform linux/amd64,linux/arm64 --provenance=false --sbom=false \
  --build-arg VERSION="${TAG#v}" --build-arg COMMIT="$(git rev-parse --short=7 HEAD)" \
  --label org.opencontainers.image.source=https://github.com/txnlab/zs-node \
  --label 'org.opencontainers.image.description=Operator node for the ZeroSignal.ai private inference network' \
  --label org.opencontainers.image.licenses=FSL-1.1-ALv2 \
  --output type=oci,dest=../zs-node.oci.tar,rewrite-timestamp=true .
```

Write the output outside the checkout. The build context is the whole
checkout, and a tarball left in it marks the next build's binary
`vcs.modified=true`, which changes every digest.

Use a fresh builder, as the release runner does. Even with `--no-cache`, a
builder that ran before the release commit can reuse its cached
`WORKDIR /app` layer. That layer's mtime is then older than
`SOURCE_DATE_EPOCH`, so `rewrite-timestamp` leaves it, and the digest
changes.

v0.38.0 and earlier also need BuildKit running as linux/amd64, like the
release runner. Their builder stage runs on `$BUILDPLATFORM` and copies its
`ca-certificates.crt` into the image, and `rewrite-timestamp` clamps only
timestamps later than `SOURCE_DATE_EPOCH`, so the file keeps the base image's
own mtime, which differs by 71 seconds between the amd64 and arm64 variants of
the pinned Go image. From v0.39.0 the Dockerfile sets that mtime to epoch 0.
For those tags, replace the `buildx create` line with `docker run -d
--platform linux/amd64 --privileged --name bk moby/buildkit:buildx-stable-1`
and `docker buildx create --name rb --driver remote docker-container://bk`.

The Dockerfile's `apk add ca-certificates git` reads Alpine's live package
index. In the rebuilds below that step left the base image's
`ca-certificates` package, and so the copied file, unchanged.

Rebuilds by the submitter, each from a fresh clone and a fresh builder:

| Release | Commit | Rebuilt | BuildKit | Index (= measured) | amd64 | arm64 |
|---|---|---|---|---|---|---|
| v0.38.0 | `c71db355` | 2026-12-02 | `buildx-stable-1` as linux/amd64 | `sha256:6a923b79…` | `1e9c65f1…` | `b3d542d3…` |
| v0.39.0 | `55bd67cc` | 2026-12-04 | the pinned `v0.35.1`, native arm64 | `sha256:9d388f61…` | `2d7eebbb…` | `55dc0038…` |
| v0.42.0 | `4ccd9617` | 2026-12-11 | the pinned `v0.35.1`, native arm64 | `sha256:361b764c…` | `760b7f82…` | `0a06783b…` |
| v0.43.1 | `13d3e9e5` | 2026-12-14 | the pinned `v0.35.1`, native arm64 | `sha256:cb14c37e…` | `d87218c2…` | `b5ef9d35…` |

## Reproduce

```bash
python -m pytest tests/test_zerosignal.py
python - <<'PY'
from verifiers import zerosignal
for url, model in [
    ("https://e7bc5fd7c3956c26bb35c4a4045ae7729e0ee0fb-9090.dstack-pha1-prod5.phala.network", "grok-4.7"),
    ("https://7b5169ab90bd1c1cb690530098877469ee72278e-9090.dstack-pha1-prod5.phala.network", "glm-5-3"),
]:
    r = zerosignal.verify(None, url, model)
    print(model, r.details["verification_status"], r.details["verification_reason"])
PY
```

The live call contacts the node, Intel PCS and a public Algorand API.
