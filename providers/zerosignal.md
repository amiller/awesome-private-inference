# ZeroSignal: an operator network with optional attested nodes

**Status:** Candidate, submitted by TxnLab, which makes ZeroSignal. The adapter,
route cards and assessment cells below were written by the submitter and need
independent review. Nothing here is an observatory verdict. Evidence was
captured on 2026-11-30 (node 1/3) and 2026-12-01 (node 1/4).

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
| [`zerosignal-attested-tinfoil`](../data/routes.json) | As above, with a model node 1/4 serves | The payer's client before sealing; zs-node inside the CVM; Tinfoil's router enclave; the Tinfoil model enclave it picks; built-in tool endpoints, only for tool types the caller lists |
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
- Testnet (app 765860477), 2026-11-30: 2 registered nodes, neither reachable.

Node 1/3's bound posture is `named_upstream` to `https://api.x.ai/v1` with
`zero_retention: true`. It served `grok-4.6`, `grok-4.7` and
`grok-imagine-image-2.0` on 2026-11-30, and `grok-4.7` and
`grok-imagine-image-2.0` on 2026-12-01.

Node 1/4's bound posture is `named_upstream` to `https://inference.tinfoil.sh/v1`
with `upstream_attested: true`: the node says it appraised Tinfoil's router (its
front enclave) and pins its connection to it. It serves `kimi-k3-1-pro`,
`deepseek-v4-1-flash`, `glm-5-3` and `gpt-oss-120b`, and its measured compose
lists the Tinfoil model repositories the router may send them to
(`require_model_repos`).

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
  protocol, router URL and time of its last appraisal). It is not in
  `report_data`, so it is the node's statement, not evidence.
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
   decoded by offset.
2. **Recipient.** `ephemeral_sig_v2` verifies under that key for this operator,
   node and escrow deployment, inside a window of at most 40 minutes, and
   `report_data[0:32] = sha256(recipient ‖ be64(operator_id))`.
3. **Freshness and context.** `report_data[32:64]` binds our nonce, the node id
   taken from the registry key, the attested model list and the forwarding
   posture.
4. **Quote.** Intel PCS appraisal through dcap-qvl with its TCB status, the
   TDATTRIBUTES debug byte, a replay of all four RTMRs, and
   `sha256(app_compose)` against the replayed `compose-hash`.
5. **Boot registers.** MRTD and RTMR0-2 are compared with this repository's
   dstack-mr derivations.

The `report_data` arithmetic and the ephemeral verdicts also replay against an
excerpt of the provider's own golden vectors
([`provider-vectors-7bd45fe0.json`](../tests/fixtures/zerosignal/provider-vectors-7bd45fe0.json)).
That shows agreement with the provider's code, not that the design is sound.

### Result on the retained captures

On both nodes: quote UpToDate, debug byte `0x00`, four RTMRs replay, compose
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

- **Code.** The images (`ghcr.io/txnlab/zs-node@sha256:f5de8598…` on node 1/3
  at capture, `@sha256:cad1953a…` on node 1/4) are measured and anonymously
  pullable, but their source is not published, so nobody outside TxnLab can
  rebuild them or review what they do with a prompt, including node 1/4's
  appraisal of Tinfoil's router. The protocol, both payer SDKs and `zs-proxy`
  are public.
- **Downstream, node 1/3.** The node forwards plaintext over TLS to api.x.ai,
  which presents no attestation. The posture naming it is bound into
  `report_data`. The per-response zero-retention check is the node's own, in
  that unpublished code.
- **Downstream, node 1/4.** The bound posture says the node appraised Tinfoil's
  router and pins its connection to it. Per ZeroSignal's
  [operator docs](https://docs.zerosignal.ai/concepts/confidential-compute), that
  appraisal covers the router's AMD report, its Sigstore-logged release, its TLS
  key, its model map and its prompt-cache config, at startup and on a timer, with
  a firmware floor that matches the router's. This repository's Tinfoil
  adapter rejects that router for TCB (SNP SPL `0x1B` below the `0x1D`
  AMD-SB-3037/3038 minimum, checked 2026-12-01; see [tinfoil.md](tinfoil.md)). The router then
  picks the model enclave and appraises it under Tinfoil's policy, which
  [SPEC.md](https://github.com/TxnLab/zerosignal/blob/56ce592f952fc50021fd89c3335e013a48fcc87f/SPEC.md)
  says can be looser than the node's. The payer SDKs take the node's bound bit;
  neither fetches Tinfoil's evidence itself. On the live path this adapter runs
  the `tinfoil-router` adapter on the router the bound posture names, and
  `backend_attested` carries that verdict: **False** on 2026-12-01, for the TCB
  above. That appraisal is fetched separately; nothing in `report_data` ties the
  node's pinned connection to the router instance it appraised.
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
  This submission did not scan the image itself. `public_logs` is on.
- **Not exercised:** the SDK's release-skeleton and image match, an encrypted
  request and reply, the relay hop, and GPU evidence (no node observed ran a
  local model).

## Who changes what the client accepts

The SDKs accept only compose skeletons, zs-node image digests, OS images and boot
chains compiled into a TxnLab/zerosignal release (SPEC.md §3e at 7bd45fe0), so
TxnLab alone authorizes updates. On node 1/4, which Tinfoil router releases the
node accepts follows Tinfoil's Sigstore-logged releases, with Sigstore's keys
pinned in the zs-node release. The web client is served from zerosignal.ai or
its IPFS copy. `zs-proxy` is built from public source.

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
