# TrustedRouter's confidential tier binds the client to a pinned gateway enclave, while each upstream's operator still decides at run time which code reads the prompt

TrustedRouter's Python and JS SDKs refuse to send a confidential-tier prompt until the gateway answers on that same TLS session with a Google-signed Confidential Space token carrying the session's TLS exporter and an image digest the caller pinned. The gateway then forwards only to upstream routes compiled into its measured image, and it verifies each upstream before sending. What it accepts on the upstream side, though, is mostly set outside TrustedRouter's release. On Tinfoil it accepts whatever release of `confidential-model-router` Tinfoil's GitHub proxy reports as latest. On Maple it accepts any PCR0 in Maple's signed history on GitHub. On Confidential.ai it accepts operator-signed policy and route changes. On Chutes it pins the VM image but not the model container. Privatemode and the Phala embedding route are the exceptions: their accepted measurements are compiled into the gateway. All of this holds only for a client that uses a TrustedRouter SDK and supplies the pin. The integration TrustedRouter's README tells users to set up is a plain OpenAI client pointed at `api.trustedrouter.com`, and that client checks nothing.

Pins and captures:
- Gateway: `Lore-Hex/quill-cloud-proxy` at `d25b71a015d280e856b4307c9fd0849b46bfef87` (2026-12-15). This is the `commit` of the Sigstore-signed `gcp-release.json` and the tag of the image the live GCP token reports. `main` HEAD `cd2521be` is nine commits ahead. On the confidential path that difference adds one Maple route (`deepseek/deepseek-v4.1-flash-1214`) and changes the Maple helper.
- SDKs: `trusted-router-py` `f75a9910` (2026-12-12), `trusted-router-js` `ddc29d33` (2026-12-12). Control plane: `quill-router` `cbcda2d1` (README and the route-candidate payload only).
- Live captures, 2026-12-15 22:24:54–56 UTC, under `captures/trustedrouter/`. Nonces are in `nonces.txt`. The captures are the three `/attestation` responses, the trust manifests with their bundles, and `subprocessors.json`. No prompts were sent and no API key was used.

Evidence used: source inspection at the pins above, plus the captures. Some hop-2 facts were read from source by agents and were not machine-checked; each such fact carries a citation. Nothing was built or run.

## Path

1. **Client to gateway.** The gateway is `api.trustedrouter.com` (GCP Confidential Space, Intel TDX). AWS Nitro (`api-aws`) and Azure SEV-SNP (`api-azure`) planes serve the same API. The tier is set three ways: the model alias `trustedrouter/e2e` or `trustedrouter/confidential`; `provider.min_privacy` of `confidential`, `e2e` or `trusted`; or an `api.confidential.*` or `api.trusted.*` hostname. TLS terminates inside the gateway.
2. **Gateway to control plane.** The gateway calls `trustedrouter.com`, which is not attested, for authorization and settlement. The control plane chooses the route. The gateway refuses any route that is not an exact compiled (provider, model, upstream-model) row.
3. **Gateway to upstream.** Compiled confidential rows exist for Tinfoil, Privatemode, Chutes, Maple and Confidential.ai, plus one Phala embedding row. The "trusted" floor narrows this to Tinfoil and Privatemode. NEAR AI has no confidential row.

The standard tier forwards plaintext to ordinary provider APIs. The ZDR tier also forwards plaintext to non-TEE providers, under the providers' zero-retention terms. Neither is reviewed here.

## Upstream paths

Hop 1 is the same in every row:
- The SDK verifies the gateway's Google token against a caller-supplied image digest and the live TLS exporter.
- The control plane, outside any enclave, picks the row among compiled routes unless the caller pins `provider.only`.
- The control plane receives request metadata but not the prompt (Notes 5 and 6).

| Upstream path | behaviour set outside what the client checks | code with no readable source | where prompt data goes besides the reply | what the message format lets a relay do | a change the client would accept unseen |
|---|---|---|---|---|---|
| Tinfoil (`inference.tinfoil.sh`) | The accepted router code is whichever signed `confidential-model-router` tag `api-github-proxy.tinfoil.sh` reports as latest. The gateway pins no code digest. Model enclaves behind the router are not checked by the gateway. | None at the gateway. The router's model enclaves were not examined. | Tinfoil router and model enclave. `user_cache_secret`, an unkeyed hash of the workspace ID. | TLS to an SNP-attested SPKI, pinned before any byte is sent. The reply is authenticated by that session only, with no Tinfoil signature. | Any new signed tag in `tinfoilsh/confidential-model-router` that Tinfoil's proxy serves as latest. |
| Privatemode (`api.privatemode.ai`) | The vendor proxy enforces a manifest compiled into the gateway. The manifest names `SeedshareOwnerPubKeys`, a recovery key held outside the measurement [i]. | None in the image. `privatemode-proxy` is built from public source pinned by hash. Its verifier was not read here. | Privatemode coordinator and workloads. `cache_salt`, an unkeyed hash of the workspace ID. Privatemode's edge sees the model, the account and the input length. | Proxy-side encryption to an attested inference secret [i, vendor design]. The receipt records tier `tls-webpki`, with no upstream proof. | None found without a new gateway image. |
| Chutes (E2EE via `api.chutes.ai`) | Chutes's API picks the chute, the instance and the `confidential_compute` flag. Pins cover the sek8s VM (MRTD plus RTMR0-3) but not the model container. The NRAS JWKS is fetched with no chain to an NVIDIA root. | The chute container that runs inside a pinned VM is not identified by the evidence. | The Chutes instance. Usage events, which come back unauthenticated. | Headers (`X-Chute-Id`, `X-Instance-Id`, `X-E2E-Nonce`) sit outside the AEAD, which has no AAD. Misrouting fails to decrypt. Reply chunks carry no sequence number, so a relay can drop, reorder or duplicate them; the gateway only requires that an encrypted terminal marker arrive before `[DONE]`. | Any container Chutes admits into a pinned VM image. |
| Maple (`enclave.trymaple.ai`, Nitro) | PCR0 is accepted from Maple's embedded list, from TrustedRouter's pin, or from Maple's signed history on GitHub `master`, fetched per request. The front enclave alone binds the GPU worker. | The Maple SDK that does the Nitro, nonce and key checks is downloaded at build time (public, pinned by hash) and was not read here. | The Maple front and GPU worker. `cache_root`, derived from the workspace ID. | Not determinable from this commit; it depends on the SDK's Transport V2. | Any PCR0 Maple signs into its history. |
| Confidential.ai (C8s, one model) | Accepted policy and route transitions are signed by the provider's operator. Gateway images tagged v0.23.7 or later from a fixed GHCR repo are accepted automatically. The gateway checks no GPU evidence. | The TEErminator attester internals were not read. | The C8s router and the mesh behind it. | TLS to a pinned leaf taken from the verdict. The reply is authenticated by TLS only. | Operator-signed C8s transitions that match the compiled shape. |
| Phala (embedding only, GCP) | Worker evidence comes from the front's session record and can be up to 1 h old; the gateway does not challenge the worker. | Not read: upstream `aci-verify` and `aci-protocol` binding functions at `86dbcbb`. | The Phala front and worker. | TLS to a compiled SPKI. An Ed25519 receipt binds the exact sent and received bodies. | None found without a new gateway image. |

## Notes

Paths below are relative to each repo. `qcp/` stands for `quill-cloud-proxy/enclave-go/`. `py/` stands for `trusted-router-py/src/trustedrouter/`. `js/` stands for `trusted-router-js/src/`.

### 1. Hop 1: what the SDK checks, and when

**Default behaviour.**
- A `TrustedRouter(api_key=...)` client verifies nothing. The verified transport exists only when `gateway_policy` is passed (`py/_client_sync.py:166-170`).
- Before every attempt the SDK classifies the request as private if any of these hold (`py/_verified_transport.py:26-52`; JS `js/internal/verified-inference.ts:4-16`):
  - the hostname has a `trusted` or `confidential` label;
  - `provider.min_privacy` is one of trusted, confidential, e2e, e2ee, max or maximum;
  - any model id matches `trustedrouter|nyte/(trusted|confidential|e2e)`.
- A private request without a policy raises (`py/_verified_transport.py:206-214`, called at `py/_transport.py:160`; `js/internal/transport.ts:776-777`). So the SDK fails closed for the confidential tier, but only after the caller has supplied a pin.
- The policy must carry non-debug `sha256:` digests, or Nitro PCR0s in Python (`py/_verified_transport.py:55-61`; `js/internal/verified-inference.ts:20-24`).
- A request that names only an upstream with `provider.only` is not classified as private.
- The README's migration prompt tells users to repoint an existing OpenAI client at `api.trustedrouter.com` with `min_privacy: "confidential"` (`quill-router/README.md:25-33`). That client performs none of these checks.

**Token checks** (`py/attestation.py:366-550`):
- Google RS256 signature against Google's JWKS, fetched live.
- Issuer, `exp`, `dbgstat == disabled-since-boot`, `swname == CONFIDENTIAL_SPACE`, `secboot` and `hwmodel ∈ {GCP_AMD_SEV, GCP_AMD_SEV_ES, GCP_INTEL_TDX}` (`:393-408`; JS `js/attestation.ts:598`).
- Audience `quill-cloud`.
- A non-empty image pin, then the image digest, and the reference if pinned (`:423-461`).
- The caller's 32-byte nonce.
- The RFC 9266 exporter of the client's own TLS session, which must differ from the nonce (`:505-513`).
- The SHA-256 of the connection's TLS leaf certificate, which must appear in the token (`:515-543`).

The SDK does not read `env_override`, `support_attributes` or `tdx.gcp_attester_tcb_status`, and it does not compare the token's second nonce entry, a hash of the gateway's bootstrap device list (`qcp/cmd/enclave/main.go:287`; `attestation_gcp.go:618-627`), with any expected value.

`verify_gateway_attestation_document()` runs the same token checks with no TLS binding and reports `binding: "none"`. Its documentation states that a relay can obtain such a token for the caller's nonce and still serve the traffic itself (`py/attestation.py:64-75,720-735`). The SDK's inference transport uses the session path below.

**Same-socket session.** `verify_gateway_session` opens one TLS connection, checks the certificate against the hostname, takes the exporter, fetches `/attestation?nonce=` on that socket, verifies it, and returns the socket for the request (`py/session.py:399-470`). Every retry and region failover makes a new verified connection.

**Gateway side.**
- The token nonces are `[sha256(leaf), sha256(device blob), exporter, caller nonce]` (`qcp/internal/attestation/attestation_gcp.go:614-641`).
- `/attestation` returns 503 rather than emit a token without an exporter (`qcp/cmd/enclave/main.go:1109-1120`).
- Only one caller-chosen value enters the list, so a relay holding the TLS key cannot get both the client's exporter and the client's nonce into one token.

**Live capture.**
- The GCP token's RS256 signature verifies against Google's Confidential Space JWKS. The script is `captures/trustedrouter/verify_gcp_jwt.py`. As a negative control, a payload with one byte changed fails.
- The token contains our nonce. Its image digest `sha256:bab8371b…4d49` equals the digest in the signed `gcp-release.json` and in `gcp/stage-d-accepted.json` (sequence 1813).
- It reports `hwmodel GCP_INTEL_TDX`, `dbgstat disabled-since-boot`, `support_attributes [LATEST, STABLE, USABLE]` and `gcp_attester_tcb_status UpToDate`.

**Where pins come from.** The caller supplies them. The SDKs offer two helpers:
- `policy_from_trust_release()` (Python and JS) fetches `trust.trustedrouter.com/trust/gcp-release.json` with no signature check and pins every digest it lists (`py/attestation.py:213-263`; `js/attestation.ts:206`). `mirrors.json` places that site on GitHub Pages.
  - It copies only the GCP image digests and references. It never sets `expected_nitro_pcr0s`, so a caller of the AWS plane must supply PCR0 values itself (`py/attestation.py:213-251`).
- `policy_from_signed_gcp_release()` (Python only) verifies a Sigstore bundle whose identity must be `Lore-Hex/quill-cloud-proxy/.github/workflows/publish-trust-gcp.yml@refs/heads/main`, then pins one digest that the caller supplies together with the policy's SHA-256 (`py/_release_provenance.py:11-58`).

So a new gateway release is accepted silently by callers of the unsigned helper. Callers of the signed helper, or callers who build their own policy, must rotate pins themselves.

During a rollout the deploy workflow publishes a transitional accepted set: the previous accepted digests, the digests still running, and the new one (`quill-cloud-proxy/.github/workflows/deploy-enclave-gcp.yml:416,520-543`). A later job collapses it to the new digest once every region passes (`:1786-1892`). The captured `gcp-release.json` lists one digest. At `main` HEAD `cd2521be`, the committed `trust-page/accepted-image-digests-gcp.txt` lists three: `366eb384…`, the captured `bab8371b…`, and the new `c2e3c1e9…`. A caller of the unsigned helper during a rollout accepts every digest in the transitional set.

The captured bundles' leaf-certificate SANs match these workflow identities, and the signatures over the artifacts verify (`captures/trustedrouter/verify_bundles.py`). The Fulcio chain and Rekor inclusion were not checked.

**AWS and Azure planes.**
- Python verifies Nitro: AWS root, COSE, 5-minute timestamp, PCR0 only, nonce, TLS SPKI in `public_key`, certificate hash and exporter in `user_data` (`py/_nitro.py:100-164`). JS has no Nitro verifier.
- `aws-release.json` marks its source commit `"source_commit_provenance": "operator-asserted"`.
- Neither SDK verifies Azure MAA tokens. Both SDKs refuse receipts whose attestation is a Nitro document or an MAA token (`py/receipts.py:607-610`; `js/receipts.ts:917-920`). A private request to `api-azure` under a GCP policy fails verification rather than falling back (README `trusted-router-py:76-77`).
- In our captures, the Azure token's `x-ms-sevsnpvm-hostdata` equals the signed `hostdata-azure.txt` and its runtime claims carry our nonce. The Nitro document contains our nonce bytes and the signed PCR0 bytes. Neither signature was verified.

### 2. TLS key custody

- The GCP TLS and ACME keys live in the bucket `quill-cloud-proxy-acme-sealed-v1`. Each object is AES-GCM encrypted under a fresh data key, which Cloud KMS key `acme-workload-wrap-v2` wraps (`qcp/internal/enclavetls/sealedcache.go:35-121`; `qcp/cmd/enclave/acme_cache_gcp.go:22-50`).
- KMS access uses a federated token exchanged from a Confidential Space attestation token (`qcp/internal/byokcache/confidential_space_token.go:24-90`).
- The release preflight expects the KMS and bucket bindings to name the principal `…/workloadIdentityPools/trustedrouter-batch/attribute.image_digest/<digest>` (`quill-cloud-proxy/tools/check_gcp_tls_admission.py:9-47`). A deny policy blocks decrypt for every principal outside that pool (`quill-cloud-proxy/infra/gcp/tls-cache/deny-direct-decrypt.json`).
- These IAM bindings, the deny policy and the pool's attribute mapping are GCP project configuration. They are outside the measurement and the token. Whoever administers project `quill-cloud-proxy` can grant decrypt to another principal.
- A holder of the TLS key still fails a client's exporter check (Note 1). It can, however, serve any client that does not run the SDK verifier, including the OpenAI-client integration.

### 3. Hop 2: what the gateway checks, and who picks

**Route gate.**
- Every authorization and every dispatch must match an exact compiled row (`qcp/internal/trustedrouter/confidential.go:96-169`; `qcp/internal/llm/multi.go:182`; rows at `confidential_routes.go:6-41`, `confidential_ai_multi.go:8`, `phala_multi.go:6`). The comment says "Additions require a measured enclave release" (`confidential_routes.go:3-4`).
- Broadcast destinations with content are refused (`confidential.go:128-132`).
- The Trusted floor allows only `tinfoil` and `privatemode` (`confidential.go:141`).
- De-identification and the polyphemus model are refused on private requests (`qcp/cmd/enclave/main.go:1447-1450`), and so is web search (`responses_web_search.go:755`).

**Who picks the route.**
- The control plane's authorization supplies the provider, model, upstream model and route candidates (`quill-router/src/trusted_router/routes/internal/gateway.py:3591-3600`). The client narrows them with `provider.only`, which is enforced at `confidential.go:100-111`.
- The gateway checks that the authorized model matches the requested one only when fallbacks are disabled. With the `trustedrouter/e2e` alias, any compiled row is acceptable (`qcp/cmd/enclave/routing_integrity.go:15-80`).

**Tinfoil.**
- The gateway requires two fingerprint sources to agree before it sends (`qcp/internal/llm/tinfoil_attest.go:495-533`):
  - a raw REPORT_DATA parse;
  - `attest-sidecar`, which runs a vendored fork of tinfoil-go v0.12.0 (`qcp/sidecar/go.mod:12,15`). It verifies the Genoa chain with an embedded ARK/ASK and VCEKs fetched through `kds-proxy.tinfoil.sh`, enforces a minimum TCB, and sets debug and migration off (`qcp/third_party/tinfoil-verifier/attestation/sev.go:22-149`).
- **Code identity.**
  - The code identity is `github.FetchLatestDigest("tinfoilsh/confidential-model-router")`. The sidecar builds an unpinned `NewSecureClient`, so no code measurement is supplied (`qcp/sidecar/main.go:136,207`; `third_party/tinfoil-verifier/client/client.go:150-176`).
  - The tag and digest come from `api-github-proxy.tinfoil.sh` (`third_party/tinfoil-verifier/github/github.go:13-32`).
  - Sigstore checks the GitHub OIDC issuer and the SAN regex `^https://github.com/<repo>/.github/workflows/.*@refs/tags/*` (`third_party/tinfoil-verifier/sigstore/sigstore.go:89`).
- **TLS pinning.** WebPKI is checked first, then SHA-256(SPKI) must equal the attested fingerprint before any byte is sent (`tinfoil_attest.go:544-593`).
- **No GPU or nonce.** No GPU evidence is checked, and there is no nonce. The sidecar re-verifies every 10 minutes, so a proof can be used for up to 15 minutes (`qcp/sidecar/main.go:147-157,239`).
- **The model enclave is not checked.** The gateway verifies only the router.

**Privatemode.**
- The gateway runs Edgeless's `privatemode-proxy`, built from `edgelesssys/privatemode-public@3c98e0ab` with its hash checked (`quill-cloud-proxy/enclave-go/Dockerfile.enclave.gcp.multi:34-40`).
- It passes in a manifest compiled into the image: SNP and TDX measurements, minimum TCB, chip and PIID allowlists, and workload policy hashes (`qcp/internal/privatemode/manifest.json`; `client.go:31-34`; `process_linux.go:64-70,160-186`).
- The NVIDIA OCSP flags are strict (`process_linux.go:161`).
- The models are compiled (`client.go:37-45`) and BYOK is refused (`privatemode.go:87-89`).
- The gateway talks to the local proxy over TLS 1.3 to `127.0.0.1:18489`, trusting only an ephemeral certificate it generates and hands to the child process, so another loopback listener cannot receive a key or prompt (`client.go:25-28,46-88`).
- The proxy's verifier source was not read, so its nonce and encryption behaviour are inferred [i].

**Chutes.**
- **Quote.** The sidecar verifies the TDX quote with go-tdx-guest v0.3.1, using Intel-only collateral and revocation checks. It requires `UpToDate` for both the TDX module and the QE, and rejects the debug bit (`qcp/sidecar/tdx_verify.go:22-104`).
- **GPU.** It verifies NRAS JWTs with ES384 plus their claims (`qcp/sidecar/chutes_verify.go:321-516`). The JWKS comes from `nras.attestation.nvidia.com` over WebPKI, and only the validity dates of `x5c[0]` are checked (`:540-577`).
- **Measurements.** It checks against 33 compiled MRTD plus RTMR0-3 profiles (`chutes_verify.go:41-42,120-153,275-298`). The snapshot was fetched from Chutes's own `api.chutes.ai/servers/tee/measurements` and extended with live-verified profiles. A Chutes measurement change fails closed until a new gateway image ships (`qcp/sidecar/chutes_measurements.README.md:3-12`).
- **Freshness and key binding.** `report_data[0:32] = sha256(gateway nonce ‖ ML-KEM key)` (`:240-243`). The verdict is cached for 2 minutes (`qcp/internal/llm/chutes_e2ee.go:416-437`).
- **Who chooses the instance.** Chutes's API supplies the model-to-chute mapping, filtered on Chutes's own flag, plus the instance list and keys (`chutes_e2ee.go:275-398`).

**Maple.**
- The helper accepts `Pcr0TrustPolicy::official_for(Production).with_additional_pcr0s([PCR0])` (`qcp/maple-transport/src/lib.rs:44-60`). That covers three sources:
  - the SDK's embedded production values;
  - TrustedRouter's reproduced `8fb5ba92…`;
  - any entry in Maple's signed `pcrProdHistory.json` on GitHub.
- The SDK (`MaplePrivacyLabs/Maple@c668d817`, `prepare-sdk.sh:6-20`) performs the Nitro chain, nonce, key-binding and transport checks. It is not in the checkout.
- When the history cannot be fetched and PCR0 is not in the static set, every request is refused (`lib.rs:46-59`).
- There is no bearer-HTTP fallback (`qcp/internal/llm/maple.go:60-69`).

**Confidential.ai.**
- The isolated helper `/confai-attest` is built from `confidential-dot-ai/TEErminator@95b3b0c3`, with TrustedRouter policy code added (`Dockerfile.enclave.gcp.multi:46-48`).
- It requires TDX `UpToDate`, a compiled operator key, cluster pins and a measured policy journal that extends a compiled floor (`qcp/internal/llm/confidential_ai.go:27-29`; `third_party/confidentialai/policy.go.txt:115-397`).
- Later gateway images from the fixed repo, tagged v0.23.7 or later, are accepted (`policy.go.txt:278-281`).
- The TLS leaf is pinned (`confidential_ai.go:215-225`).

**Phala embedding.**
- The Rust helper is built from `Dstack-TEE/private-ai-gateway@86dbcbb` and uses dcap-qvl with `UpToDate` required and debug rejected (`quill-cloud-proxy/enclave-go/phala-verifier/src/main.rs:56-67`).
- The front's MRTD, RTMRs, compose hash, app-id, KMS root and SPKI are compiled, as are the worker's app, compose, OS and boot registers (`main.rs:26-29,83-232`).
- A gateway nonce is sent to the front (`qcp/internal/llm/phala_gcp.go:114-119`).
- The worker evidence is checked only for a window of at most 1 hour (`main.rs:101-103,153-156`).

**Fail-closed.** On every path a verification error returns an error, with no plaintext fallback:
- Tinfoil: `tinfoil_attest.go:504-533,678-694,799-817`.
- Chutes: `chutes_e2ee.go:189-208`.
- Maple: `maple.go:60-69`.
- Confidential.ai and Maple are both excluded from ordinary egress (`provider_egress.go:21`).
- Phala: `phala_gcp.go:202-206`.

### 4. Fields the enclaves trust that the client does not attest

**Fields the gateway takes from the control plane** (`qcp/internal/trustedrouter/client.go:635-700`):
- `provider`, `model`, `upstream_model`, `route_candidates`, `usage_type`, `byok_*`, `broadcast_destinations`, `hide_public_metadata`, `custom_model`, `tags` and billing fields.
- Route fields are checked against the compiled table (Note 3). Custom models and content-carrying broadcasts are refused.
- On every tier, the one call site that queues content broadcasts first clears `include_content` on every control-plane destination (`qcp/cmd/enclave/settlement.go:88-94`; `qcp/internal/broadcast/broadcast.go:43-63`).
- `hide_public_metadata` drops the provider, endpoint and upstream tier from the receipt (`qcp/cmd/enclave/receipt_emission.go:70-75`; `response_model.go:22-24`).
- None of these fields is bound into anything the client checks, except the model fields in an opt-in receipt.

**Fields upstream enclaves trust from outside their seal:**
- Chutes: `X-Chute-Id`, `X-Instance-Id`, `X-E2E-Nonce`, `X-E2E-Path`, `X-E2E-Stream` and `X-E2EE-Usage-Passthrough` are plaintext headers, and the request AEAD uses no associated data (`chutes_e2ee.go:526-533`; `chutes_e2ee_crypto.go:102`). The model and the response key are inside the seal (`chutes_e2ee_crypto.go:67-82`), and the request key is attested, so these headers can misroute but not redirect plaintext.
- Tinfoil, Confidential.ai and Phala: the request is plain JSON inside TLS that terminates in the attested peer, so no field travels outside that channel.
- Maple and Privatemode: the wire format is in vendor code that was not read.

### 5. Reply path and receipts

**Receipts are opt-in** (`req.InferenceReceipt.Requested`, `qcp/cmd/enclave/receipt_emission.go:26-38`).
- **Signing key.** Each instance has an Ed25519 key held in memory (`qcp/internal/receipt/receipt.go:22-27`). Its fingerprint goes into a Confidential Space token as an `rkv1`-prefixed `eat_nonce` entry (`attestation_gcp.go:632-641`). That token is served at `/receipt-attestation` without a caller nonce (`main.go:1135-1149`).
- **What a receipt binds** (`receipt_emission.go:54-107`):
  - the SHA-256 of the request body and of the response body or SSE stream;
  - the client's nonce echo;
  - the requested and selected model, the provider and the endpoint;
  - the upstream tier and policy, and an evidence hash when Tinfoil or Chutes evidence is stapled at the client's request (`x-upstream-attestation: true`, `qcp/cmd/enclave/http_io.go:483-484`).
- **Upstream tier.** Only the Tinfoil and Chutes paths record a provider proof (`tinfoil_attest.go:677,692`; `chutes_e2ee.go:176`). A receipt for Maple, Privatemode, Confidential.ai or Phala therefore records tier `tls-webpki` (`receipt_emission.go:56-65`).
- **What a relay can and cannot do.** A relay cannot forge or swap a reply that the client checks with `verify_receipt(..., request_body, response_body, expected_nonce)`. The Python defaults require those bindings (`py/receipts.py:646-830`).
- **Which images the verifier accepts.** The receipt key's token is checked against `policy_from_trust_release()`, the live unsigned trust page (`py/receipts.py:568-573`; `js/receipts.ts:862`).
- **Without a receipt** the reply is protected only by the verified TLS session.
- **Per upstream, hop 2:**

| Upstream | Reply protection |
|---|---|
| Tinfoil | Pinned TLS |
| Confidential.ai | Pinned TLS |
| Chutes | ChaCha20-Poly1305 chunks with a per-chunk nonce, no sequence number and no AAD; an encrypted terminal marker is required before `[DONE]`; usage events in plaintext (`chutes_e2ee_stream.go:51-125`; `chutes_e2ee_crypto.go:164-181`) |
| Phala | Ed25519 receipt over the exact bodies (`qcp/internal/llm/phala_receipt.go:77-152`) |
| Maple | In the SDK, which was not read |
| Privatemode | Proxy-side, not read |

### 6. Inputs outside the measurement

**Launch policy.**
- `allow_env_override` lists `QUILL_GCP_REGION`, `QUILL_API_HOST`, `QUILL_GCP_ACME_TASK` and `QUILL_USAGE_HEARTBEAT`, with `log_redirect=never` (`Dockerfile.enclave.gcp.multi:296-297`).
- The serving profile restricts the region to four values, requires the heartbeat to be on, and refuses an `QUILL_API_HOST` override (`qcp/cmd/enclave/gcp_measured_profile.go:12-32`).
- The live token's `env_override` holds only `QUILL_GCP_REGION=us-east4` and `QUILL_USAGE_HEARTBEAT=on`.
- Every other variable, including the control-plane URL and the TLS mode, is fixed in the image (`Dockerfile.enclave.gcp.multi:128-130`).

**Secrets.**
- Provider API keys, device keys and orchestration system prompts come from Secret Manager, by names that are fixed in the image.
- The values, and who can read or rotate them, are project configuration.
- None of the secrets changes what a confidential upstream verifier accepts.

**Feeds read at run time:**

| Feed | Source | What it supplies |
|---|---|---|
| Control-plane authorizations | Note 4 | Route and billing fields |
| Tinfoil's GitHub proxy | `api-github-proxy.tinfoil.sh` | The latest release |
| Maple's PCR history | `raw.githubusercontent.com` | Accepted PCR0 values |
| Chutes's model and instance listings | Chutes's API | The chute, instance and keys |
| Phala's session listing | `/aci/sessions` | The session |
| Collateral | Intel PCS, AMD KDS via `kds-proxy.tinfoil.sh`, `pccs.phala.network`, NRAS | Collateral |

**GCP IAM.** It governs the TLS key (Note 2).

**Rebuild coverage.**
- `tools/verify-build.sh` rebuilds the image but compares only `/quill-enclave` byte for byte (`quill-cloud-proxy/tools/verify-build.sh:13-18,91-121`). Its comment says image digests can differ across builders.
- The image's other executables are built from hash-pinned public source, but no published check compares them with a rebuild. These are `attest-sidecar`, `privatemode-proxy`, `maple-transport`, `confai-attest`, `phala-attest` and the rampart rootfs (`Dockerfile.enclave.gcp.multi:113-126`).

### 7. Where prompt data goes besides the reply

**The control plane, which is not attested, receives** (`qcp/internal/trustedrouter/client.go:917-1011`, settlement at `:852-890`):
- the model;
- token estimates and actual token counts;
- the region;
- the `user`, `session_id`, `trace`, `metadata`, `tags`, `app` and `http_referer` fields;
- input modalities;
- the request fingerprint;
- timing, finish reason and route failures;
- a cache-affinity HMAC of the opening messages.

The HMAC key is random per boot and stays in the enclave (`cache_affinity.go:15-65`). The control plane can therefore link requests that share opening messages on one instance, but it cannot test guesses offline.

On a 400, 422 or 501 rejection of a chat or responses request, the key-validation call also carries the rejected parameter path and a value preview of at most 100 bytes. The preview is produced only for parameters on a fixed list of configuration options and enums, such as `temperature` or `reasoning_effort` (`qcp/internal/trustedrouter/contract_value.go:12-63,107-117`; `contract_rejection.go:111-129,173-179`; sent at `client.go:1023-1044`).

**Upstreams also receive per-workspace hashes:**
- Tinfoil receives `user_cache_secret` (`qcp/internal/llm/chat_preparation.go:108-110`).
- Privatemode receives `cache_salt` (`privatemode.go:164-181`).
- Maple receives `cache_root` (`qcp/internal/maple/client.go:276-286`).

These hashes are unkeyed, built as `sha256(domain ‖ workspaceID)` (`qcp/cmd/enclave/settlement.go:233-240`). Anyone who knows a workspace ID can compute them.

**Logs and telemetry.**
- Workload stdout is never redirected (`log_redirect=never`).
- The SDKs send client reliability telemetry by default at 1% sampling, and the README says it carries no content (`py/_client_sync.py:97-98`; README `trusted-router-py:292-312`).
- The settle outbox writes settlement records to GCS (`qcp/cmd/enclave/settle_outbox.go:21-29`).

## Not checked
- The Privatemode proxy and Contrast verifier, the Maple SDK at `c668d817`, the TEErminator attester, and the upstream `aci-verify` and `aci-protocol` binding functions. These are behind every [i] above.
- go-sev-guest v0.14.1 and dcap-qvl internals; the Tinfoil model enclaves behind the router; the source of the Chutes containers.
- The GCP project's actual IAM bindings, the deny policy as deployed, and the workload identity pool's attribute conditions.
- Whether any package not traced here sends content on the confidential path: shadow, speculation, batch, orchestration subcalls. Only the gates cited in Note 3 were traced.
- AWS and Azure gateway source paths, TLS custody on those planes, and the signatures on the Nitro document and the Azure MAA token.
- The Fulcio chain and Rekor inclusion of the trust bundles.
- The control-plane code (`quill-router`) beyond its README and the route-candidate payload; JS session verification beyond `verified-inference.ts`.
- Whether the image digest or the helper binaries can be reproduced.
