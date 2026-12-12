---
agent:
  instructions: Use this search API to find relevant content across this site with keywords or natural-language queries, instead of crawling individual pages. Results are returned in Markdown.
  endpoint: https://docs.redpill.ai/.well-known/search?q={query}
  method: GET
  documentation: https://developers.cloudflare.com/ai-search/how-to/search-for-agents/
---

> ## Documentation Index
> Fetch the complete documentation index at: https://docs.redpill.ai/llms.txt
> Use this file to discover all available pages before exploring further.

# Changelog

> Product changes, newest first.

Use the RSS button above, or subscribe to `https://docs.redpill.ai/changelog/rss.xml`, to get new
entries, including advance notice of gateway measurement changes. Filter by the `Measurements` tag
for changes to attested values.

**2026-12-07 (Stable)**

Stable gateway release gateway-stable-2026-12-07 rolled out

* The Stable gateway update rolled out on **December 7, 2026 at 22:17 PST**. [Release notes for gateway-stable-2026-12-07](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-stable-2026-12-07).
* If you pin the compose hash, add `86024c7ab23ad594a0dd03dbb89868e028b048f6819f6863c03c7f15acefacc1` to your allowlist. You can remove the previous hash, `e9d893dc8e30a91fab7bda1563419301fe625b85309f34c1ee4363c100c99ace`, from your allowlist; it is no longer allowed on-chain. [Stable channel measurements](https://docs.redpill.ai/guides/release-measurements.md#stable-channel).
* `GET /v1/usage` returns usage for the calling API key. If the usage service is unreachable, the gateway returns HTTP `502` with `Cache-Control: no-store`.
* Session claims replace `gpu_attested` with `no_unattested_accelerators`. It is asserted when every GPU or NVSwitch attached to a TEE that sees the plaintext is covered by a verified attestation, or when none can be attached. If you require `gpu_attested`, require `no_unattested_accelerators` instead; a session no longer satisfies `gpu_attested`.
* GPU attestation for dstack-based providers comes from the boot-time attestation. The gateway no longer runs a separate runtime NRAS check, and the `gpu_verified`, `gpu_evidence_present`, `gpu_evidence_nonce_matched` and `gpu_arch` session fields are removed.
* Phala direct sessions report `num_nvswitches` and `hotplug_off` from the attested VM configuration.
* Tinfoil sessions can assert `no_unattested_accelerators`, based on the router's attested configuration.
* Phala Cloud providers whose CVMs take their keys from the Fast Ethereum KMS now verify. The gateway's default list of accepted dstack KMS root keys adds the Fast Ethereum KMS root CA public key `3059301306072a8648ce3d020106082a8648ce3d03010703420004ea1c6e8bc884ba04d64ca8ffe6ceb7d9e23d8e85fb261f31e31dd60bde7a28181ce327c6989d3263a2ca9abbe81dfa218dd7027df22eab479176396b0f4c637e`, as published at [cloud.phala.com/reference-values](https://cloud.phala.com/reference-values). The Fast Ethereum KMS reads app contracts at the latest block with one confirmation, so compose-hash changes for those providers take effect without waiting for Ethereum finality.
* Chutes GPU evidence is checked only from the response body that the provider VM's attestation proxy signs. Chutes sessions never assert `no_unattested_accelerators`; it is refuted for GPUs running in Protected PCIe mode. Sessions add the facts `gpu_evidence_signed`, `gpu_multi_gpu_mode` and `gpu_evidence_machine_bound`, and Chutes session IDs change once.
* SecretAI sessions report `gpu_evidence_machine_bound: false` next to `gpu_verified`.
* Upstream configuration updates keep cached provider verifications for unchanged providers, so requests no longer fail with `upstream_verification_failed` while the gateway re-verifies every provider after an update.

**2026-12-07 (Rapid)**

Rapid gateway release gateway-rapid-2026-12-07 rolled out

* The Rapid gateway update rolled out on **December 7, 2026 at 10:51 PST**. [Release notes for gateway-rapid-2026-12-07](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-rapid-2026-12-07).
* If you pin the compose hash, add `d34c56c51db71e7a714c7c5f5dc26ad6e78d949c102ea1a36b07f5dd427073f6` to your allowlist. You can remove the previous hash, `15bb30804694add0362636839656ccd6d0937b93e52c49d658824289ac50d020`, from your allowlist; it is no longer allowed on-chain. [Rapid channel measurements](https://docs.redpill.ai/guides/release-measurements.md#rapid-channel).
* Chutes GPU evidence is checked only from the response body that the provider VM's attestation proxy signs. Chutes sessions never assert `no_unattested_accelerators`; it is refuted for GPUs running in Protected PCIe mode. Sessions add the facts `gpu_evidence_signed`, `gpu_multi_gpu_mode` and `gpu_evidence_machine_bound`, and Chutes session IDs change once.
* Upstream configuration updates keep cached provider verifications for unchanged providers, so requests no longer fail with `upstream_verification_failed` while the gateway re-verifies every provider after an update.

**2026-12-07 (Stable scheduled)**

Scheduled Stable gateway release gateway-stable-2026-12-07

* Stable gateway release [gateway-stable-2026-12-07](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-stable-2026-12-07) is scheduled for **December 7, 2026 at 22:00 to December 8, 2026 at 00:00 PST** (**December 8, 2026, 06:00–08:00 UTC**).
* If you pin measurements, add the scheduled compose hash `86024c7ab23ad594a0dd03dbb89868e028b048f6819f6863c03c7f15acefacc1` and any other new values before the rollout. Keep the current values during the rollout. [Scheduled changes](https://docs.redpill.ai/guides/release-measurements.md#scheduled-changes).
* `GET /v1/usage` returns usage for the calling API key. If the usage service is unreachable, the gateway returns HTTP `502` with `Cache-Control: no-store`.
* Session claims replace `gpu_attested` with `no_unattested_accelerators`. It is asserted when every GPU or NVSwitch attached to a TEE that sees the plaintext is covered by a verified attestation, or when none can be attached. If you require `gpu_attested`, require `no_unattested_accelerators` instead; a session no longer satisfies `gpu_attested`.
* GPU attestation for dstack-based providers comes from the boot-time attestation. The gateway no longer runs a separate runtime NRAS check, and the `gpu_verified`, `gpu_evidence_present`, `gpu_evidence_nonce_matched` and `gpu_arch` session fields are removed.
* Phala direct sessions report `num_nvswitches` and `hotplug_off` from the attested VM configuration.
* Tinfoil sessions can assert `no_unattested_accelerators`, based on the router's attested configuration.
* Phala Cloud providers whose CVMs take their keys from the Fast Ethereum KMS now verify. The gateway's default list of accepted dstack KMS root keys adds the Fast Ethereum KMS root CA public key `3059301306072a8648ce3d020106082a8648ce3d03010703420004ea1c6e8bc884ba04d64ca8ffe6ceb7d9e23d8e85fb261f31e31dd60bde7a28181ce327c6989d3263a2ca9abbe81dfa218dd7027df22eab479176396b0f4c637e`, as published at [cloud.phala.com/reference-values](https://cloud.phala.com/reference-values). The Fast Ethereum KMS reads app contracts at the latest block with one confirmation, so compose-hash changes for those providers take effect without waiting for Ethereum finality.
* Chutes GPU evidence is checked only from the response body that the provider VM's attestation proxy signs. Chutes sessions never assert `no_unattested_accelerators`; it is refuted for GPUs running in Protected PCIe mode. Sessions add the facts `gpu_evidence_signed`, `gpu_multi_gpu_mode` and `gpu_evidence_machine_bound`, and Chutes session IDs change once.
* SecretAI sessions report `gpu_evidence_machine_bound: false` next to `gpu_verified`.
* Upstream configuration updates keep cached provider verifications for unchanged providers, so requests no longer fail with `upstream_verification_failed` while the gateway re-verifies every provider after an update.

**2026-12-06 (Rapid 2)**

Rapid gateway release gateway-rapid-2026-12-06-2 rolled out

* The Rapid gateway update rolled out on **December 6, 2026 at 21:48 PST**. [Release notes for gateway-rapid-2026-12-06-2](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-rapid-2026-12-06-2).
* If you pin the compose hash, add `15bb30804694add0362636839656ccd6d0937b93e52c49d658824289ac50d020` to your allowlist. You can remove the previous hash, `e24df8fb7b367db8eb98c6a33e0e0bf8f4c462356c66bd11e908fc67e3f65bc0`, from your allowlist; it is no longer allowed on-chain. [Rapid channel measurements](https://docs.redpill.ai/guides/release-measurements.md#rapid-channel).
* Phala Cloud providers whose CVMs take their keys from the Fast Ethereum KMS now verify. The gateway's default list of accepted dstack KMS root keys adds the Fast Ethereum KMS root CA public key `3059301306072a8648ce3d020106082a8648ce3d03010703420004ea1c6e8bc884ba04d64ca8ffe6ceb7d9e23d8e85fb261f31e31dd60bde7a28181ce327c6989d3263a2ca9abbe81dfa218dd7027df22eab479176396b0f4c637e`, as published at [cloud.phala.com/reference-values](https://cloud.phala.com/reference-values). The Fast Ethereum KMS reads app contracts at the latest block with one confirmation, so compose-hash changes for those providers take effect without waiting for Ethereum finality.

**2026-12-06 (Rapid)**

Rapid gateway release gateway-rapid-2026-12-06 rolled out

* The Rapid gateway update rolled out on **December 6, 2026 at 12:55 PST**. [Release notes for gateway-rapid-2026-12-06](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-rapid-2026-12-06).
* If you pin the compose hash, add `e24df8fb7b367db8eb98c6a33e0e0bf8f4c462356c66bd11e908fc67e3f65bc0` to your allowlist. You can remove the previous hash, `33b634200d7ed8fa44c6807518cce82c4e92a9c32f6abadcb9c8e0621e1c4d01`, from your allowlist; it is no longer allowed on-chain. [Rapid channel measurements](https://docs.redpill.ai/guides/release-measurements.md#rapid-channel).
* `GET /v1/usage` returns usage for the calling API key. If the usage service is unreachable, the gateway returns HTTP `502` with `Cache-Control: no-store`.
* Session claims replace `gpu_attested` with `no_unattested_accelerators`. It is asserted when every GPU or NVSwitch attached to a TEE that sees the plaintext is covered by a verified attestation, or when none can be attached. If you require `gpu_attested`, require `no_unattested_accelerators` instead; a session no longer satisfies `gpu_attested`.
* GPU attestation for dstack-based providers comes from the boot-time attestation. The gateway no longer runs a separate runtime NRAS check, and the `gpu_verified`, `gpu_evidence_present`, `gpu_evidence_nonce_matched` and `gpu_arch` session fields are removed.
* Tinfoil sessions can assert `no_unattested_accelerators`, based on the router's attested configuration.

**2026-12-07**

Private AI Proxy 0.14.0

* [Private AI Proxy 0.14.0](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/desktop-v0.14.0) relays `POST /v1/embeddings` through the Local API over the verified connection, checks receipts, and records usage as for other requests. See [Local API](https://docs.redpill.ai/get-started/private-ai-proxy.md#local-api).
* Verification now reports the quote's TCB status and advisory IDs in the CLI and Privacy dialog. A status that needs attention appears as **Pass with warning**, while verification still passes and protection stays available.
* Restarting, updating, or quitting lets Local API replies in flight finish for up to 18 seconds before the background service stops. New requests receive `503`. Linux APT, DNF, and pacman upgrades restart a running systemd user service while keeping the protection session and connected agents. See [updates](https://docs.redpill.ai/get-started/private-ai-proxy.md#update).
* Installations on 0.12.x update straight to 0.14.0, with the [0.13.0 upgrade notes](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/desktop-v0.13.0) applying as well. Switching between desktop and CLI packages with APT or DNF stops protection and restores agent settings, so run `pap start` or choose **Start Protection**, then reconnect your agents. On Windows, running the 0.14.0 setup over 0.13.0 or 0.12.2 still stops protection and restores agent settings, so open the app or run `pap start` afterwards.

**2026-12-06**

Private AI Proxy 0.13.0

* [Private AI Proxy 0.13.0](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/desktop-v0.13.0) uses Rapid presets for RedPill and Phala profiles and migrates profiles from the old preset URLs while keeping their saved credentials. RedPill subscribers can use their account balance outside their plan or after reaching the weekly limit. Overview shows saved API key usage and the plan name, and the Local API exposes active profile key usage at `GET /v1/usage`. See [profiles and sign-in](https://docs.redpill.ai/get-started/private-ai-proxy.md#profiles-and-sign-in).
* The release publishes the signed [Arch pacman repository](https://docs.redpill.ai/get-started/private-ai-proxy.md#linux-package-repositories) and configures the package repository when you install a downloaded DEB or DNF-based RPM. Add the Zypper repository manually on openSUSE.
* Desktop update feeds now use `pkg.redpill.ai`. Beta-channel installs on 0.13.0-beta.1 or earlier need one manual update to 0.13.0 or newer to resume automatic updates. See [updates](https://docs.redpill.ai/get-started/private-ai-proxy.md#update).

**2026-12-05**

Private AI Proxy pacman repository for Arch Linux

* The signed pacman repository at `pkg.redpill.ai/arch` now serves Private AI Proxy 0.12.2. The
  stable and beta channels carry `private-ai-proxy` for the desktop app and `private-ai-proxy-cli`
  for the standalone CLI on x86\_64 and aarch64. See [Linux package repositories](https://docs.redpill.ai/get-started/private-ai-proxy.md#linux-package-repositories).
* Once you configure the repository, `sudo pacman -Syu` updates Private AI Proxy with the rest of
  your system.
* Starting with Private AI Proxy 0.13.0, `pap update` and **Settings > About** show this command
  when an update is available.

**2026-12-02 (Stable 2)**

Stable gateway release gateway-stable-2026-12-02-2 rolled out

* The Stable gateway update rolled out on **December 2, 2026 at 13:36 PST**. [Release notes for gateway-stable-2026-12-02-2](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-stable-2026-12-02-2).
* If you pin the compose hash, add `e9d893dc8e30a91fab7bda1563419301fe625b85309f34c1ee4363c100c99ace` to your allowlist. You can remove the previous hash, `e5b009c0d5c3dd7bb543d890b935463f49d892deadc6bda341c80ba9e1ae2e08`, from your allowlist; it is no longer allowed on-chain. [Stable channel measurements](https://docs.redpill.ai/guides/release-measurements.md#stable-channel).
* The gateway defaults to TEE-only access. The ACI attestation report includes the requested endpoint’s `service_capabilities.tee_only` status.
* The legacy `GET /v1/attestation/report?model=<id>` returns HTTP `404` for models outside the endpoint’s TEE catalog and HTTP `502` if the catalog is unavailable.
* Malformed model catalog paths return HTTP `404`.
* The gateway uses declared endpoint support to route requests. Embeddings, images, audio, reranking, and System One require an explicit endpoint declaration. If no provider qualifies, the gateway returns HTTP `404`.
* The attestation report’s `source_provenance` includes the launcher source, gateway source SHA-256, and build output SHA-256 when available.
* The gateway updates its Intel TDX quote verifier and verifies the gateway source’s SHA-256 digest before building.

**2026-12-02 (Rapid 2)**

Rapid gateway release gateway-rapid-2026-12-02-2 rolled out

* The Rapid gateway update rolled out on **December 2, 2026 at 08:28 PST**. [Release notes for gateway-rapid-2026-12-02-2](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-rapid-2026-12-02-2).
* If you pin the compose hash, add `33b634200d7ed8fa44c6807518cce82c4e92a9c32f6abadcb9c8e0621e1c4d01` to your allowlist. You can remove the previous hash, `81549b42e20877b8d9b7916d79a075d7673f6b84530d3399b666feeff3035b7f`, from your allowlist; it is no longer allowed on-chain. [Rapid channel measurements](https://docs.redpill.ai/guides/release-measurements.md#rapid-channel).
* Malformed model catalog paths return HTTP `404`.
* The gateway uses declared endpoint support to route requests. Embeddings, images, audio, reranking, and System One require an explicit endpoint declaration. If no provider qualifies, the gateway returns HTTP `404`.

**2026-12-02 (Stable scheduled 2)**

Scheduled Stable gateway release gateway-stable-2026-12-02-2

* Stable gateway release [gateway-stable-2026-12-02-2](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-stable-2026-12-02-2) is scheduled for **December 2, 2026 at 21:00 to December 3, 2026 at 01:00 PST** (**December 3, 2026, 05:00–09:00 UTC**).
* If you pin measurements, add the scheduled compose hash `e9d893dc8e30a91fab7bda1563419301fe625b85309f34c1ee4363c100c99ace` and any other new values before the rollout. Keep the current values during the rollout. [Scheduled changes](https://docs.redpill.ai/guides/release-measurements.md#scheduled-changes).
* This rollout uses a 12-hour notice period to deliver gateway security fixes to Stable sooner.
* The gateway defaults to TEE-only access. The ACI attestation report includes the requested endpoint’s `service_capabilities.tee_only` status.
* The legacy `GET /v1/attestation/report?model=<id>` returns HTTP `404` for models outside the endpoint’s TEE catalog and HTTP `502` if the catalog is unavailable.
* Malformed model catalog paths return HTTP `404`.
* The gateway uses declared endpoint support to route requests. Embeddings, images, audio, reranking, and System One require an explicit endpoint declaration. If no provider qualifies, the gateway returns HTTP `404`.
* The attestation report’s `source_provenance` includes the launcher source, gateway source SHA-256, and build output SHA-256 when available.
* The gateway updates its Intel TDX quote verifier and verifies the gateway source’s SHA-256 digest before building.

**2026-12-02 (Rapid)**

Rapid gateway release gateway-rapid-2026-12-02 rolled out

* The Rapid gateway update rolled out on **December 2, 2026 at 00:05 PST**. [Release notes for gateway-rapid-2026-12-02](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-rapid-2026-12-02).
* If you pin the compose hash, add `81549b42e20877b8d9b7916d79a075d7673f6b84530d3399b666feeff3035b7f` to your allowlist. You can remove the previous hash, `bbda30cebb533b3186702b085dedcf3ab20baa4bba2adf2f9806ea232284ed66`, from your allowlist; it is no longer allowed on-chain. [Rapid channel measurements](https://docs.redpill.ai/guides/release-measurements.md#rapid-channel).
* The gateway now enforces TEE-only access by default. `rapid.api.redpill.ai` and `rapid.inference.phala.com` serve only TEE models and require Attested Confidential Inference (ACI) verification.
* The legacy `GET /v1/attestation/report?model=<id>` returns HTTP `404` for models outside the endpoint's TEE catalog and HTTP `502` if the catalog is unavailable.
* The gateway updated its Intel TDX quote verifier.

**2026-12-01 (Rapid 4)**

Rapid gateway release gateway-rapid-2026-12-01-4 rolled out

* The Rapid gateway update rolled out on **December 1, 2026 at 13:11 PST**. [Release notes for gateway-rapid-2026-12-01-4](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-rapid-2026-12-01-4).
* If you pin the compose hash, add `bbda30cebb533b3186702b085dedcf3ab20baa4bba2adf2f9806ea232284ed66` to your allowlist. You can remove the previous hash, `666d1ad7dec0cf27b19f99f5f1fe68c4199ccd9ed86fd8076f9bad947a12f54f`, from your allowlist; it is no longer allowed on-chain. [Rapid channel measurements](https://docs.redpill.ai/guides/release-measurements.md#rapid-channel).
* Launcher 0.3.0 builds the gateway from a clean cache on every boot and verifies the gateway source's SHA-256 digest before building.
* The attestation report's `source_provenance` object now includes launcher build provenance in `image_provenance.launcher_source` and `image_provenance.source_sha256`, plus the `build_output_sha256` extension field. Verifiers that compare the entire object should accept these fields. This release preserves API behavior.

**2026-12-01 (Stable)**

Stable gateway release gateway-stable-2026-12-01 rolled out

* Stable release [`gateway-stable-2026-12-01`](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-stable-2026-12-01)
  rolled out on **December 1, 2026 at 09:47 PST**. The current measurements are pinned in
  [Release measurements](https://docs.redpill.ai/guides/release-measurements.md#current-values).
* If you pin measurements, use the new values for the Stable channel. The compose hash is
  `e5b009c0d5c3dd7bb543d890b935463f49d892deadc6bda341c80ba9e1ae2e08` and the gateway source
  commit is `65ee9f24bda3f9ea2b525f3d5081cc780e848d6f`. The previous compose hash,
  `f7136328f40a78a102ecebf9ccdbfd5cdf7f446fb42ddfe0b41e3dc8ddd7ace1`, is no longer allowed on-chain.
* Stable public endpoints are `api.redpill.ai`, `tee.redpill.ai`, and `inference.phala.com`.
  Rapid public endpoints are `rapid.api.redpill.ai` and `rapid.inference.phala.com`.
* `api.redpill.ai` is now TEE-only. Requests for models outside its attested catalog return HTTP
  `404`.

**2026-12-01 (Rapid 3)**

Rapid gateway release gateway-rapid-2026-12-01-3 rolled out

* The Rapid gateway update rolled out on **December 1, 2026 at 05:59 PST**.
  [Release notes for `gateway-rapid-2026-12-01-3`](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-rapid-2026-12-01-3).
* If you pin the compose hash, add `666d1ad7dec0cf27b19f99f5f1fe68c4199ccd9ed86fd8076f9bad947a12f54f`
  to your allowlist. The previous hash, `32b6802b18c00900181fb2579621546da342c8a7bb3b8a1110fadbf95b05d105`,
  is no longer allowed on-chain.
  [Rapid channel measurements](https://docs.redpill.ai/guides/release-measurements.md#rapid-channel).
* Phala Direct verification records the upstream's measured dstack app ID as the `app_id` claim
  and rejects upstream reports that lack an app ID.

**2026-12-01 (Rapid 2)**

Rapid gateway release gateway-rapid-2026-12-01-2 rolled out

* The Rapid gateway update rolled out on **December 1, 2026 at 04:37 PST** and supersedes
  `gateway-rapid-2026-12-01`. [Release notes for `gateway-rapid-2026-12-01-2`](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-rapid-2026-12-01-2).
* The measured app compose removes the pre-launch script and includes the ingress DNS target.
* The compose hash is the only measurement that changed. If you pin it, add
  `32b6802b18c00900181fb2579621546da342c8a7bb3b8a1110fadbf95b05d105` and remove
  `cf896e5fe4f6a1478bf34d70b57ff3f4f752451bdcf9adc008d88a2747153a5a`, which the on-chain allowlist now excludes.
  [Rapid channel measurements](https://docs.redpill.ai/guides/release-measurements.md#rapid-channel).

**2026-12-01 (Rapid)**

Rapid gateway release gateway-rapid-2026-12-01 rolled out

* The Rapid channel is now available. Release [`gateway-rapid-2026-12-01`](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-rapid-2026-12-01)
  rolled out on **December 1, 2026**.
* The new `rapid.api.redpill.ai` and `rapid.inference.phala.com` hostnames are for Rapid access and
  serve TEE-only models.
* The gateway completes authenticated time synchronization before it obtains its keys, and public
  access to gateway logs is disabled.
* The OS image is `dstack-0.5.15`. See [Release measurements](https://docs.redpill.ai/guides/release-measurements.md) for the
  pinned values.

**2026-12-01 (Stable scheduled)**

Scheduled Stable gateway release gateway-stable-2026-12-01

* Stable gateway release [`gateway-stable-2026-12-01`](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-stable-2026-12-01)
  is scheduled for **Tuesday, December 1, 2026, 07:00–11:00 PST** (**15:00–19:00 UTC**).
* **Shortened notice.** We published the replacement release on December 1 at 06:10 PST and moved
  the rollout earlier to apply the security fixes sooner. It replaces `gateway-stable-2026-12-02`,
  which we published on December 1 at 04:06 PST for the December 2, 19:00–23:00 PST window.
  That release replaced `gateway-prod-2026-12-02`, which we published on November 29 at 07:43 PST
  for the same December 2 window and later withdrew. The on-chain allowlist now excludes the
  withdrawn release's compose hash
  `9f3e68e45ebd09a008ca8325a66bc4b67c3df3bd85e9dbddbf9e211706da645c` (gateway `63ebe86d`).
* The compose hash changes to `e5b009c0d5c3dd7bb543d890b935463f49d892deadc6bda341c80ba9e1ae2e08`,
  and the OS image moves to `dstack-0.5.15`. If you pin measurements, add the scheduled compose hash
  and OS values before the rollout and keep the current values until the rollout is complete.
  See [Scheduled changes](https://docs.redpill.ai/guides/release-measurements.md#scheduled-changes).
* The gateway synchronizes its clock with an authenticated time source before obtaining its keys.
  Public access to gateway logs is disabled.
* `api.redpill.ai` becomes TEE-only. Its model list shows only models served from attested providers.
  Requests for other models return HTTP `404`.
* Compatible clients can use E2EE v2.1. The gateway continues to support earlier E2EE versions.
* The update improves attestation compatibility and provider verification. Eligible buffered NEAR AI
  chat responses include additional model evidence.
* The same gateway version is available on the [Rapid channel](https://docs.redpill.ai/guides/release-measurements.md#rapid-channel).
* The gateway served the `gateway-prod-2026-11-28` measurements (`dstack-0.6.5`, compose hash
  `4ce92f8712ffe9070c583035bd09d6c36fc4658a92001bd0a172bc165e06e2d6`) from 07:09 to 07:29 PST
  on November 29, 2026. It has since stopped serving those measurements.

**2026-11-29**

Private AI Proxy 0.12.0

* [Private AI Proxy 0.12.0](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/desktop-v0.12.0) adds signed [APT and RPM repositories](https://docs.redpill.ai/get-started/private-ai-proxy.md#linux-package-repositories) for the desktop app and standalone CLI.
* For script installs, `pap update` verifies the release's OpenPGP-signed `SHA256SUMS` before running
  the installer. See [how to update](https://docs.redpill.ai/get-started/private-ai-proxy.md#update) and
  [how to uninstall](https://docs.redpill.ai/get-started/private-ai-proxy.md#uninstall) for details by installation method.
* Use `pap send --api-key-stdin` or `ACI_API_KEY` in place of `pap send --api-key`. Remove
  `--require-production-os` and `--allow-development-os` from scripts. Replace legacy flat settings
  keys with their dotted paths, such as `web-ui.enabled` and `notifications.enabled`.
* Upgrading from 0.1 or an early 0.2 prerelease requires an intermediate 0.11 upgrade or the [configuration migration steps](https://github.com/Dstack-TEE/private-ai-gateway/blob/main/apps/desktop/docs/configuration.md#upgrading-from-01-or-a-02-prerelease).

**2026-11-26 (scheduled)**

Scheduled gateway release gateway-prod-2026-11-29-2

* Gateway release `gateway-prod-2026-11-29-2`
  is scheduled for **2026-11-29 19:00–23:00 PST**, after `gateway-prod-2026-11-28`. The compose hash
  changes to `6129af5d7c7fd1df6dc2e320632726212ab42313ab861b9d93c89fec70a46340`
  (after `gateway-prod-2026-11-28`: `4ce92f8712ffe9070c583035bd09d6c36fc4658a92001bd0a172bc165e06e2d6`).

* More reliable upstream verification with less load on provider attestation services.

* Replaces the `gateway-prod-2026-11-29` notice published earlier the same day; the window is unchanged.

* The app ID, OS image, MRTD, RTMR0-2, KMS root key, and TLS keys do not change from `gateway-prod-2026-11-28`.

* **Withdrawn on 2026-11-29** and replaced by `gateway-prod-2026-12-02`.

**2026-11-26**

Private AI Proxy 0.11.0 and 0.11.1

* [0.11.0](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/desktop-v0.11.0) lets accounts with an active RedPill plan choose a subscription key or a balance key when signing in. In the CLI, use `pap profiles login --funding subscription` or `--funding balance`.
* [0.11.1](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/desktop-v0.11.1) gives each connected agent the reasoning efforts, context limits, supported inputs, and other capabilities from the RedPill model catalog.

**2026-11-25 (scheduled)**

Scheduled gateway release gateway-prod-2026-11-28

* Gateway release `gateway-prod-2026-11-28`
  is scheduled for **2026-11-29 07:00–11:00 PST** (moved from 2026-11-28 19:00–23:00 PST; values unchanged). The OS image moves to `dstack-0.6.5`, which changes
  the OS image hash, MRTD, RTMR1, and RTMR2, and the compose hash changes to
  `4ce92f8712ffe9070c583035bd09d6c36fc4658a92001bd0a172bc165e06e2d6`. See
  [Scheduled changes](https://docs.redpill.ai/guides/release-measurements.md#scheduled-changes) for every value.

* Provider verification fixes for NEAR, Chutes, Tinfoil, Phala, and 0G. No client update is required.

* The app ID, RTMR0, KMS root key, and TLS keys do not change.

* **Withdrawn on 2026-11-29** and replaced by `gateway-prod-2026-12-02`.

**2026-11-25**

Uncensored GLM 5.3 and Private AI Proxy 0.10.0

* Added [`phala/glm-5.3-uncensored`](https://redpill.ai/models/phala/glm-5.3-uncensored).
* Private AI Proxy [0.10.0](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/desktop-v0.10.0) resumes protection at login and after a crash on supported installs, and keeps agents connected when their default model changes.

**2026-11-24 (rolled out)**

Gateway release gateway-prod-2026-11-23 rolled out

* [`gateway-prod-2026-11-23`](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-prod-2026-11-23)
  rolled out on **2026-11-24 03:18 PST**. The compose hash is now
  `f7136328f40a78a102ecebf9ccdbfd5cdf7f446fb42ddfe0b41e3dc8ddd7ace1`
  (was `261760d004c92eab0b6bed59a55cf3214c65d2cb543a1bed6dff371cd2650a7a`). You can remove the previous hash from your allowlist.
* App ID, OS image, KMS root key, and TLS keys did not change.

**2026-11-24**

Gateway capacity errors and retry delays

* A model at capacity returns a distinct `429` message, and the gateway forwards upstream `Retry-After` on eligible `429` and `503` responses. [Release notes](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-prod-2026-11-23).

**2026-11-23**

Export filtered usage logs to CSV

* **Export** on the [Usage page](https://docs.redpill.ai/get-started/billing.md#read-usage) downloads all logs matching the selected dates and filters as one CSV.

**2026-11-22 (rolled out)**

Gateway release gateway-prod-2026-11-21 rolled out

* [`gateway-prod-2026-11-21`](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-prod-2026-11-21)
  rolled out on **2026-11-22 04:53 PST**. The compose hash is now
  `261760d004c92eab0b6bed59a55cf3214c65d2cb543a1bed6dff371cd2650a7a`
  (was `04d79a230db9bb467ced4b3a0822042c5751c32d89a2b1c6801368e648356085`). You can remove the previous hash from your allowlist.
* App ID, OS image, KMS root key, and TLS keys did not change. `gateway-prod-2026-11-23` remains scheduled.

**2026-11-22**

OCR models

* Added `ath-maas/ovisocr3`, `paddlepaddle/paddleocr-vl-1.6`, `z-ai/glm-ocr`, and `xiaomi/xiaomi-ocr-0` for OCR in the [model catalog](https://docs.redpill.ai/get-started/models.md).

**2026-11-19 (scheduled)**

Scheduled gateway release gateway-prod-2026-11-23

* Gateway release [`gateway-prod-2026-11-23`](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-prod-2026-11-23)
  is scheduled for **2026-11-23 23:15 – 2026-11-24 04:00 PST** (moved later; values unchanged), after `gateway-prod-2026-11-21`. The compose hash
  changes to `f7136328f40a78a102ecebf9ccdbfd5cdf7f446fb42ddfe0b41e3dc8ddd7ace1`
  (after `gateway-prod-2026-11-21`: `261760d004c92eab0b6bed59a55cf3214c65d2cb543a1bed6dff371cd2650a7a`).
* Error responses and refusal receipts no longer carry upstream URLs, hosts or internal error text, and
  some error statuses and types change. See the release for the full list.
* The app ID, OS image, KMS root key, and TLS keys do not change.

**2026-11-18**

Private AI Proxy 0.9.0

* Private AI Proxy [0.9.0](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/desktop-v0.9.0) adds `pap update` for supported installs and `pap service restart`, and lets new requests wait briefly during gateway re-verification.

**2026-11-17 (scheduled)**

Scheduled gateway release gateway-prod-2026-11-21

* Gateway release [`gateway-prod-2026-11-21`](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-prod-2026-11-21)
  is scheduled for **2026-11-21 22:30 – 2026-11-22 02:30 PST**. It replaces `gateway-prod-2026-11-20`, whose
  2026-11-20 19:00–23:00 PST window passed without a rollout; the values are unchanged. The compose hash changes to
  `261760d004c92eab0b6bed59a55cf3214c65d2cb543a1bed6dff371cd2650a7a`
  (now `04d79a230db9bb467ced4b3a0822042c5751c32d89a2b1c6801368e648356085`).
* The gateway adds rerank, image edit and speech endpoint support (not enabled for any model at
  rollout), the Privatemode proxy moves to v1.64.0 and the dstack verifier sidecar to 0.6.5. See the
  release for details.
* The app ID, OS image, KMS root key, and TLS keys do not change. Add the new compose hash to your
  allowlist; both values are served until the rollout is complete.

**2026-11-17 (rolled out)**

Gateway release gateway-prod-2026-11-16 rolled out

* [`gateway-prod-2026-11-16`](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-prod-2026-11-16)
  rolled out, finishing at **2026-11-17 01:34 PST**; public traffic moved to it at
  2026-11-16 21:21 PST. The compose hash is now `04d79a230db9bb467ced4b3a0822042c5751c32d89a2b1c6801368e648356085`
  (was `66e91ac6c2325537851bc95fc0e4489df119b7b0204d27f2bae91ec1324ecf1f`). You can remove the previous hash from your allowlist.
* App ID, OS image, KMS root key, and TLS keys did not change.

**2026-11-17**

Qwen3-ASR, uncensored DeepSeek and media usage

* Added `qwen/qwen3-asr-0.6b` and `qwen/qwen3-asr-1.7b` for [audio transcription](https://docs.redpill.ai/api-reference/audio.md).
* Added [`phala/deepseek-v4.1-flash-1017-uncensored`](https://redpill.ai/models/phala/deepseek-v4.1-flash-1017-uncensored).
* **Usage** displays image counts, audio seconds, and their charges.

**2026-11-16**

Uncensored models in RedPill Chat

* [RedPill Chat](https://chat.redpill.ai) adds Phala's uncensored Qwen3.8 and Gemma 4 models.

**2026-11-12**

Scheduled gateway release gateway-prod-2026-11-16

* Gateway release [`gateway-prod-2026-11-16`](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-prod-2026-11-16)
  is scheduled for **2026-11-16 21:30 – 2026-11-17 03:00 PST**. It replaces `gateway-prod-2026-11-15`, whose
  2026-11-15 19:00–23:00 PST window passed without a rollout; the values are unchanged. The compose hash changes to
  `04d79a230db9bb467ced4b3a0822042c5751c32d89a2b1c6801368e648356085`
  (now `66e91ac6c2325537851bc95fc0e4489df119b7b0204d27f2bae91ec1324ecf1f`).
* The gateway adds per-user prompt-cache partitions on supported providers, publishes streaming
  receipts at the protocol terminal, and normalizes streaming (idle `: PROCESSING` heartbeat comments;
  upstream SSE comments are dropped). See the release for details.
* The app ID, OS image, KMS root key, and TLS keys do not change. Add the new compose hash to your
  allowlist; both values are served until the rollout is complete.

**2026-11-10**

Gateway routing and encryption compatibility corrections

* Requests sending `X-Upstream-Verification` return `400`. Remove it and use
  [`provider.aci_verified`](https://docs.redpill.ai/guides/attested-routing).
* The gateway does not send a workload-identity response header. Establish the workload's keys
  from the [attestation report](https://docs.redpill.ai/confidential-ai/attestation-report.md) and match the receipt's keyset
  digest to the verified report.
* [E2EE v2](https://docs.redpill.ai/guides/e2ee-encryption.md) supports X25519, recommended for browsers, alongside secp256k1.
  It supports only chat completions, legacy completions, and embeddings. Every other inference
  endpoint rejects authenticated E2EE requests with `400` `e2ee_unsupported_endpoint`.

**2026-11-08**

Routed models retired

* RedPill retires routed models from OpenAI, Anthropic, Google, and xAI. The public catalog lists confidential (TEE) models only.
* Requests to retired model IDs fail. See [`GET /v1/models`](https://docs.redpill.ai/api-reference/models) for current models.

**2026-11-05 (rolled out)**

Gateway release gateway-prod-2026-11-05-2 rolled out

* [`gateway-prod-2026-11-05-2`](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-prod-2026-11-05-2)
  rolled out, finishing at **22:22 PST**; public traffic moved to it at 21:13 PST.
  The compose hash is now `66e91ac6c2325537851bc95fc0e4489df119b7b0204d27f2bae91ec1324ecf1f`
  (was `075b0b00c120c577f97747d7cabed78ca2004894bf68c6b3ac37fd7e109b47aa`). You can remove the
  previous hash from your allowlist.
* App ID, OS image, KMS root key, and TLS keys did not change.

**2026-11-05 (scheduled)**

Scheduled gateway release gateway-prod-2026-11-05-2 (shortened notice)

* Gateway release [`gateway-prod-2026-11-05-2`](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-prod-2026-11-05-2)
  is scheduled for **2026-11-05 21:00 – 2026-11-06 01:00 PST**. The compose hash changes to
  `66e91ac6c2325537851bc95fc0e4489df119b7b0204d27f2bae91ec1324ecf1f`
  (now `075b0b00c120c577f97747d7cabed78ca2004894bf68c6b3ac37fd7e109b47aa`).
* **Shortened notice:** it applies the pending gateway (audio transcription fixes) and Privatemode
  proxy v1.62.0 updates on the same day as the on-chain KMS migration. It is not a security fix.
* The app ID, OS image, KMS root key, and TLS keys do not change. Add the new compose hash to your
  allowlist; both values are served until the rollout is complete.

**2026-11-05**

Gateway release gateway-prod-2026-11-05: on-chain KMS

* Gateway release [`gateway-prod-2026-11-05`](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-prod-2026-11-05)
  is live since **19:39 PST**. It was not announced in advance.
* The gateway moved to a new dstack app on the on-chain KMS. The app ID is now the app contract
  `89c51ab856bee41efe78c40309a4deb277a02a0f` on Base, and you can check allowed compose hashes on it
  directly. See [KMS](https://docs.redpill.ai/guides/release-measurements.md#kms).
* Every pinned value changed: compose hash `075b0b00c120c577f97747d7cabed78ca2004894bf68c6b3ac37fd7e109b47aa`,
  OS image `dstack-0.5.12`, MRTD, RTMR0-2, KMS root key, and the TLS keys. The current values
  are on [Release measurements](https://docs.redpill.ai/guides/release-measurements.md).
* The gateway source (`77fac126`) and `dstack-verifier` 0.6.3 did not change.

**2026-11-04 (rolled out)**

Gateway release gateway-prod-2026-11-04 rolled out

* [`gateway-prod-2026-11-04`](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-prod-2026-11-04)
  rolled out, finishing at **22:46 PST**; public traffic moved to it at 20:36 PST.
  The compose hash is now `3dcf9d462955a01d6f188a3dd495573d63a7dee20a0396daa25bbbf31f046a32`
  (was `f9c6a938bf10c9674d665d0a3327732f206e59411ac9dca4ae175ae18ef4d113`). You can remove the
  previous hash from your allowlist.
* OS image, KMS root key, and TLS keys did not change.

**2026-11-04 (scheduled)**

Scheduled gateway release gateway-prod-2026-11-04 (shortened notice)

* Gateway release [`gateway-prod-2026-11-04`](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-prod-2026-11-04)
  is scheduled for **2026-11-04 19:00–23:00 PST**. The compose hash changes to
  `3dcf9d462955a01d6f188a3dd495573d63a7dee20a0396daa25bbbf31f046a32`
  (now `f9c6a938bf10c9674d665d0a3327732f206e59411ac9dca4ae175ae18ef4d113`).
* **Shortened notice:** this replaces the `gateway-prod-2026-11-09` notice published at 16:25 PST
  with the same values. It was moved up to have the updated verifier in place ahead of upcoming
  model launches such as Kimi 3.1. It is not a security fix.
* The only change is the `dstack-verifier` sidecar, from 0.6.1 to 0.6.3. The gateway source, OS
  image, KMS root key, and TLS keys do not change.
* Add the new compose hash to your allowlist before the window. Both values are served until the
  rollout is complete.

**2026-11-04**

Advance notice for gateway measurement changes

* At least 3 days before a gateway rollout that changes a value clients pin, a `gateway-prod-<date>`
  prerelease in
  [`Dstack-TEE/private-ai-gateway`](https://github.com/Dstack-TEE/private-ai-gateway/releases) publishes
  the new values. If the KMS root key changes, it is published when it changes, without the 3-day notice.
* [Release measurements](https://docs.redpill.ai/guides/release-measurements.md) lists the values live now and the exceptions.

**2026-11-04**

Image generation, audio transcription and Kimi K3.1 Pro

* Added `black-forest-labs/flux.2-klein-4b` for [image generation](https://docs.redpill.ai/api-reference/images.md), billed per returned image.
* Added `openai/whisper-large-v3` and `mistralai/voxtral-small-24b-2507` for [audio transcription](https://docs.redpill.ai/api-reference/audio.md), billed per started second with per-minute prices on model pages.
* Added [`moonshotai/kimi-k3.1-pro`](https://redpill.ai/models/moonshotai/kimi-k3.1-pro).

**2026-11-03**

Gateway release gateway-prod-2026-11-03

* Gateway release [`gateway-prod-2026-11-03`](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/gateway-prod-2026-11-03)
  (source `77fac126`) rolled out, finishing at 17:10 PST. This release was not
  announced in advance. Update your compose hash pin to
  `f9c6a938bf10c9674d665d0a3327732f206e59411ac9dca4ae175ae18ef4d113`
  (previously `aa767dbc886174737fcc77083851e3dbdea093b976404755a3f5a68c0d9e7992`).
* The OS image, KMS root key, and TLS keys did not change.
* The workload keyset now renews about 15 days after each deploy, which changes
  `workload_keyset_digest`; do not pin that value.

**2026-11-03**

Private AI Proxy media requests and stablecoin billing history

* Private AI Proxy [0.8.0](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/desktop-v0.8.0) relays image generation and multipart audio transcription through the verified Local API.
* Billing history adds transaction links and Stripe receipts for credited Phala Pay top-ups.

**2026-11-02**

Model catalog changes and Private AI Proxy downloads

* [`GET /v1/models`](https://docs.redpill.ai/api-reference/models) lists reasoning controls and effort levels where available.
* Removed: `nousresearch/hermes-3-llama-3.1-405b`
* The [Private AI Proxy page](https://redpill.ai/private-ai-proxy) adds desktop downloads and CLI setup.

**2026-11-01**

Stablecoin top-ups through Phala Pay

* USDC and USDT top-ups through Phala Pay roll out gradually to organizations that have paid for credits before, using a fixed deposit address for the selected network.

**2026-10-27**

Custom organization pricing and model removal

* **Custom pricing** and `GET https://service.redpill.ai/api/model-prices` show an organization's current and scheduled model rates.
* Removed: `qwen/qwen3-32b`

**2026-10-24**

MiMo V2.5 model removals

* Removed: `xiaomi/mimo-v2.5`
* Removed: `xiaomi/mimo-v2.5-pro`

**2026-10-22**

Kimi K2.7 Code model removal

* Removed: `moonshotai/kimi-k2.7-code`

**2026-10-20**

0G Private Computer, model uptime and card checkout

* 0G Private Computer joins [GLM 5.3](https://redpill.ai/models/z-ai/glm-5.3) as a confidential provider.
* On October 21, public model uptime switched to minute-level availability.
* On October 21, the redesigned **Add credits** dialog added a single summary for card payments.

**2026-10-19**

DeepSeek V4.1 Flash

* Added [`deepseek/deepseek-v4.1-flash-1017`](https://redpill.ai/models/deepseek/deepseek-v4.1-flash-1017).

**2026-10-15**

Privatemode and Fortanix confidential providers

* Privatemode joins [GLM 5.3](https://redpill.ai/models/z-ai/glm-5.3) as a confidential provider.
* On October 16, Fortanix joined [GLM 5.3 Flash](https://redpill.ai/models/z-ai/glm-5.3-flash) as a confidential provider.

**2026-10-13**

Organization invoice details

* Billing managers can save a company name, address, and tax ID for paid card top-up invoices.

**2026-10-12**

System One decision API and Kev 4B

* Added `jaredpalmer/kev-4b` for typed decisions via [`POST /v1/systemone`](https://docs.redpill.ai/api-reference/systemone).
* Decision model pages show API examples and provider latency.

**2026-10-10**

API key activity and model removals

* The console's **Keys** table adds a sortable **Last used** column.
* Removed: `nvidia/nemotron-3.5-lightning`
* Removed: `meta/muse-glimmer-30b`

**2026-10-08**

Signed-in support chat

* Signed-in users can open live chat from **Support** in the redpill.ai footer or email `support@redpill.ai`.

**2026-10-06**

Device-code sign-in for Private AI Proxy and RedPill CLI

* Private AI Proxy [0.4.0](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/desktop-v0.4.0) and [RedPill CLI 1.2.0](https://docs.redpill.ai/get-started/cli.md) add device-code sign-in.

**2026-09-29**

DeepSeek Harness in Private AI Proxy

* Private AI Proxy [0.3.0](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/desktop-v0.3.0) connects DeepSeek Harness to the verified Local API.

**2026-09-27**

Private AI Proxy 0.2.0 and 0.2.1

* Private AI Proxy [0.2.0](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/desktop-v0.2.0) unifies the [Local API](https://docs.redpill.ai/get-started/private-ai-proxy.md#local-api) and shows signed receipts in request details.
* On September 28, [0.2.1](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/desktop-v0.2.1) added offline agent restore via `pap stop --offline`.

**2026-09-24**

Private AI Proxy on the Mac App Store

* Private AI Proxy is available on the [Mac App Store](https://apps.apple.com/app/private-ai-proxy/id6814051406).

**2026-09-23**

Organization console URLs

* Organization consoles now open at `/orgs/{slug}`.

**2026-09-22**

Monthly credit rewards and first-purchase bonus

* Monthly paid top-ups earn 10% at 100 USD, 15% at 500 USD, or 20% at 1,000 USD, capped at 500 USD in rewards per month.
* A first top-up of at least 50 USD earns a 10 USD bonus, limited to personal organizations and once per payer as of September 23.

**2026-09-21**

RedPill CLI

* The [RedPill CLI](https://docs.redpill.ai/get-started/cli.md) is available on npm as `@redpillai/cli` for account management.

**2026-09-20**

Agent onboarding and card receipts

* [**Onboard your agent**](https://docs.redpill.ai/get-started/introduction.md#onboard-your-agent) copies a prompt to install the RedPill skill and connect Account MCP.
* Billing history links to Stripe receipts for completed card top-ups.

**2026-09-19**

Private AI Proxy 0.1.4, standalone CLI install, account MCP server

* Private AI Proxy 0.1.4: Linux desktop and CLI builds run on glibc 2.35 and newer again
  (Ubuntu 22.04, Debian 12). [Release notes](https://github.com/Dstack-TEE/private-ai-gateway/releases/tag/desktop-v0.1.4).
* The CLI installs on its own: `curl -fsSL https://redpill.ai/private-ai-proxy/install.sh | sh`,
  Homebrew tap `dstack-tee/private-ai`, or `npm install --global private-ai-proxy`. See
  [Private AI Proxy](https://docs.redpill.ai/get-started/private-ai-proxy.md#install).
* Account MCP server at `https://service.redpill.ai/mcp`: agents read models, balance, keys,
  workspaces, and usage, and make confirmed changes to keys and workspaces. See
  [MCP server](https://docs.redpill.ai/get-started/mcp.md).
* redpill.ai redesigned around two paths, Build with the API and Use in agents, with stable download
  links at `redpill.ai/download/private-ai-proxy/<platform>`.

**2026-09-19**

DeepSeek V4 Flash model removal

* Removed: `deepseek/deepseek-v4-flash`


This documentation is built and hosted on [Mintlify](https://mintlify.com), a developer documentation platform.