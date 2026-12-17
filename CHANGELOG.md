# Changelog

All notable changes to this project will be documented in this file.

# [4.7.0](https://github.com/qtsone/agentic-runner/compare/v4.6.4...v4.7.0) (2026-12-17)


### Features

* **contracts:** a triage turn reports the tokens it spent against its reserve (QTS-2462) ([23db1b6](https://github.com/qtsone/agentic-runner/commit/23db1b68ea4b7c187abe1aa71ac7e70b265df4c7))

## [4.6.4](https://github.com/qtsone/agentic-runner/compare/v4.6.3...v4.6.4) (2026-11-08)


### Bug Fixes

* **runner:** login acts on the Runner installed here, with its control plane (QTS-2937) ([#106](https://github.com/qtsone/agentic-runner/issues/106)) ([f350fbc](https://github.com/qtsone/agentic-runner/commit/f350fbc523e42e8c3ba23f6c4a20f577f933caf3))

## [4.6.3](https://github.com/qtsone/agentic-runner/compare/v4.6.2...v4.6.3) (2026-11-08)


### Bug Fixes

* **ci:** drop the cosign signature and keep provenance off the registry (QTS-1716) ([#105](https://github.com/qtsone/agentic-runner/issues/105)) ([36c163b](https://github.com/qtsone/agentic-runner/commit/36c163bb287f16702323f68286586b235a0680f5)), closes [qtsone/agentic-runner#69](https://github.com/qtsone/agentic-runner/issues/69)

## [4.6.2](https://github.com/qtsone/agentic-runner/compare/v4.6.1...v4.6.2) (2026-11-06)


### Bug Fixes

* **runner:** a reinstall over a registered Runner asks for no token (QTS-2861) ([#104](https://github.com/qtsone/agentic-runner/issues/104)) ([3bf2ebe](https://github.com/qtsone/agentic-runner/commit/3bf2ebe8cc4d2c202e5a5e6cc6cd2768eaee68e9))

## [4.6.1](https://github.com/qtsone/agentic-runner/compare/v4.6.0...v4.6.1) (2026-11-05)


### Bug Fixes

* **runner:** check a Product's selector against the pushed Grant snapshot too (QTS-2843) ([#102](https://github.com/qtsone/agentic-runner/issues/102)) ([b478c14](https://github.com/qtsone/agentic-runner/commit/b478c1467d05edd4ed139d7b4df3d6def0a5b4cd))

# [4.6.0](https://github.com/qtsone/agentic-runner/compare/v4.5.0...v4.6.0) (2026-11-02)


### Features

* **contracts:** reseal only Secrets an Admin marked "Also members' Runners" (QTS-2701) ([#101](https://github.com/qtsone/agentic-runner/issues/101)) ([8b4ca27](https://github.com/qtsone/agentic-runner/commit/8b4ca271dbbc4c2ff564bf432b1252ecb860127e)), closes [#100](https://github.com/qtsone/agentic-runner/issues/100) [#98](https://github.com/qtsone/agentic-runner/issues/98) [#100](https://github.com/qtsone/agentic-runner/issues/100)

# [4.5.0](https://github.com/qtsone/agentic-runner/compare/v4.4.0...v4.5.0) (2026-11-02)


### Features

* **contracts:** reseal "Also members' Runners" Secrets only to User Keys an Admin approved (QTS-2699) ([#100](https://github.com/qtsone/agentic-runner/issues/100)) ([fbc9f47](https://github.com/qtsone/agentic-runner/commit/fbc9f47f7c35bd8be741c79a08fa1a527e03ee3c)), closes [#98](https://github.com/qtsone/agentic-runner/issues/98) [#99](https://github.com/qtsone/agentic-runner/issues/99)

# [4.4.0](https://github.com/qtsone/agentic-runner/compare/v4.3.0...v4.4.0) (2026-11-02)


### Features

* **contracts:** reseal "Also members' Runners" Secrets to members' User Keys on an Organisation Runner (QTS-2479) ([#99](https://github.com/qtsone/agentic-runner/issues/99)) ([b4ea85c](https://github.com/qtsone/agentic-runner/commit/b4ea85c4b2e32203f0c32cfa4a68aa06e3383d38)), closes [#98](https://github.com/qtsone/agentic-runner/issues/98)

# [4.3.0](https://github.com/qtsone/agentic-runner/compare/v4.2.0...v4.3.0) (2026-11-02)


### Features

* **contracts:** hand a person's User Key to their Runner at login and open their own Secrets (QTS-2478) ([#98](https://github.com/qtsone/agentic-runner/issues/98)) ([3335105](https://github.com/qtsone/agentic-runner/commit/33351050749a4e3a1a916ec166d53f7f75af0e1a)), closes [qtsone/agentic-os#783](https://github.com/qtsone/agentic-os/issues/783)

# [4.2.0](https://github.com/qtsone/agentic-runner/compare/v4.1.0...v4.2.0) (2026-11-02)


### Features

* **workstation:** uninstall one Runner from a workstation (QTS-2687) ([#97](https://github.com/qtsone/agentic-runner/issues/97)) ([a68100c](https://github.com/qtsone/agentic-runner/commit/a68100ca6bc5e15ae457dd76e494409cb76a5b0c))

# [4.1.0](https://github.com/qtsone/agentic-runner/compare/v4.0.0...v4.1.0) (2026-11-02)


### Features

* **contracts:** release Organisation and Product Secrets to a Runner at Directive start (QTS-2477) ([#92](https://github.com/qtsone/agentic-runner/issues/92)) ([76ccdc5](https://github.com/qtsone/agentic-runner/commit/76ccdc5974137fb37907fcf9292489926b6d503d))

# [4.0.0](https://github.com/qtsone/agentic-runner/compare/v3.34.0...v4.0.0) (2026-10-28)


### Features

* **contracts:** enforce the compiled Guardrails and retire the Runner Limit (QTS-2474) ([#96](https://github.com/qtsone/agentic-runner/issues/96)) ([ea7330e](https://github.com/qtsone/agentic-runner/commit/ea7330ebac9ea3bd916ea81a168373df5b0c79b1))


### BREAKING CHANGES

* **contracts:** contracts 4.0. `WorkerRuntimeContext` requires `guardrails` and `work_branch` and refuses `profile_slug`, `command_policy`, `network_policy` and `runner_host`. Removed: `agentic_runner_contracts.runner_limit`, `RunnerLimitReport`, `RunnerLimitPosture`, `FolderPosture`, `GrantLink.RUNNER_LIMIT`, `GrantLink.ACCOUNT_CONTRACT`, `decide_runner_limit`, the evaluator's `runner_limit` and `account_contract` arguments, `GrantSnapshot.enforced`, `UNENFORCED_SNAPSHOT` (use `EMPTY_SNAPSHOT`), `EGRESS_ALLOW_LIST_KEY`, and `host_party` on `DirectiveRouting`, `RunnerRoutingIdentity`, `BootstrapResponse` and `SlotDelivery`. `work_branch_name` takes `slug`. Migrate: the platform sends the compiled Guardrails and the work branch, and pins 4.x together with every Runner host's upgrade. A host moves its Runner Limit entries to the Runner's Guardrails in the console.

Co-authored-by: Relay <340611066+qts-relay[bot]@users.noreply.github.com>

# [3.34.0](https://github.com/qtsone/agentic-runner/compare/v3.33.0...v3.34.0) (2026-10-24)


### Features

* **contracts:** verb catalogue v8 names the draft harness tool (QTS-2486) ([#94](https://github.com/qtsone/agentic-runner/issues/94)) ([a6bec28](https://github.com/qtsone/agentic-runner/commit/a6bec287b1748d0ae0f043484809586d517993f1)), closes [#723](https://github.com/qtsone/agentic-runner/issues/723)

# [3.33.0](https://github.com/qtsone/agentic-runner/compare/v3.32.1...v3.33.0) (2026-10-24)


### Features

* **runner:** listeners on a member's own connected slack (QTS-2392) ([#93](https://github.com/qtsone/agentic-runner/issues/93)) ([d477513](https://github.com/qtsone/agentic-runner/commit/d47751393cb08405308531187c508756fe664e59))

## [3.32.1](https://github.com/qtsone/agentic-runner/compare/v3.32.0...v3.32.1) (2026-10-24)


### Bug Fixes

* **runner:** stop a triage turn's completion at its reserve (QTS-2455) ([#90](https://github.com/qtsone/agentic-runner/issues/90)) ([bc5bdbe](https://github.com/qtsone/agentic-runner/commit/bc5bdbef724c91e4620018c4950405fa0160f38a))

# [3.32.0](https://github.com/qtsone/agentic-runner/compare/v3.31.1...v3.32.0) (2026-10-24)


### Features

* **contracts:** verb catalogue v7 names each harness tool of a listener firing (QTS-2452) ([#89](https://github.com/qtsone/agentic-runner/issues/89)) ([0d6db1a](https://github.com/qtsone/agentic-runner/commit/0d6db1ab2d1ec2d8f065ab9316b4b79897f9fbb4))

## [3.31.1](https://github.com/qtsone/agentic-runner/compare/v3.31.0...v3.31.1) (2026-10-22)


### Bug Fixes

* **contracts:** the Persona catalogue 'user' replaces 'account' (QTS-2303) ([#87](https://github.com/qtsone/agentic-runner/issues/87)) ([27e7375](https://github.com/qtsone/agentic-runner/commit/27e7375b4434ab6c11aa4ef888e9b7874b8a7eaa))

# [3.31.0](https://github.com/qtsone/agentic-runner/compare/v3.30.4...v3.31.0) (2026-10-22)


### Features

* **runner:** login, connections to several Organisations, one machine limit (QTS-2252) ([#86](https://github.com/qtsone/agentic-runner/issues/86)) ([fc9c93d](https://github.com/qtsone/agentic-runner/commit/fc9c93d4826a9f0f58a9870a1dc3f18cad0c01be))

## [3.30.4](https://github.com/qtsone/agentic-runner/compare/v3.30.3...v3.30.4) (2026-10-21)


### Bug Fixes

* **runner:** a revoked workstation Runner stays stopped (QTS-2207) ([#85](https://github.com/qtsone/agentic-runner/issues/85)) ([82fc215](https://github.com/qtsone/agentic-runner/commit/82fc215640ea75683d85acdec404d8d3ea48f218))

## [3.30.3](https://github.com/qtsone/agentic-runner/compare/v3.30.2...v3.30.3) (2026-10-21)


### Bug Fixes

* **runner:** stop and restart on macOS let a drain run past launchd's 60 s (QTS-2178) ([#84](https://github.com/qtsone/agentic-runner/issues/84)) ([c4ccc57](https://github.com/qtsone/agentic-runner/commit/c4ccc5732b45ae2bb29d28d0cd0c0abd38addf69)), closes [#83](https://github.com/qtsone/agentic-runner/issues/83) [#83](https://github.com/qtsone/agentic-runner/issues/83)

## [3.30.2](https://github.com/qtsone/agentic-runner/compare/v3.30.1...v3.30.2) (2026-10-21)


### Bug Fixes

* **runner:** launchd waits out the drain on macOS, as systemd does (QTS-2166) ([#82](https://github.com/qtsone/agentic-runner/issues/82)) ([fc1b243](https://github.com/qtsone/agentic-runner/commit/fc1b24327235aed582e3b49ce3669ff1be7c5969)), closes [#79](https://github.com/qtsone/agentic-runner/issues/79)

## [3.30.1](https://github.com/qtsone/agentic-runner/compare/v3.30.0...v3.30.1) (2026-10-21)


### Bug Fixes

* **runner:** sign-in names its runtime, a bare sign-in is refused (QTS-2159) ([#81](https://github.com/qtsone/agentic-runner/issues/81)) ([e101d6a](https://github.com/qtsone/agentic-runner/commit/e101d6a763db63a0b0b57a12994f774a44df1495))

# [3.30.0](https://github.com/qtsone/agentic-runner/compare/v3.29.0...v3.30.0) (2026-10-21)


### Bug Fixes

* **runner:** sign-in on a workstation defaults the callback URL as run does (QTS-2157) ([#80](https://github.com/qtsone/agentic-runner/issues/80)) ([a056bed](https://github.com/qtsone/agentic-runner/commit/a056beda8f210cbd725465a8f72220b296b4cbdf))


### Features

* **runner:** restart an installed Runner, one or all (QTS-2158) ([#79](https://github.com/qtsone/agentic-runner/issues/79)) ([9b0e660](https://github.com/qtsone/agentic-runner/commit/9b0e660fb76d880a86e58a5f3eb7304c4e187294))

# [3.29.0](https://github.com/qtsone/agentic-runner/compare/v3.28.1...v3.29.0) (2026-10-17)


### Features

* **runner:** list shows the Organisation's and the Contract's names (QTS-1909) ([#78](https://github.com/qtsone/agentic-runner/issues/78)) ([48e7fff](https://github.com/qtsone/agentic-runner/commit/48e7fff5b4dcae66a7e181e02ea8830d757fb166)), closes [#76](https://github.com/qtsone/agentic-runner/issues/76) [#76](https://github.com/qtsone/agentic-runner/issues/76) [#76](https://github.com/qtsone/agentic-runner/issues/76)

## [3.28.1](https://github.com/qtsone/agentic-runner/compare/v3.28.0...v3.28.1) (2026-10-17)


### Bug Fixes

* **runner:** list every Runner when one install cannot be read (QTS-1910) ([#77](https://github.com/qtsone/agentic-runner/issues/77)) ([0e38068](https://github.com/qtsone/agentic-runner/commit/0e38068fd51cbfb932ac22c4e40f398fcc4b5f05)), closes [#76](https://github.com/qtsone/agentic-runner/issues/76)

# [3.28.0](https://github.com/qtsone/agentic-runner/compare/v3.27.0...v3.28.0) (2026-10-17)


### Features

* **runner:** list the Runners installed on this machine (QTS-1774) ([#76](https://github.com/qtsone/agentic-runner/issues/76)) ([09b79a7](https://github.com/qtsone/agentic-runner/commit/09b79a73116dd7406c93226e17d437651f44e5f6))

# [3.27.0](https://github.com/qtsone/agentic-runner/compare/v3.26.1...v3.27.0) (2026-10-17)


### Features

* **runner:** install a workstation Runner under its own name (QTS-1773) ([#75](https://github.com/qtsone/agentic-runner/issues/75)) ([80a5986](https://github.com/qtsone/agentic-runner/commit/80a5986a7a6c8e53dfd62c7af46ffb9baf9fa778))

## [3.26.1](https://github.com/qtsone/agentic-runner/compare/v3.26.0...v3.26.1) (2026-10-17)


### Bug Fixes

* **runner:** sign-in offers a subscription only when the Contract allows it (QTS-1776) ([#74](https://github.com/qtsone/agentic-runner/issues/74)) ([bdc9290](https://github.com/qtsone/agentic-runner/commit/bdc92907ec9da76623283ac5955825391fec8e9d))

# [3.26.0](https://github.com/qtsone/agentic-runner/compare/v3.25.1...v3.26.0) (2026-10-16)


### Features

* **llm-keys:** open the pool's LLM Keys on its Runners with the Pool Key (QTS-1745) ([#73](https://github.com/qtsone/agentic-runner/issues/73)) ([5dfbbf4](https://github.com/qtsone/agentic-runner/commit/5dfbbf451fda4e8c2007988e701b4d7c337a6322))

## [3.25.1](https://github.com/qtsone/agentic-runner/compare/v3.25.0...v3.25.1) (2026-10-16)


### Bug Fixes

* **security:** the Runner refuses a subscription Directive its ack does not allow (QTS-1751) ([#72](https://github.com/qtsone/agentic-runner/issues/72)) ([fbcb8ca](https://github.com/qtsone/agentic-runner/commit/fbcb8caffbd8b1a0640f7f53372e646c1130968f)), closes [#71](https://github.com/qtsone/agentic-runner/issues/71)

# [3.25.0](https://github.com/qtsone/agentic-runner/compare/v3.24.0...v3.25.0) (2026-10-16)


### Features

* **llm:** the Runner uses and reports its host's own LLM access (QTS-1736) ([#71](https://github.com/qtsone/agentic-runner/issues/71)) ([b2462e0](https://github.com/qtsone/agentic-runner/commit/b2462e06bd74920c37cf0534b15ee2c85444243c))

# [3.24.0](https://github.com/qtsone/agentic-runner/compare/v3.23.1...v3.24.0) (2026-10-16)


### Features

* **claude:** run a Claude subscription on the default Claude Code runtime (QTS-1737) ([#70](https://github.com/qtsone/agentic-runner/issues/70)) ([57677c9](https://github.com/qtsone/agentic-runner/commit/57677c92c264ead881b1d436f9f13d9984e476db))

## [3.23.1](https://github.com/qtsone/agentic-runner/compare/v3.23.0...v3.23.1) (2026-10-15)


### Bug Fixes

* **image:** link the agentic-runner GHCR package to this repository (QTS-1711) ([#67](https://github.com/qtsone/agentic-runner/issues/67)) ([73b8936](https://github.com/qtsone/agentic-runner/commit/73b8936af64b06af087c005fd98b733a97d9d734))

# [3.23.0](https://github.com/qtsone/agentic-runner/compare/v3.22.0...v3.23.0) (2026-10-15)


### Features

* **runner:** hold a Grant snapshot per Agent and Contract (QTS-1706) ([#66](https://github.com/qtsone/agentic-runner/issues/66)) ([34803c8](https://github.com/qtsone/agentic-runner/commit/34803c82407323b5a14e696fc07824c8c2127851))

# [3.22.0](https://github.com/qtsone/agentic-runner/compare/v3.21.1...v3.22.0) (2026-10-14)


### Features

* **runner:** apply and report the Runner Limit (QTS-1562) ([#65](https://github.com/qtsone/agentic-runner/issues/65)) ([9521f99](https://github.com/qtsone/agentic-runner/commit/9521f99652f67fa0f80b47c52708034972b1db41)), closes [#63](https://github.com/qtsone/agentic-runner/issues/63) [#63](https://github.com/qtsone/agentic-runner/issues/63)

## [3.21.1](https://github.com/qtsone/agentic-runner/compare/v3.21.0...v3.21.1) (2026-10-14)


### Bug Fixes

* **runner:** the Learner prompt reads a hand-off as a hand-off, not an ending (QTS-1574) ([#64](https://github.com/qtsone/agentic-runner/issues/64)) ([f9a030a](https://github.com/qtsone/agentic-runner/commit/f9a030afe8b8d1862c130b26362f100708081f43)), closes [#477](https://github.com/qtsone/agentic-runner/issues/477)

# [3.21.0](https://github.com/qtsone/agentic-runner/compare/v3.20.0...v3.21.0) (2026-10-14)


### Features

* **contracts:** Runner Limit model, wire field and runner_limit link (QTS-1561) ([#63](https://github.com/qtsone/agentic-runner/issues/63)) ([0759bcf](https://github.com/qtsone/agentic-runner/commit/0759bcf1ae0e09bdb6806fe769be4540bf420df5))

# [3.20.0](https://github.com/qtsone/agentic-runner/compare/v3.19.0...v3.20.0) (2026-10-14)


### Features

* **runner:** adopt the Runner Tags each heartbeat ack carries (QTS-1553) ([#62](https://github.com/qtsone/agentic-runner/issues/62)) ([e381492](https://github.com/qtsone/agentic-runner/commit/e38149237491f1b1a9a66eb9509d078e19c4bd47))

# [3.19.0](https://github.com/qtsone/agentic-runner/compare/v3.18.3...v3.19.0) (2026-10-14)


### Features

* **runner:** report Credential References per Contract; lend host keys only to host-funded work (QTS-1531) ([#61](https://github.com/qtsone/agentic-runner/issues/61)) ([4f0d26d](https://github.com/qtsone/agentic-runner/commit/4f0d26d34bfff0e0c8c2b1bfc422b1fcb58b9695))

## [3.18.3](https://github.com/qtsone/agentic-runner/compare/v3.18.2...v3.18.3) (2026-10-13)


### Bug Fixes

* **runner:** install without --temporal-address (QTS-1540) ([#60](https://github.com/qtsone/agentic-runner/issues/60)) ([dbe31aa](https://github.com/qtsone/agentic-runner/commit/dbe31aac3ca9f0cd64a66e3ee09cf93634148cca))

## [3.18.2](https://github.com/qtsone/agentic-runner/compare/v3.18.1...v3.18.2) (2026-10-13)


### Bug Fixes

* **runner:** drop the workstation `add` command; a second Runner is a second install (QTS-1468) ([#59](https://github.com/qtsone/agentic-runner/issues/59)) ([ea7187f](https://github.com/qtsone/agentic-runner/commit/ea7187f7a52ceafcf662501e55001797abd92c8e)), closes [#56](https://github.com/qtsone/agentic-runner/issues/56)

## [3.18.1](https://github.com/qtsone/agentic-runner/compare/v3.18.0...v3.18.1) (2026-10-13)


### Bug Fixes

* **runner:** exit promptly on a SIGTERM during start-up (QTS-1536) ([#58](https://github.com/qtsone/agentic-runner/issues/58)) ([6c3fb38](https://github.com/qtsone/agentic-runner/commit/6c3fb38108b07b0fda4eed4e66dcb87c1c366bfa)), closes [#56](https://github.com/qtsone/agentic-runner/issues/56)

# [3.18.0](https://github.com/qtsone/agentic-runner/compare/v3.17.0...v3.18.0) (2026-10-13)


### Features

* **runner:** add a personal Runner beside an existing workstation install (QTS-1528) ([#56](https://github.com/qtsone/agentic-runner/issues/56)) ([3ab91e4](https://github.com/qtsone/agentic-runner/commit/3ab91e4ff22dae20d2d2aaecab3a7bad416b7d0c))

# [3.17.0](https://github.com/qtsone/agentic-runner/compare/v3.16.2...v3.17.0) (2026-10-13)


### Features

* **contracts:** selector requirements, Agent verbs, Temporal address and funding party (QTS-1526) ([#57](https://github.com/qtsone/agentic-runner/issues/57)) ([cb57343](https://github.com/qtsone/agentic-runner/commit/cb5734321024cd693cb1495617094152c40e000c))

## [3.16.2](https://github.com/qtsone/agentic-runner/compare/v3.16.1...v3.16.2) (2026-10-13)


### Bug Fixes

* **security:** keep the host provider key out of the Claude Code Agent Runtime (QTS-1520) ([#55](https://github.com/qtsone/agentic-runner/issues/55)) ([1d8d425](https://github.com/qtsone/agentic-runner/commit/1d8d4250e78da15c60a81670afca7e16f521e799))

## [3.16.1](https://github.com/qtsone/agentic-runner/compare/v3.16.0...v3.16.1) (2026-10-13)


### Bug Fixes

* **runner:** the Directive's Evidence names the Agent Runtime that ran (QTS-1498) ([#54](https://github.com/qtsone/agentic-runner/issues/54)) ([3ae68ad](https://github.com/qtsone/agentic-runner/commit/3ae68adc5c27382ec1cb36d539cf405bf9ad6973))

# [3.16.0](https://github.com/qtsone/agentic-runner/compare/v3.15.1...v3.16.0) (2026-10-12)


### Features

* **runner:** the Agent's model runs; registration takes a Runner Registration Token (QTS-1494) ([#52](https://github.com/qtsone/agentic-runner/issues/52)) ([9c2633e](https://github.com/qtsone/agentic-runner/commit/9c2633e02e758eadb183a1d752f022b75648109d))

## [3.15.1](https://github.com/qtsone/agentic-runner/compare/v3.15.0...v3.15.1) (2026-10-11)


### Bug Fixes

* **runner:** require the contracts of the runner's own release (QTS-1473) ([#51](https://github.com/qtsone/agentic-runner/issues/51)) ([869fc32](https://github.com/qtsone/agentic-runner/commit/869fc32279aabc97da3cbea35f0c01d9d5183736))

# [3.15.0](https://github.com/qtsone/agentic-runner/compare/v3.14.0...v3.15.0) (2026-10-11)


### Features

* **runner:** subscription backstop keyed on Contract uid and harness login, not host party (QTS-1450) ([#49](https://github.com/qtsone/agentic-runner/issues/49)) ([3a7c19f](https://github.com/qtsone/agentic-runner/commit/3a7c19f647675acf01f54ad8eaa7bd8239ff007b))

# [3.14.0](https://github.com/qtsone/agentic-runner/compare/v3.13.0...v3.14.0) (2026-10-11)


### Features

* **runner:** `agentic-runner sign-in` runs Claude Code's own sign-in; the sign-in-code relay is removed (QTS-1448) ([#48](https://github.com/qtsone/agentic-runner/issues/48)) ([278ddad](https://github.com/qtsone/agentic-runner/commit/278ddad176b44dc47292f0be44210eac5c6e39a9))

# [3.13.0](https://github.com/qtsone/agentic-runner/compare/v3.12.2...v3.13.0) (2026-10-11)


### Features

* **runner:** agentic-runner-setup skill and `skill install|print` (QTS-924) ([#47](https://github.com/qtsone/agentic-runner/issues/47)) ([b3f7662](https://github.com/qtsone/agentic-runner/commit/b3f766238084c920b1b520c49e6b07642638a89c)), closes [qtsone/agentic-os#434](https://github.com/qtsone/agentic-os/issues/434)

## [3.12.2](https://github.com/qtsone/agentic-runner/compare/v3.12.1...v3.12.2) (2026-10-09)


### Bug Fixes

* **runner:** keep ACP_CLI_KINDS across a workstation reinstall (QTS-1355) ([#45](https://github.com/qtsone/agentic-runner/issues/45)) ([36e97dc](https://github.com/qtsone/agentic-runner/commit/36e97dcd060d5c290843343fb7de468869593998))

## [3.12.1](https://github.com/qtsone/agentic-runner/compare/v3.12.0...v3.12.1) (2026-10-09)


### Bug Fixes

* **runner:** close ACP gaps 1, 2 and 4 — granted MCP tools, harness-root settings.json, Codex usage (QTS-1323) ([#42](https://github.com/qtsone/agentic-runner/issues/42)) ([782ad45](https://github.com/qtsone/agentic-runner/commit/782ad453fccd6c241829cc1096a851ac84ee75c3))

# [3.12.0](https://github.com/qtsone/agentic-runner/compare/v3.11.0...v3.12.0) (2026-10-09)


### Features

* **contracts:** the attestation names each CLI's pinned ACP bridge (QTS-1322) ([#43](https://github.com/qtsone/agentic-runner/issues/43)) ([9340d8b](https://github.com/qtsone/agentic-runner/commit/9340d8b94543455b8ad3879649a1eb8901bacd5d)), closes [#32](https://github.com/qtsone/agentic-runner/issues/32)

# [3.11.0](https://github.com/qtsone/agentic-runner/compare/v3.10.0...v3.11.0) (2026-10-09)


### Features

* **runner:** repo read/branch, Product binding and the per-repository tag check (ADR-0018 §5-§7, QTS-1106) ([#41](https://github.com/qtsone/agentic-runner/issues/41)) ([187abcb](https://github.com/qtsone/agentic-runner/commit/187abcb75aa172e4b3fcb3a4c1d8eafbce9fcf21))

# [3.10.0](https://github.com/qtsone/agentic-runner/compare/v3.9.0...v3.10.0) (2026-10-09)


### Features

* **contracts:** public_metadata.routine_schedule_id for one Routine's Schedule (QTS-921) ([#40](https://github.com/qtsone/agentic-runner/issues/40)) ([3bc3e57](https://github.com/qtsone/agentic-runner/commit/3bc3e576388e4bf83f6b9fba45ea663c95325f10))

# [3.9.0](https://github.com/qtsone/agentic-runner/compare/v3.8.0...v3.9.0) (2026-10-09)


### Features

* **runner:** the ACP runtime runs a Profile-named command for an unpinned cli_kind (QTS-899) ([#39](https://github.com/qtsone/agentic-runner/issues/39)) ([5a64edc](https://github.com/qtsone/agentic-runner/commit/5a64edc74ac069f395a7a8895a451f5daefbe404))

# [3.8.0](https://github.com/qtsone/agentic-runner/compare/v3.7.0...v3.8.0) (2026-10-09)


### Features

* **runner:** OAuth on the Runner -- PKCE start, sealed code exchange, refresh, revoke (QTS-909) ([#38](https://github.com/qtsone/agentic-runner/issues/38)) ([c35e239](https://github.com/qtsone/agentic-runner/commit/c35e239d40d967650380a40ecb60f242dd6b8c54))

# [3.7.0](https://github.com/qtsone/agentic-runner/compare/v3.6.0...v3.7.0) (2026-10-09)


### Features

* **runner:** subscription usage windows in the heartbeat (QTS-892) ([#37](https://github.com/qtsone/agentic-runner/issues/37)) ([5aa8be5](https://github.com/qtsone/agentic-runner/commit/5aa8be5650d992b8b45c5904d1a9f68948b7b862))

# [3.6.0](https://github.com/qtsone/agentic-runner/compare/v3.5.0...v3.6.0) (2026-10-09)


### Features

* **runner:** Claude Code in-place sign-in per Contract, long-lived token by default (QTS-890) ([#36](https://github.com/qtsone/agentic-runner/issues/36)) ([26a1f62](https://github.com/qtsone/agentic-runner/commit/26a1f62c969f23c88a8e6367787e7ff474fddcc8)), closes [#32](https://github.com/qtsone/agentic-runner/issues/32)

# [3.5.0](https://github.com/qtsone/agentic-runner/compare/v3.4.2...v3.5.0) (2026-10-09)


### Features

* **runner:** the ACP Agent Runtime drives the pinned codex-acp and claude-agent-acp bridges (QTS-893) ([#32](https://github.com/qtsone/agentic-runner/issues/32)) ([c954c59](https://github.com/qtsone/agentic-runner/commit/c954c59e496c5963f1ab98ad2e86539c43301a4f))

## [3.4.2](https://github.com/qtsone/agentic-runner/compare/v3.4.1...v3.4.2) (2026-10-08)


### Bug Fixes

* **runner:** spawn without RLIMIT_NPROC where no Contract uid holds it (QTS-1321) ([#35](https://github.com/qtsone/agentic-runner/issues/35)) ([eaedae8](https://github.com/qtsone/agentic-runner/commit/eaedae8d1424de192e581d1a3bdf9ad4a2888383))

## [3.4.1](https://github.com/qtsone/agentic-runner/compare/v3.4.0...v3.4.1) (2026-10-08)


### Bug Fixes

* **runner:** spawn without the memory ceiling where macOS refuses RLIMIT_DATA (QTS-1319) ([#34](https://github.com/qtsone/agentic-runner/issues/34)) ([63fe3ca](https://github.com/qtsone/agentic-runner/commit/63fe3ca1b5be628a3e292352f69c857c2f7922ca))

# [3.4.0](https://github.com/qtsone/agentic-runner/compare/v3.3.0...v3.4.0) (2026-10-08)


### Features

* **runner:** classify a subscription usage limit and an expired sign-in (QTS-891) ([#33](https://github.com/qtsone/agentic-runner/issues/33)) ([218c329](https://github.com/qtsone/agentic-runner/commit/218c329a87ce4129d051c74ede42d7395cb3110d))
* **runner:** harness capability descriptor and per-Contract self-test in the heartbeat (QTS-894) ([#31](https://github.com/qtsone/agentic-runner/issues/31)) ([1f15b21](https://github.com/qtsone/agentic-runner/commit/1f15b2199fe965c84a43bcd701ac92494742a840))

# [3.3.0](https://github.com/qtsone/agentic-runner/compare/v3.2.0...v3.3.0) (2026-10-08)


### Features

* **runner:** a shared Runner runs API keys only; Codex API-key mode; LLM slot from a delivered key (QTS-885, QTS-1287) ([#30](https://github.com/qtsone/agentic-runner/issues/30)) ([632b9b3](https://github.com/qtsone/agentic-runner/commit/632b9b30e2fd70c611db5dfe0989c96988e47958)), closes [#321](https://github.com/qtsone/agentic-runner/issues/321) [#322](https://github.com/qtsone/agentic-runner/issues/322) [#321](https://github.com/qtsone/agentic-runner/issues/321) [#317](https://github.com/qtsone/agentic-runner/issues/317) [#321](https://github.com/qtsone/agentic-runner/issues/321)

# [3.2.0](https://github.com/qtsone/agentic-runner/compare/v3.1.1...v3.2.0) (2026-10-08)


### Features

* **workstation:** install and status point to the console's next step (QTS-1314) ([#29](https://github.com/qtsone/agentic-runner/issues/29)) ([efe0f36](https://github.com/qtsone/agentic-runner/commit/efe0f362eadda0a41a7cfd5e451d0617b4620c72))

## [3.1.1](https://github.com/qtsone/agentic-runner/compare/v3.1.0...v3.1.1) (2026-10-08)


### Bug Fixes

* **runner:** name a control plane older than the Runner instead of a raw 422 (RR-13) ([#24](https://github.com/qtsone/agentic-runner/issues/24)) ([950ad65](https://github.com/qtsone/agentic-runner/commit/950ad6587be55f11590956f88388b120ede8c51b))

# [3.1.0](https://github.com/qtsone/agentic-runner/compare/v3.0.0...v3.1.0) (2026-10-08)


### Features

* **runner:** every Runner reports a 64-hex build_id the release publishes (RR-06) ([#21](https://github.com/qtsone/agentic-runner/issues/21)) ([a48f573](https://github.com/qtsone/agentic-runner/commit/a48f573676cdeee01b9e73b56ec7a2d863f97eb5))

# [3.0.0](https://github.com/qtsone/agentic-runner/compare/v2.8.0...v3.0.0) (2026-10-08)


### Bug Fixes

* **state:** private, atomic state directory; refuse an unsafe one at start (RR-08) ([#16](https://github.com/qtsone/agentic-runner/issues/16)) ([8babcb4](https://github.com/qtsone/agentic-runner/commit/8babcb4669666fcfe7157311d8d370d729510f3c))


### Features

* **runner:** resume the harness session when a Directive attempt retries (local-agents 16) ([#19](https://github.com/qtsone/agentic-runner/issues/19)) ([55146de](https://github.com/qtsone/agentic-runner/commit/55146de334b5cd3a04b19baab41f9f12713f590f))


### BREAKING CHANGES

* **state:** the Runner refuses to start on a state directory that is not 0700, or on a state file that is not 0600, that is a symlink, or that another uid owns. Fix a volume from an earlier release with `chmod 700 <state>`, `chmod 600 <state>/*.json <state>/runner.pid`, and `chown` to the Runner's uid.

# [2.8.0](https://github.com/qtsone/agentic-runner/compare/v2.7.0...v2.8.0) (2026-10-08)


### Features

* **testing:** publish the fake control plane as a conformance kit (RR-07) ([#17](https://github.com/qtsone/agentic-runner/issues/17)) ([0c70412](https://github.com/qtsone/agentic-runner/commit/0c704126ae83a4f2ce529dcd041fff8fca2284fe)), closes [#15](https://github.com/qtsone/agentic-runner/issues/15)

# [2.7.0](https://github.com/qtsone/agentic-runner/compare/v2.6.1...v2.7.0) (2026-10-08)


### Features

* **runner:** deliver attached Skills to the Agent Runtime (contracts 2.7.0) ([#18](https://github.com/qtsone/agentic-runner/issues/18)) ([504fd32](https://github.com/qtsone/agentic-runner/commit/504fd32b8e13aaf75abb131765af50ea2bfa2d82)), closes [#3](https://github.com/qtsone/agentic-runner/issues/3) [#3](https://github.com/qtsone/agentic-runner/issues/3) [#11](https://github.com/qtsone/agentic-runner/issues/11)

## [2.6.1](https://github.com/qtsone/agentic-runner/compare/v2.6.0...v2.6.1) (2026-10-08)


### Bug Fixes

* **runner:** refuse a retry while the prior attempt's process group lives (RR-05) ([#15](https://github.com/qtsone/agentic-runner/issues/15)) ([48ff4bb](https://github.com/qtsone/agentic-runner/commit/48ff4bbae760b868d023ce278060c8e29ebee60a))

# [2.6.0](https://github.com/qtsone/agentic-runner/compare/v2.5.0...v2.6.0) (2026-10-08)


### Features

* **heartbeat:** report whether each Tool Server started (console-v2 issue 29) ([#11](https://github.com/qtsone/agentic-runner/issues/11)) ([dfcb9ae](https://github.com/qtsone/agentic-runner/commit/dfcb9ae4b10c83be93195f8d1cd938df6035d27f)), closes [#3](https://github.com/qtsone/agentic-runner/issues/3)
