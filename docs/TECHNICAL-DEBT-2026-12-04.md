# XP25 technical debt review — 2026-12-04

The recommendations below use recorded engineering evidence. They prioritize isolation and correctness before broader rollout. Results apply to the specified guest images.

## Supermium isolation and stability

The tested Supermium 150 build lacks a Chromium renderer sandbox on NT 5.1. The XP25 launcher uses a reduced token and host gateway. Guest probes verified denial of selected administrator and SYSTEM operations, while the browser still has access to the user's profile and shared desktop. The XP25-Winlogon-Fix image permits HTTPS through its gateway, so Internet-facing content remains a material risk.

The file-watcher failure was traced to a Chromium CHECK involving completion error 995. Both XP SP3 and XP25 reproduce the underlying cancellation behavior. A scoped-handle CHECK and intermittent hangs remain open. The compatibility proxy reduced a specific failure in recorded comparisons without establishing overall browser stability.

1. Reproduce watcher cancellation and handle-type incidents with matching symbols and retained logs. Fix watcher lifetime in the browser or a narrowly reviewed adapter, and test valid watches and cancellation without changing NT API results.
2. Evaluate an independently enforced isolation boundary outside the legacy guest. Verify profile, clipboard, downloads, display and network paths. Keep the restricted launcher and gateway until replacement controls are demonstrated.
3. Rerun browser, certificate validation, download, restart and legacy-application scenarios on KVM UP and MP. Complete feasible TCG coverage and document the DevTools timeout and remaining gaps.

Evidence includes [browser stability and security](browser-stability-security.md), [browser containment](browser-security-7b.md) and [compatibility](COMPATIBILITY.md).

## Core security and supported use

Parts of the source-built core predate modern mitigations. The daily account can run as administrator, NT 5.1 lacks UAC and integrity levels, and kernel or driver vulnerabilities may cross user boundaries. Existing firewall, service, ACL and restricted-token tests reduce specific exposures.

1. Validate a standard-user daily session against Explorer, assistants, browser, installers and legacy applications. Record each required privilege and isolate justified elevation.
2. Inventory installed versions and fixes from a frozen copy of the target VM. Reproduce each proposed fix against its matching binary and a control image, preserving rollback.
3. Test the actual VM's firewall and network boundary, including host and LAN access, DNS and gateway failures. Keep tests separate from production data.
4. Audit privileged broker commands and filesystem, registry and service ACLs. Expand negative tests for callers.

Evidence includes the [threat model](security-threat-model.md), [security baseline](security-baseline.md) and [security regression](security-regression.md).

## DoctorAI evidence and recovery

The preview collects bounded, mostly aggregate observations. Polling can miss short-lived events, audit visibility depends on policy and permissions, and aggregate counts do not attribute a change to a particular process. The live-model controlled corpus had six benign examples and one positive replay. The 1.5B model missed the positive. A 4B comparison timed out on the positive and abstained on the benign examples. This sample cannot estimate population detection or false-positive rates.

Automatic containment was exercised with a deterministic verdict and is limited to a user-enrolled current-user startup value. Offline recovery and Undo have separate demonstrations. A missing receipt remains unresolved and the rolling observation window is not a durable outbox.

1. Expand a labelled corpus with benign administrative, debugging, modding and unsigned software and safe simulations of persistence and protected-file changes. Measure misses, false alarms, latency and sensor availability.
2. Improve event correlation and actor attribution using verified NT 5.1-compatible sources. Distinguish a requested permission from observed use and preserve incomplete-evidence results.
3. Add durable bounded delivery with explicit loss and backpressure reporting. Test replay, disconnects, process crashes, concurrent owners and power loss.
4. Broaden reversible containment only after each action has identity checks, a restore path and guest-observed regression tests. Keep major or irreversible repairs under explicit user control.

Evidence is in the DoctorAI worktree's docs/doctorai.md, including the transport, rollback and local-model comparison sections.

## QuoolAI integration and privacy

The preview uses a same-session caption companion with a bounded eligible-window table and exclusions for unusual frames, secure contexts and full-screen windows. F1 and existing Help integration cover selected applications and property sheets. Custom drawing and third-party controls have incomplete identification coverage. The Ollama test exercised one setting, while authenticated OpenAI use remains unverified.

1. Expand control and command mappings using source-backed identifiers and guest tests, including privacy tests for custom password controls.
2. Test application Help handlers, menus, multiple displays, accessibility, themes and unsupported-window fallback under KVM UP, MP and TCG.
3. Assess a small source-level non-client change against installed serviced USER32, win32k and uxtheme interfaces. Preserve legacy fallback and demonstrate compatibility before replacing the companion.
4. Validate provider failures, cancellation, timeouts, cache invalidation and an authenticated OpenAI endpoint when credentials are available.

Evidence is in the QuoolAI worktree's docs/quoolai.md.

## MerlinAI and development infrastructure

The documented VM deployment health check covers a narrow pre-logon baseline. Rollbacks add overlays without automatic pruning. The host deployment agent has broad libvirt access and the isolated guest-to-relay link uses authenticated plain HTTP. A builder must reproduce an installed component before replacement. Some installed AI components on the target baseline did not reproduce from the then-current source.

1. Add post-logon application, service and network health gates. Exercise Build, Review, Apply and Roll Back on a disposable clone of the target VM.
2. Reconcile source revisions, compiler inputs and installed PE hashes. Export a reviewed, reproducible repair baseline.
3. Narrow the host deployment interface and authenticate update artifacts independently of transport integrity. Protect guest-to-relay traffic where feasible.
4. Add an overlay inventory and retention policy aware of backing chains, active VMs and rollback points. Archive verified failures and preserve accepted images.

Evidence includes the [MerlinAI milestone](merlinai-milestone9.md), [whole-OS builder](merlinai-whole-os.md) and [development workflow](development-with-merlinai.md).

## Cross-project code quality and release evidence

A combined release needs pinned toolchain inputs, component hashes, dependencies and an incremental upgrade test from the actual target baseline. Add automated checks for normal logon, assistant startup, MerlinAI access, Supermium launch, networking, Explorer, shutdown and rollback. Run the agreed compatibility matrix under UP KVM, MP KVM and TCG, keeping boot, GUI, model, security and application evidence distinct. Track storage used by overlays, toolchains and duplicate files, preserving referenced backing images and accepted milestones.
