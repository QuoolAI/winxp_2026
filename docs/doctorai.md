# DoctorAI engineering preview

DoctorAI is an independent NT 5.1 x86 monitor and analysis service. The preview
provides an XP Control Panel entry, evidence collection and transport, a
dedicated KVM analysis guest, incident review, and local reversible isolation
of staged artifacts. The dashboard reports sensor availability, analyst connectivity
and the state of any startup entry the user enrolled for reversible containment.

## XP25 monitoring and status

Open **DoctorAI Protection Status** in Control Panel or launch
`%SystemRoot%\System32\DoctorAI.exe`. The monitor runs under the current
interactive user's token and samples approximately every two seconds.
`Local Settings\Application Data\DoctorAI\latest.json` is replaced from a temporary file
approximately every ten seconds. It contains the latest rolling window of
up to 30 observations.

| Source | Evidence and boundaries |
| --- | --- |
| Toolhelp process snapshot | Counts observed PID appearances and disappearances. Short-lived or reused PIDs can be missed. Counters do not establish identity or authorization. |
| Current user's Run key | Registry notifications indicate activity on that key. Notifications may coalesce. An explicitly enrolled value can be contained and restored under the same user's token. |
| Protected system files | Count of changes in presence, size, or last-write timestamp for ntdll, USER32, win32k, and Winlogon. This is metadata, with no integrity verdict or writer attribution. |
| Security event log | When the caller can access it, reads bounded batches of future records and counts audit policy changes, service installation attempts, privileged operations, user-right assignment, and audit gaps. Coverage depends on audit policy and log access. |

DoctorAI uses the NT 5.1 Event Logging API and retains only designated
event categories. Event IDs 577 and 578 indicate recorded privileged
operations, and 601 indicates an installation attempt. Neither proves a
successful attack. [Microsoft event monitoring reference](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/appendix-l--events-to-monitor)

The existing XP25 Security Center replacement lives under `components/merlin/cpl`
and `components/merlin/app/install.c`. DoctorAI has its own native applet
and exposes its current heartbeat and protection status in the derived Health
and Updates applet. The original applet is backed up during image preparation.

## Evidence transport and analysis

A VM can use `DoctorAI.exe --serial-feed` to send the rolling observation
window to COM2. The agent starts a request at launch, after at least 15
seconds when it has pending evidence, and at least once per minute when
the serial worker is free. Attach COM2 to a host-owned
QEMU Unix serial socket underneath a mode-0700 directory. The host relay
validates each bounded JSON line and submits it to the configured analyst.
Keep the analyst on loopback HTTP or use authenticated HTTPS for a remote
instance. The XP executable uses Windows APIs only. The host relay and
analysis guest run independently of it.

The native payload contains sensor availability and enumerated signal counts.
It carries no executable content, registry data, application names, paths,
account names, command lines, or identifiers of individual subjects.
Evidence exported to `latest.json` can also be submitted manually.

`doctor.py` runs under the dedicated `doctorai` account in the server guest.
It uses Python's standard library, keeps an SQLite incident history keyed by
authenticated owner, and verifies bearer tokens against SHA-256 digests in
a private server file. Configure distinct high-entropy tokens for different
owners. The service validates certificates for outbound HTTPS requests and
accepts remote client traffic only with an explicitly configured TLS
certificate. The preview VM smoke run uses a NIC-free guest and loopback.

Set `DOCTORAI_MODEL_URL` to an OpenAI-compatible `/v1/chat/completions`
endpoint and `DOCTORAI_MODEL` to its model name. The default name is
`gpt-4.1-mini`. HTTPS can use `DOCTORAI_MODEL_KEY`. Anonymous HTTP model
connections are restricted to loopback. With no provider, an incident is
recorded as insufficient evidence. [OpenAI model reference](https://developers.openai.com/api/docs/models/gpt-4.1-mini)

The model supplies the proposed verdict and explanation. The service checks
that cited signals actually occurred. It presents a proposed malicious
verdict on aggregate observations as suspicious because those observations lack
actor attribution and evidence of authorization. An enrolled startup entry
has its own narrow corroboration and containment path. The registry and native
history provide the local outcome.
Administrative, modding, debugging, unsigned, and key-generation software
categories carry no classification weight.

The review client uses `DOCTORAI_CLIENT_TOKEN` from the process environment.

```
python3 components/doctorai/server/doctorctl.py --server https://doctor.example submit latest.json
python3 components/doctorai/server/doctorctl.py --server https://doctor.example review
python3 components/doctorai/server/doctorctl.py --server https://doctor.example feedback 123 expected_activity
```

Owner feedback is counted in future model requests for that owner. The
review client can add or remove an exception for the specific enrolled
entry associated with an incident. The relay uses the same
server and token settings and prints an incident receipt after each submission.
A tagged submission supports bounded retries and idempotent receipts. The guest
checks the correlation ID before acknowledging a containment outcome.

## Reversible local review

DoctorAI can move a user-staged artifact between
`Local Settings\Application Data\DoctorAI\Review\<id>.bin` and the matching `Quarantine`
location after local confirmation. Use `DoctorAI.exe --isolate <id>` or
`DoctorAI.exe --restore <id>` with a 32-character lowercase hexadecimal
case ID. The move is same-volume, rejects reparse artifacts, and refuses
to overwrite the destination. The native fixture verifies restore by reading
the original bytes back. This protects review artifacts separately from the
running program or its installation. Automatic containment covers the enrolled
startup entry. The offline recovery tool repairs selected components in a
fresh engineering overlay. General live process isolation and a MerlinAI repair
submission remain outside verified coverage.

## Reproduction

The worktree is `xp25-doctorai`. Source inspection uses the original
`winxp_2026/Source/` tree. All VM state, credentials, generated binaries,
and logs stay under the local `.work/doctorai/` directory.

```
python3 tests/test_doctorai.py -v
python3 build/doctorai_build.py \
  --toolchain ../xp25-quoolai/.work/toolchain/usr/bin \
  --inventory ../xp25-quoolai/.work/quoolai-01/inventory \
  --output .work/doctorai/build-new

python3 build/doctorai_image.py \
  --base ../winxp_2026/.work/pinball-20261126/runs/fixed-up-02/disk.qcow2 \
  --sha256 6269acf849d5fc8733febd490aa329ee8532943644afd58809ee2a85807b7df6 \
  --build .work/doctorai/build-new --output .work/doctorai/image-new

python3 vm/doctorai_lab.py --image .work/doctorai/image-new/disk.qcow2 \
  --output .work/doctorai/guest-new --relay
```

The XP image is a frozen overlay of the pinned engineering baseline. The
manifest records the guest readback hashes. Use the pinned MP kernel and
HAL for `--cpus 2`, or `--accel tcg` for software emulation. Experiments
on the preview image use child overlays.

Generate the server guest with `build/doctorai_server_media.py --base IMAGE
--sha256 SHA256 --output .work/doctorai/server-new --smoke-test` and boot it
with `vm/doctorai_server_lab.py .work/doctorai/server-new`. The local base
came from the retained Ubuntu server image used for earlier infrastructure
testing, SHA-256 `04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94`. The generated NoCloud seed stores private credentials. Smoke
seeds add lab-only identities and a deterministic loopback model fixture.
Use a fresh seed without `--smoke-test` when provisioning a separate analyst.

Live model accuracy, false-positive rate against real categories of software,
high-volume latency and performance, actual malware detection, attribution,
driver/DLL/injection/network/memory sensors, and self-healing remain to be
measured or implemented. Positive registry behavior in the lab uses a
scratch key. The review test uses an inert file created by the fixture.


## Local evidence

- `build-05/build.json` records the NT 5.1 import checks and SHA-256 hashes.
  The frozen UP overlay `image-up-05/disk.qcow2` is
  `b534b5d0a7eae03e901aa8888d03f2f5ae1b8dff764674f3b31522e73fd3549f`.
- `kvm-up-05`, `kvm-mp-05` and `tcg-up-05` passed the native fixture and
  applet checks and shut down normally. The scripted fixture observation took
  8.9 seconds in KVM and 12.2 seconds in TCG. These intervals include
  launching the test through the guest UI and polling COM1.
- `kvm-up-05/relay-review.json` shows an XP observation committed by the
  loopback analyst under the test owner. The scripted relay receipt took
  15.4 seconds, including guest input and launch delays. The lab used a
  one-shot sample, with the periodic mode's long-run behavior unmeasured.
- `server-01` verified bootstrap with the model disabled. `server-02` retained
  a failed bootstrap trace caused by incorrectly escaped line breaks in the
  fixture's environment file. The corrected `server-03` accepted the captured
  XP observation, invoked the loopback model fixture, recorded the guarded
  verdict, blocked cross-owner reads and feedback, and powered off.
  Its frozen disk SHA-256 is
  `5fe536f5db748058678f8c472b020d0cb5ffe032ca276cb6d2fe49c768325030`.

Evidence paths are beneath `.work/doctorai/`.

## Dedicated inference, native observations and startup protection

The analyst can boot a read-only local model ISO. The recorded test uses the [Qwen2.5 1.5B Instruct GGUF](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF) Q4_K_M file, SHA-256 `6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e`, and [llama.cpp b7694](https://github.com/ggml-org/llama.cpp/releases/tag/b7694). The server starts the runtime on its own loopback interface. Production-mode seeds can supply an analyst certificate and key. Private seed credentials and model media stay in the worktree's private build directory. Host commands and guest poweroff are recorded in the run directory. `server-live-02/verified.json` identifies the tested guest disk as `1d8ced679d8c67de4b20a59d4c1f520504e611e2ea6786562d2e915b4f7b7dfb`.

The resident XP monitor samples process creation/termination, Run changes, file metadata, supported security audit records, new established TCPv4 tuples, driver load address changes, and one process's module list and working set each interval. Polling can miss brief events. Endpoint addresses, memory contents, registry data and filenames do not go to the model. Aggregate module or memory activity cannot establish who injected code or prove a privilege escalation.

In DoctorAI Protection Status choose **Protect startup entry** to select a current-user startup value. Enrollment disables that value and journals its exact bytes. Seeing the same bytes reappear in consecutive observations creates an attributed policy case. The server accepts one reversible action when a malicious model verdict cites all three policy observations. The locally verified receipt is bound to the observation nonce and protected entry. The agent rechecks current state before changing it. User feedback and per-entry exceptions are owner-scoped. Use **Undo startup change** to restore the original. NT 5.1 registry calls cannot make a compare and delete atomic against an independent writer. No elevated repair or general process isolation is claimed.

The Health and Updates engineering applet queries a live resident agent and can still launch the original Merlin interface. The offline installer checks and archives the accepted applet before staging its derived replacement. The native UI and COM2 receipt path need guest observation on each target. The stock Security Center service and antivirus provider registration are unchanged.

```sh
python3 -m unittest discover -s tests -p test_doctorai.py
python3 build/doctorai_build.py --toolchain ../xp25-quoolai/.work/toolchain/usr/bin --inventory .work/doctorai/guest-dlls --output .work/doctorai/rebuild
python3 vm/doctorai_server_lab.py .work/doctorai/server-live-02 --verify-stopped
python3 vm/doctorai_pair_lab.py --help
```

Candidate overlays `center-up-05` and `center-mp-05` have SHA-256 `3f169451b211d937de408ceb5c93f89a88b4df1ddbbb641262126790d70ced97` and `a55aede7e1eee977b0b7efe29b26a656fbdca28a38cd0c546bf02b8b910dbcd7`. Both contain DoctorAI.exe `79f9910af505cd2d678fb80297c5769cf194c00f154b68afb4bad283df017b6e`. Restore uses the preserved baseline and local rollback. A population-level false-positive rate, broad self-healing and long-running performance are still unverified.

## Control verification and offline repair, 2026-11-30

The private UP package `.work/doctorai/center-up-06/disk.qcow2` has SHA-256 `5eb004277b70436b8ce7cf854d7f8758d71cb0af80dba3b805e57c98bebb3f0a`. The three CPU/accelerator variants exercised the native health panel. The UP containment test used the real monitor and dialogs, the agent's private COM2 link, the analysis service and a deterministic verdict fixture. Its incident history shows a recorded local containment. The original Notepad value returned after Undo. This test does not measure a model's judgement.

```sh
python3 tests/doctor_fixture_model.py --port 18379
# In another shell
python3 vm/doctorai_lab.py --image .work/doctorai/center-up-06/disk.qcow2 --output .work/doctorai/repeat-containment --relay --model-port 18379 --policy-probe .work/doctorai/center-06/doctor_policy_probe.exe
python3 tests/test_doctor_recovery.py --reference .work/doctorai/center-up-06/disk.qcow2 --output .work/doctorai/repeat-recovery
```

For an operator-authorized offline repair, `build/doctorai_recovery.py` requires a frozen reference with its build manifest, a frozen descendant and its expected SHA-256. It restores selected fixed components into a fresh child and verifies every readback. Choosing the previous disk reverses the repair. The repair report links old and restored hashes and can include an incident ID. The reference and damaged image remain available to investigate or compare later. A protected component's hash establishes a byte difference only.

The optional audit reader recognizes two additional observations. Event 560 must describe a Process object, with both the thread-creation and memory-write right identifiers in insertion string 15. Failed 577/578 operations are counted separately. No process-open or memory-write operation is performed by the test. Audit policy and log permissions determine visibility, and a rights request alone cannot prove injection. Source templates are `base/seaudit/msaudite/msaudite.mc` and `base/seaudit/msobjs/msobjs.mc` under the NT reference tree. [Microsoft's legacy event ID mapping](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/appendix-l--events-to-monitor)

## Paired KVM and native case history

The XP guest sends behavior counts over a private COM2 socket. The relay authenticates to the separate KVM analyst using TLS and an owner-specific credential. The analyst keeps a WAL-mode SQLite incident store. Retrying a submission with the same owner and nonce returns its existing receipt. Reusing the nonce for different evidence fails. Two owners can view and provide feedback on their own cases. The native incident window stores the latest 64 receipts or local enrollment and Undo actions under the current user. The analyst retains complete observations and verdicts.

In `.work/doctorai/paired-10/model-evaluation.json` the local Qwen model returned all seven verdicts in 4.88–20.78 seconds per observation. Six native guest workloads represented a license-key utility, game-mod editor, unsigned application, read-only administrative tool, debug output and a temporary registry operation. The analyst did not receive their category labels. All six received benign verdicts. A previously observed enrolled startup violation returned suspicious, below the threshold for containment. The seven-case result gives no population-level estimate of false positives or detection accuracy.

The native two-vCPU verdict-fixture run took 38.09 seconds from the harness's relay checkpoint to the receipt, review and rollback checks. The history dialog displayed four rows including both containment and Undo. The damage fixture restored DoctorAI.exe into a new child, verified the original damaged evidence, then booted the repair and observed its self-test in XP. Agent SHA-256 is `8518258963cde360db56de86487e6fc01d0b70dfad3aad8a138225e4f36c788e`. The staged UP and MP disks have SHA-256 `d47a5e6a12e6fa4f32f5d6900da4c426036a19ef5b01c9cb329779271d7cf1a2` and `b0e347c2e72589413432e96662b953a765f6821dece0b57f7bb94df80eda73a5`.

```sh
python3 build/doctorai_package.py --source .work/doctorai/combined-up-13/disk.qcow2 --output .work/doctorai/repeat-standalone
python3 tests/test_doctor_recovery.py --reference .work/doctorai/combined-up-13/disk.qcow2 --output .work/doctorai/repeat-recovery-13
python3 vm/doctorai_lab.py --image .work/doctorai/repeat-recovery-13/repair/disk.qcow2 --output .work/doctorai/repeat-recovered-boot
```

The standalone disk at `.work/doctorai/standalone-up-13/disk.qcow2` occupies 3,747,938,304 bytes and has SHA-256 `97867e80f3e073ab49a432db9302e225e72c9fac3af7b9f249dafc203cd9d48a`. Its 32 GiB of guest sectors compared equal to the installation overlay. The QCOW2 consistency check found no errors. The second build in `repro-pinned-13` reproduced all five PE files byte for byte in a different directory. The server seed contains owner credentials and is private.

The standalone XP disk booted and communicated with the dedicated KVM analyst in `paired-13` and `paired-14`. Both guests shut down in each run. In the latter run, startup-policy cases sent the model only observations about the enrolled entry. The server retained the surrounding machine activity as incident evidence. All six benign cases again received benign verdicts. The small local model also classified the confirmed startup-policy replay as benign. The earlier broad input gave suspicious for the same replay. Neither verdict authorized containment. This model has missed the positive case on every recorded live run. Host and guest verdict-fixture runs independently verify the containment implementation.

The provider can assess only signals available to the agent. An application's category, a changing process count and an aggregate network event cannot identify which executable wrote a startup entry. The COM2 transport binds one configured analyst owner to a VM serial socket. Server tests verify separate owners with distinct credentials. A shared Windows login or serial channel does not provide separate authenticated Windows-user identities.

The native sensor benchmark warms up eight captures and measures 64 more using the production collection code. There is a 20 ms pause between captures. The guest's high-resolution counter measures time spent inside the capture. Process CPU time uses the guest scheduler's lower-resolution accounting. Each test process held 36 handles before and after, with the same working set at both observations.

| Guest and evidence under `.work/doctorai/` | Median capture | 95th percentile | Maximum | Warmed working set |
| --- | ---: | ---: | ---: | ---: |
| KVM UP, `perf-up-14` | 0.77 ms | 5.47 ms | 10.19 ms | 2,801,664 bytes |
| KVM MP, `perf-mp-14` | 2.02 ms | 2.91 ms | 3.18 ms | 2,830,336 bytes |
| TCG UP, `perf-tcg-14` | 12.96 ms | 28.91 ms | 54.09 ms | 2,801,664 bytes |

The scheduler reported 0 ms of process CPU time in both short KVM runs and 421 ms in TCG. The measurements cover capture routines in an instrumented process. They exclude model latency and do not establish zero overhead or long-run memory behavior.

```sh
python3 vm/doctorai_lab.py --image .work/doctorai/combined-mp-13/disk.qcow2 --cpus 2 --corpus-probe .work/doctorai/profiler-14/doctor_corpus.exe --performance --output .work/doctorai/repeat-performance-mp
```

Offline repair preserves changed component bytes in a private, non-executable evidence file before restoring the selected component. Each input read has a 16 MiB limit. The repair manifest records the original, known-good and restored hashes. The recovery fixture verified the prior bytes in both the evidence directory and the damaged disk, including a standalone reference in `standalone-recovery-14` and a layered reference in `bounded-recovery-15`.

## Incident-linked offline repair, 2026-11-30

An operator can attach a verified offline recovery report to the originating protected-file incident. The analyst stores the affected component names and the input, repaired and read-back SHA-256 digests. The local command removes host paths and file contents before submission. The analyst checks ownership, supporting incident evidence and component names. Replaying the same report is idempotent. The receipt records the operator's offline verification. A live sensor or independent attestation would be needed to establish ongoing system health.

```sh
python3 components/doctorai/server/doctorctl.py --server "$DOCTORAI_SERVER" record-recovery repair/recovery.json
python3 components/doctorai/server/doctorctl.py --server "$DOCTORAI_SERVER" recoveries "$INCIDENT"
```

Private run `.work/doctorai/recovery-pair-29` booted XP from the standalone combined installation and booted the dedicated KVM analyst with its local model. The native agent received a model assessment. The XP guest and analyst both powered down normally. A separate, unbooted child replaced USER32.dll with inert fixture bytes. The offline repair preserved those bytes for evidence and restored the known-good USER32 digest `4cccacd3aeefccdf691548cb83977cf1c5ec4e1a866b5617ca5871884ebcd9b4`. The same value appeared in the owner-scoped receipt after independent readback. The original damaged child remained available for rollback.

Standalone disk `.work/doctorai/standalone-up-29/disk.qcow2` has SHA-256 `accd6d76d88390cf321df490c48d0c9e7f7f3da72a7d7e7a71d0292a6006cf84`. Its adjacent manifest records the complete build commands. `qemu-img compare` verified all sectors against the staged image. The output passed `qemu-img check` and has no backing image. On a reflink-capable filesystem, `build/doctorai_package.py --reflink` assembles frozen layers on private copies. The default compressed conversion is also available.

The earlier `paired-26` attempt received one baseline receipt with no positive observations and timed out waiting for a live model result. The later two-VM pass is recorded independently. The latest seven-case accuracy run remains `paired-14`, in which the small local model missed the startup-policy positive.

## Per-user program preferences

Open **DoctorAI Protection Status**, then **Trusted programs**. Add selects a local executable through the Windows file dialog. Remove revokes the selected entry even if the file has since disappeared. A preference records the path, volume, file index, size and last-write time under the current user's DoctorAI registry key. A file change invalidates the match. Up to 32 entries may be enrolled.

When a process first appears, the monitor checks its account and compares the local executable identity with the user's selection. For each snapshot it inspects at most 16 new processes for trust. The analyst receives only the number of matching launches alongside the total process-start count. Unavailable process metadata and launches above the budget do not add to the preference count. A trusted launch is advisory context. The server excludes it from the evidence used to decide an enrolled startup violation. Aggregate process counts cannot establish which program wrote a file or registry value.

In `.work/doctorai/trust-up-32`, the NT 5.1 guest exercised enrollment, same-account executable recognition, rejection of a changed identity, revocation and six benign workloads. The agent and Security Center opened, and the guest shut down normally. Across 64 native captures the guest recorded 5.54 ms at the 95th percentile, 36 handles before and after, and a warmed working set of 2,834,432 bytes at both measurements. The installed DoctorAI.exe hash is `915a81a35135623a5572d9d3d95b67645ed54cd8ae8acc0b4440e959b3152715`. Separate cross-builds reproduced the installed executable and both Control Panel applets byte for byte.

The native file-dialog exercise in `trust-mp-35` opened Trusted programs, selected the test executable in the Windows Open dialog, found the new row, verified recognition of the running program and removed the row. The guest emitted `DOCTORAI_TRUST_UI=PASS`. The test harness missed a separate serial marker from the earlier self-test, so this run alone does not establish a complete matrix pass.

The model evaluation reports its controlled positive detection rate, raw malicious classifications among the six benign cases, and whether the expected containment plans were produced. The two-VM transport receipt and the fixture qualification appear as separate fields in the paired run. For `paired-14`, all seven requests received model responses. Zero of six benign cases received a malicious verdict. Zero of one replayed policy violations received a confirmed detection or containment plan. The fixture qualification failed.

## Release transport and rollback, 2026-12-02

The agent uses elapsed time to schedule observations. It tracks newly observed evidence while a request is in flight and retries after a missing receipt. Exports capture the bounded rolling window approximately every ten seconds. The pending flag does not make the window a durable event queue. Long outages can outlast the window.

The relay correlates a containment outcome with the action receipt's nonce and incident ID. A missing outcome leaves that incident unresolved and the relay continues reading the serial connection. Both transport retries and late-outcome handling have host regression coverage. Nine host tests passed.

The standalone combined UP disk in `.work/doctorai/standalone-up-39/disk.qcow2` has SHA-256 `1779c5f462623aae34646a4f710c55b9546776c0f7d2f4758b10040c1b30db06`. The staged installation upgrades an existing frozen engineering parent and checks the saved original Health and Updates applet. The standalone output is sector-equivalent to the staged image, has no backing file and passed `qemu-img check`. The installed DoctorAI.exe SHA-256 is `48919d92ca67ec36c2bcb02b467eff449ec4dfec39a02df42ec23445af39dfd6`. The combined image also retains QuoolAI from `public-up-34`.

| Run under `.work/doctorai/` | Guest result |
| --- | --- |
| policy-pair-41 | Standalone XP KVM UP boot, six controlled workloads and live model receipt from a separate TLS analyst KVM guest. Both guests shut down normally. The model qualification failed. |
| confirm-mp-40 | KVM MP and deterministic model fixture. The native agent enforced one enrolled policy, the server recorded the correlated outcome, and the user restored the exact registry value through Undo. Native incident history and guest shutdown passed. |
| cadence-tcg-40 | TCG UP with the same agent build. Six controlled workloads, native file-picker enrollment and revocation, sensor benchmark, model-unavailable receipt and guest shutdown passed. |
| trust-mp-38 and trust-tcg-36 | Native program preference file-picker and list removal passed on the previous release in MP KVM and TCG. |
| cadence-contain-mp-39 | The native agent observed containment and exact Undo. The previous relay timed out before it recorded its outcome. |
| paired-release-34 | The initial serial baseline reached the analyst. Subsequent process activity remained visible in the local observation window, but the analyst never received it. |

The newer policy prompt gives the model the order of the owner's action, reappearance and confirmation. The writer's identity and the executable's intent remain unknown. The live Qwen2.5 1.5B run `policy-pair-41` answered seven cases. All six benign workloads received benign verdicts. The live model gave the simulated startup-policy violation a suspicious verdict, so it produced no automatic containment. The fixture measures simple telemetry, with one positive and six benign cases. It is insufficient for antivirus-replacement qualification or a population false-positive estimate.

```sh
python3 -m unittest discover -s tests -p test_doctorai.py
python3 vm/doctorai_lab.py --cpus 2 --image .work/doctorai/cadence-mp-39/disk.qcow2 --output .work/doctorai/repeat-confirm-mp --relay --model-port 19345 --policy-probe .work/doctorai/cadence-39/doctor_policy_probe.exe
python3 vm/doctorai_lab.py --accel tcg --image .work/doctorai/cadence-up-39/disk.qcow2 --output .work/doctorai/repeat-cadence-tcg --relay --corpus-probe .work/doctorai/cadence-39/doctor_corpus.exe --trust --performance
```

Start `tests/doctor_fixture_model.py --port 19345` separately for the MP containment test. Launch arguments for the paired analyst VM and XP guest are in `policy-pair-41/command.json` and `policy-pair-41/xp/inputs.json`. The private analyst media manifest identifies the base, seed and model ISO. Keep the seed and owner credentials local.

## Larger local model comparison, 2026-12-02

A host-only comparison used the retained XP guest observations from `policy-pair-41` and the same enrolled-entry replay captured during `confirm-mp-40`. The [Qwen3-4B-Instruct-2507 Q4_K_M quantization](https://huggingface.co/unsloth/Qwen3-4B-Instruct-2507-GGUF) was pinned at revision `a06e946bb6b655725eafa393f4a9745d460374c9`, SHA-256 `3605803b982cb64aead44f6c1b2ae36e3acdb41d8e46c8a94c6533bc4c67e597`. The source manifest, upstream license, command, runner logs, and result are in `.work/doctorai/qwen3-4b-42/`. The cold run exceeded its startup deadline. The retry used llama.cpp b7694 with `-c 2048 -t 3 -np 1 --temp 0 --seed 42 --no-repack` and the released service's model client and deadlines.

The positive case reached the 30-second deadline and received no valid model response. The six benign cases received insufficient-evidence verdicts in 16.49–25.08 seconds. No request received a malicious verdict or an action. This candidate failed qualification and the dedicated analyst continues to use the recorded 1.5B test configuration. The case describes a policy reversal and its repeated observation. The evidence available to the model does not identify the program or person that restored the entry.

## Combined standalone image with System Properties help, 2026-12-02

`.work/doctorai/standalone-up-46/disk.qcow2` contains the DoctorAI agent from the verified transport and rollback matrix and the QuoolAI build with the three new System Properties articles. Its SHA-256 is `f36eb86708d025750c7bd1d5bd489f423ec3b78753bf5083d60759d8d7dbe770`. The 32 GiB virtual disk has no backing file. The package records its layer assembly commands and original checksums in `image.json`. The sector comparison against the staged installation and the QCOW2 structural check both passed.

```sh
python3 build/doctorai_image.py --base ../xp25-quoolai/.work/sysdm-image-43/disk.qcow2 --sha256 9347e7f6ad2b3eef49ac6b2f8bc7d0af96947642c5a994dcbbc568c9ee714104 --build .work/doctorai/cadence-39 --output .work/doctorai/rebuild-combined-up
python3 build/doctorai_package.py --source .work/doctorai/rebuild-combined-up/disk.qcow2 --output .work/doctorai/rebuild-standalone-up --reflink
```

The UP KVM run `../xp25-quoolai/.work/sysdm-package-up-49` booted this standalone disk, verified the three QuoolAI articles and shut down normally. Offline readback from the frozen run disk verified both installed executable digests. It also recovered a 71-second DoctorAI observation with the process, startup registry, protected-file, security-log, TCP and driver sensors available. The module and memory sensors reported partial coverage. The readback summary and exact commands are in the run's `installed-readback/` directory.
