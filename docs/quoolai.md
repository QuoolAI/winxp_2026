# QuoolAI engineering preview

QuoolAI is a native NT 5.1 x86 help application. In the engineering image, open
**Start → Help and Support** to start it or view the offline topic index.
With the window you want to inspect active, click **?** or press **Ctrl+Alt+F1**, hover over a
control, then click. The blue outline shows the current target. Press **Esc**
to cancel. The tray icon reopens the help index. The process runs in the user's
interactive session. The engineering image starts QuoolAI at logon. The tray
menu offers Exit.

## XP25 Help architecture

Paths below are relative to the reference `Source/XPSP1/NT/`. That copy is
outside the sparse QuoolAI worktree and is used read-only.

| Area | Reference paths and behavior |
| --- | --- |
| USER32 | `windows/core/ntuser/client/client.c` has the client-side creation path and its call into Win32k. `client/dlgbegin.c` maps dialog styles to `WS_EX_CONTEXTHELP`. `client/clmsg.c` handles default `WM_HELP` propagation to the parent or owner. `client/help.c` handles `WinHelpW/A`, including control-to-topic maps and legacy popup commands. `client/msgbox.c` can call an application callback or forward Help to the owner. |
| Classic Win32k | `windows/core/ntuser/rtl/winmgr.c` returns `HTHELP` for the context button and allocates distinct hits for sizing and closing. `kernel/dwp.c` dispatches non-client mouse events, tracks the button via `kernel/caption.c` and issues `WM_SYSCOMMAND`. `kernel/syscmd.c` handles `SC_CONTEXTHELP` via `xxxHelpLoop` in `kernel/help.c`, which captures the mouse, displays the help cursor, consumes the selected click, and sends `WM_HELP` with `HELPINFO`. `kernel/createw.c` owns both creation and destruction. `kernel/minmax.c` accounts for button placement, and `kernel/winable2.c` describes caption buttons to accessibility clients. |
| F1 and menus | `windows/core/ntuser/kernel/input.c` posts `WM_KEYF1` on F1. `kernel/dwp.c` handles the default control path. `kernel/menu.c` supplies `HELPINFO_MENUITEM` and the command ID when F1 is used in an active menu. Application accelerators and native message handlers can override default behavior. |
| Luna and XP25 Aero | `shell/themes/uxtheme/nctheme.cpp` has separate frame metrics, `WM_NCPAINT`, `WM_NCHITTEST`, hit testing and button tracking. Both Classic and themed layout choose the min/max box group or the legacy help button. Adding `WS_EX_CONTEXTHELP` to an ordinary window cannot add a fourth button. A fourth button needs matching layout, paint, hit, tracking, accessibility and minimum-size changes in both implementations. |
| Common controls and dialogs | `shell/comctl32/v5/prsht.c` and `v6/prsht.c` use both `PSN_HELP` for property-sheet Help and `WM_HELP` for individual controls. The versions also have control-specific handling such as `listview.c` and `tbcust.c`. |
| Display Properties | `shell/cpls/desknt5/deskid.h` defines control IDs 1808 for resolution and 1807 for color quality. `shell/themes/themeui/settingspg.cpp` resolves those IDs via `sc_MultiMonitorHelpIds`, then invokes WinHelp for `WM_HELP` or `WM_CONTEXTMENU`. |
| Explorer and Shell32 | `shell/explorer/tray.cpp` calls `_ExecResourceCmd(IDS_HELP_CMD)`. `explorer.rc` defines string 732. The installed XP25 binary already used `XP25Help.exe` for that one command. `shell/shell32/defview.cpp` uses HTML Help for some Explorer views, and `browse.cpp` handles WinHelp in browse dialogs. |
| Help runtimes and MSAA | `admin/pchealth/helpctr` is Help and Support Center. `enduser/stuff/{hh,hhctrl,htmlhelp}` contains the HTML Help launcher and control. `windows/oleacc/oleacc/{window,titlebar}.cpp` handles accessibility for stock windows and caption controls. The supplied image has both `winhlp32.exe` and `hh.exe`, plus `hhctrl.ocx` and `oleacc.dll`. |

The read-only guest extraction is in `.work/quoolai-01/inventory/`.
Representative installed file hashes are USER32 `4cccacd3…`, win32k
`f698e04d…`, comctl32 `853c4a03…`, uxtheme `5d114d97…`, Shell32
`9181cedb…`, Explorer `e41a66db…` and ThemeUI `5cfbe4b7…`. See
`inventory/SHA256SUMS` and its command journal for exact values and NTFS paths.

## Integration boundaries

- The private image changes one English string in the audited XP25 Explorer
  resource. The package verifies every other resource, non-resource section and
  PE directory. Recovery is the frozen base or the saved original Explorer in
  `C:\xp25\quoolai-explorer-before.exe`. WinHelp and HTML Help remain available.
- An application can include `components/quoolai/integration.h` and call
  `QuoolAI_RequestHelp(root, NULL)` for its caption Help command or pass the
  window handle from a window-only `HELPINFO`. The function sends a bounded
  request containing window handles. Use the handler's ordinary Help path if it
  returns false. Applications can assign Win32 context IDs with
  `SetWindowContextHelpId`, and register local help text through
  `components/quoolai/developer.h`.
- An experimental source-level Display Settings handler is prepared separately
  by `build/quoolai_native_help.py`. It redirects only the two reviewed
  `WM_HELP` control IDs and preserves the original WinHelp path when the
  broker declines. The control and candidate both compiled with the prepared native
  build image. Both produced version 6.0.2800.1106. The installed, security-serviced
  module is 6.0.2900.6437. The build and offline readback are under
  `.work/quoolai-01/native-build-display-ready/`. The experimental binary is outside
  the packaged desktop image.
- The installed XP25 Aero stack uses SP3 uxtheme with an XP25 trust-key
  replacement. Its clients import ordinals 65 and 66, absent from the
  reference uxtheme export table. The SP3 ThemeUI also carries later security
  fixes. The engineering image uses a same-session caption companion for
  eligible stock frames. Its exclusions and theme tests are recorded below.
  [XP25 Aero](xp25-aero-theme.md)

## Context, privacy and provider settings

The selection session uses XP's non-injecting low-level mouse and keyboard
hooks only while armed. It limits selection to the active window. It checks
the input desktop, excludes full-client-screen windows and known system and
credential processes, and refuses windows with visible standard password
edits. Password controls drawn by third-party applications remain outside the verified coverage. The locator reads geometry, classes, Win32 control IDs and context
IDs without querying control text or values. English built-in mappings check
known process names and exact dialog captions. The built-in topic index also
includes topics that have no automatic window mapping. Custom-drawn controls,
individual toolbar or menu commands, MSAA sub-elements, and undocumented
application settings have incomplete coverage.

Settings stores the endpoint and model in the user's
`%APPDATA%\QuoolAI\settings.ini`. Credentials are stored in the user's
Credential Manager, scoped to the configured HTTPS URL. The default model
and endpoint are `gpt-4.1-mini` and
`https://api.openai.com/v1/chat/completions`. AI stays off until enabled.
For Ollama choose a reachable `/v1/chat/completions` URL and installed model.
Plain HTTP sends no key. The current HTTPS build uses a pinned Mbed TLS
library and public CA bundle. The recorded requests cover a loopback
protocol fixture and a separate certificate-validated local model.
[OpenAI GPT-4.1 mini](https://developers.openai.com/api/docs/models/gpt-4.1-mini) ·
[Ollama OpenAI compatibility](https://docs.ollama.com/api/openai-compatibility)

Requests contain only a fixed control category and, where available, the
built-in topic and reference text. They omit window names, process names,
control values and private content. A worker performs bounded HTTP requests.
Closing, switching context or cancelling drops its result. A 16-entry
session cache keys results by app name, available Windows-file version,
window and control classes, control ID, Help ID, Windows build, topic and
view. Changes to provider settings clear the cache. Built-in, cached and
fresh answers are presented with different source labels. The current persistent cache
also checks the XP25 image revision, file identity and selected subitem.

## Reproduction

All outputs below stay under the QuoolAI worktree's private `.work/`.
The i686 compiler was extracted from the existing locally retained MinGW
packages. The guest imports only installed Windows libraries.

```sh
cc -std=c89 -Wall -Wextra -Werror tests/quool_context.c components/quoolai/context.c \
   -o .work/quoolai-01/quool_context
.work/quoolai-01/quool_context

python3 build/quoolai_build.py --toolchain .work/toolchain/usr/bin \
   --guest-modules .work/quoolai-01/inventory --output .work/quoolai-01/build-new

python3 build/quoolai_image.py \
   --base ../winxp_2026/.work/pinball-20261126/runs/fixed-up-02/disk.qcow2 \
   --sha256 6269acf849d5fc8733febd490aa329ee8532943644afd58809ee2a85807b7df6 \
   --binary .work/quoolai-01/build-new/QuoolAI.exe --output .work/quoolai-01/image-new

# Use the probe that supports watch-display for the Pinball exclusion test.
mkdir .work/quoolai-01/media-new
cp .work/quoolai-01/build-new/quool_probe.exe \
   ../winxp_2026/.work/pinball-20261126/install-cd-02/cd/aero_probe.exe \
   .work/quoolai-01/media-new/
genisoimage -quiet -J -r -o .work/quoolai-01/test-new.iso .work/quoolai-01/media-new
python3 vm/quoolai_lab.py --image .work/quoolai-01/image-new/disk.qcow2 \
   --iso .work/quoolai-01/test-new.iso --output .work/quoolai-01/kvm-new
```

For a standalone preview, convert the staged overlay with `qemu-img convert -f qcow2 -O qcow2`, then verify it with `qemu-img check` and `qemu-img compare`. The local package used reflinks and committed layers only within a private copied chain. Its command log is in `.work/quoolai-01/engineering-preview/package.log`.

For MP, stage the reviewed matching kernel and HAL with `--mp-kernel` and
`--mp-hal`, then use `--cpus 2`. For software emulation use `--accel tcg`.
The lab uses isolated overlays and no NIC. Run `--protection-only` for the alternate desktop and full-screen Pinball checks. Boot logs, QMP journals,
screenshots, file check results and any failures are retained in the named
run directories. See the [compatibility matrix](COMPATIBILITY.md) for
observed results and current coverage.

The checked local standalone image is
`.work/quoolai-01/engineering-preview/XP25-QuoolAI-Preview.qcow2`.
Its SHA-256 is `a0ae2eefa982d649d070e1a949ceafa46eb932333c10b45cbc0d74462ef369e9`.
The guest sectors compare equal to the staged UP overlay
(`e3170e9d8b7aeb94e0f501d8163986a2452d56d8335f682bedfc5c54a6513791`).
The QuoolAI executable is
`3a59ff51cb02f439cbb8ded67a08dff9f5c3d26dad5c40b5ebe8a9d6ff3a4ebb`.
Boot an overlay of the frozen preview for experimentation.

## Measured scope

The observer found about 5 MiB working set at the help index and about
6 MiB after the first local HTTP request. The two-vCPU KVM run reported
45–47 pre-network and 55 post-network process handles. Its scripted
resolution selection took 2,733 ms including host input delays and serial
polling. These measurements cover the application and lab harness.
High-cycle leak testing, direct frame and window-creation benchmarks,
complete Winlogon lock/unlock exercises, live AI model latency, and the
wider application compatibility matrix remain open.

## Caption broker and native HTTPS, 2026-11-29

The resident session process draws a system-themed question mark on a separate non-activating window. Before placing it the broker verifies that the application's original frame reports the expected caption hits. Existing HTHELP uses its existing slot. Ordinary captions use space just left of the original controls. Move/size events suspend decorations. The broker checks foreground, overlap, executable identity, desktop and password controls. Full-client custom chrome, topmost, RTL and tool windows are excluded. There is a bounded table of 64 exposed eligible frames. Native F1 forwarding covers a limited list of installed stock applications and known property sheets. The optional adapter can handle WM_HELP inside participating applications.

`components/quoolai/developer.h` registers a local control description and troubleshooting text against the owning executable's file identity, last write time and Win32 help ID. The model request uses only built-in descriptions and role names. The disk write caching map checks the device property page's sibling identifiers before selecting its article.

The private NT 5.1 HTTPS build links Mbed TLS 3.6.8, uses CryptoAPI entropy, verifies the certificate and hostname and accepts HTTP responses with bounded explicit lengths or chunked encoding. The worker and cancellation code run outside the window manager. The OpenAI-compatible provider and model are configurable. The local model test used Qwen2.5 1.5B Instruct Q4_K_M with llama.cpp b7694. Authenticated OpenAI and an Ollama service remain untested.

```sh
/usr/bin/python3 build/quoolai_tls.py --help
python3 build/quoolai_build.py --toolchain .work/toolchain/usr/bin --guest-modules .work/quoolai-01/inventory --tls .work/https/port/mbedtls-3.6.8 --output .work/tls-rebuild
python3 vm/quoolai_lab.py --image .work/tls-up-09/disk.qcow2 --iso .work/tls-09.iso --output .work/repeat-up
cc -Wall -Wextra -Werror tests/quool_http.c components/quoolai/http_response.c components/xp25-agent/runtime/xp25_base.c -o .work/https/http-test
.work/https/http-test
```

The reproducible TLS inputs are the [Mbed TLS release](https://github.com/Mbed-TLS/mbedtls/releases/tag/mbedtls-3.6.8), archive SHA-256 `bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b`, and Mozilla CA bundle SHA-256 `427c064216761a1e72a8b30f0d954d08cb6e4435a82091fb865afd20c8497285`. Public-root candidate hashes are `aa9113b590c51ce76156809d7a5f77dfa68a430a0ff0e1bd5534ac48f40d56c4` (UP) and `c56d7bac086ce9a30638e5664ef79504df06156b891b40a4f6cce48827a74efb` (MP). Both contain QuoolAI.exe `9008b204de36bddbbc848f847a6025167c72d550a2793010aedeafdd3c79ac16`. Each image directory contains its base, guest-file readbacks and image check. The actual test article and screenshot are under `.work/https/test-cert-02/` and `.work/model-kvm-08/`.

## Settings, context resolution and persistent cache

In Settings enter comma-separated executable names to keep those programs' original caption Help and F1 behavior. Remove a name to enable QuoolAI again. Follow up opens an explicit text field and sends the question with the selected role and built-in reference. QuoolAI does not copy text from the selected application into that field. Follow-up replies stay out of persistent storage. Ordinary answers occupy at most sixteen slots in the current user's QuoolAI registry cache. Provider, model, local executable file identity, version where available, OS build, control, help ID, role, selected child, topic and display mode distinguish entries. Settings includes a cache-clear button.

For list, tab, toolbar, tree and similar controls, a short-lived copy of QuoolAI reads numeric MSAA roles and child IDs in the user's session. It never asks for a control's name, value or document contents. The broker polls the helper and closes it after a deadline. Native menus use USER menu geometry, help IDs and command IDs. The stock Notepad mapping for Open, Save and Word Wrap comes from `shell/osshell/accesory/notepad/notepad.h`. Common file-name and file-type mappings use the control associations in `shell/comdlg32/filenew.cpp`. Applications with custom controls or inaccessible providers fall back to a limited article.

The warm/cold frame probe starts its own Notepad, Calculator and Paint processes and checks original caption hits, maximize where the application supports it, minimize and restore. Launch and handle results are stored per theme. Appendix runs use `vm/quoolai_lab.py --frame-cases`. The image manifest for `.work/tls-up-12` records disk hash `8e4cd64a64adf8b830f994ce7f8df99bf1e62b77d536c3cf6243da8d93b345a6`.

## Current private images and measured results, 2026-11-30

QuoolAI.exe SHA-256 is `6ab4f91abcb04d95434f95c0df1b5eeeb84646322f87dc7f6d166648beac5db5`. The staged disks are `.work/public-up-14/disk.qcow2` (`41ad4aadf1918e1884b1acd51377c6282d0b4d6f66007a409690bffc119fb26b`) and `.work/public-mp-14/disk.qcow2` (`244e4f73a0beb6d0c83a0036574cc943395a9a926e85f1673e2d94c806a278bd`). Each image manifest names its pinned baseline and readback hashes. Disk cache entries incorporate the revision from the installed `C:\xp25\image-revision.txt`. An unreadable or malformed revision disables persistent writes for that selection.

```sh
python3 vm/quoolai_lab.py --image .work/public-up-14/disk.qcow2 --iso .work/probe-15.iso --output .work/repeat-final-up
python3 vm/quoolai_lab.py --image .work/public-mp-14/disk.qcow2 --iso .work/probe-15.iso --cpus 2 --output .work/repeat-final-mp
python3 vm/quoolai_lab.py --image .work/public-up-14/disk.qcow2 --iso .work/probe-15.iso --accel tcg --output .work/repeat-final-tcg
```

The selection measurement includes scripted mouse input, observer reporting and host scheduling. The resolution scenario took 11.89 s on UP KVM, 4.86 s on MP KVM and 5.46 s on TCG. The frame probe measured 100 windows per theme after 25 warm-up windows. The raw totals below are milliseconds in the single-vCPU guest. A paired broker-disabled benchmark would be needed to isolate the broker's added cost.

| Theme | Create | Non-client paint | Hit test | Process handles before and after |
| --- | ---: | ---: | ---: | --- |
| Luna | 78.49 | 178.91 | 2.63 | 34 → 34 |
| Classic | 26.05 | 182.73 | 0.93 | 29 → 29 |
| XP25 Aero | 37.15 | 174.00 | 1.18 | 34 → 34 |

These figures cover the probe process and caption operations in `.work/frames-up-13`. The retained earlier `frames-kvm-12` run compared cold and warmed handle counts. The later test measures both and uses the warmed count for repeated-window leak checks.

On UP KVM, `.work/lock-kvm-20` records selection armed in Notepad, Win+L, a visible MSGINA unlock dialog, cancellation on the default desktop and a second help shortcut while locked. After unlocking, F1 displayed the Notepad text-field article, followed by normal shutdown. This run exercised the interactive Winlogon lock path on this image. It does not establish behavior in all third-party credential UIs.

The `--controls` scenario in `.work/controls-up-24` exercised the system Open dialog in Notepad, the Open menu command, and a native list box. For a menu command, enter Help selection, open the menu with its keyboard access key, then click the highlighted command. The Open command showed its own local article and left the file picker closed. The native MSAA result identified the second list item and left selection unchanged. The screenshots and observer transcript are retained with the normal guest shutdown and image check.

```sh
python3 vm/quoolai_lab.py --lock-only --image .work/public-up-14/disk.qcow2 --iso .work/probe-19.iso --output .work/repeat-lock
python3 vm/quoolai_lab.py --controls --image .work/public-up-14/disk.qcow2 --iso .work/probe-23.iso --output .work/repeat-controls
```

## Standard list selection and simultaneous launches, 2026-11-30

Standard fixed-height, single-column ListBox controls now resolve the selected row using bounded numeric Win32 queries. The resolver verifies the client rectangle, top index, height and item count. A hit in empty space cannot become the last row. Other list implementations retain the existing accessibility helper. The property-sheet lookup reads a bounded number of wide characters from selected Windows dialog classes. A session-local mutex serializes simultaneous resident launches.

The public-root QuoolAI executable in both revision 29 installations is `bc4e84f84db135dd9baddc6743b4733a8c1a8ee7424f0e443315d20bde536a60`. UP overlay `public-up-29` is `6aea9273c218ab7c82cdeff71bfea44184c5cc3110e1f36f2cba2db68ea845ea`. MP overlay `public-mp-29` is `b61cc0a062f67517134e3395512bb9b94ad92c26454c3fd13d06f56a505c063c`. All paths are under this worktree's private `.work/`. The TCG run `controls-tcg-32` identified File name and Files of type in the common Open dialog, Open in Notepad's File menu, and the actual list row. Selecting the menu command kept the dialog closed. Selecting the list row preserved the selection. The guest powered down and the disk passed its structural check. The earlier TCG `controls-tcg-25` stopped at the list root.

The Luna UP benchmark `performance-up-29` measured 100 window creations, non-client paints and hit tests per pass. Times below are total milliseconds. The three passes each held 34 test-process handles before and after measurement. The harness stopped the broker and launched two resident processes together. It observed a single broker after relaunch.

| Broker | Creation | Non-client paint | Hit tests |
| --- | ---: | ---: | ---: |
| Enabled, first pass | 133.005 | 172.950 | 2.462 |
| Disabled | 28.964 | 251.617 | 6.740 |
| Enabled, second pass | 42.227 | 210.963 | 3.302 |

These consecutive samples include warm-up and host scheduling effects. The benchmark reached its native PASS marker, then timed out during Start-menu shutdown. The failure log and the timing samples are retained separately. The guest harness now tries the ACPI power button and requires the recorded guest-shutdown event before accepting shutdown.

```sh
python3 vm/quoolai_lab.py --controls --accel tcg --image .work/public-up-29/disk.qcow2 --iso .work/probe-32.iso --output .work/repeat-standard-list-tcg
```

The normal desktop scenario on revision 29 also passed in the software-emulated guest `normal-tcg-31`, including the extra caption button, the existing button, F1, cancellation, offline lookup, generation and cache, registered control article, credential exclusion and clean shutdown. Under KVM UP, `browser-up-33` launched the installed Supermium through its standard XP25Browser restricted-token launcher in a NIC-free guest. Ctrl+Alt+F1 selected a browser region and opened the generic offline article. The observer saw no extra caption button on that custom frame. The browser page and address were excluded from the metadata.

## Installed Supermium, 2026-11-30

Revision 34 resolves a browser-drawn region in the installed Supermium window to its own offline article. The resolver checks the executable under Windows' Program Files location and the Chromium frame class. It sends only the built-in article and control type to an enabled provider. It reads neither the page text nor the address bar.

In `.work/browser-up-36`, the installed XP25Browser launcher opened Supermium under its normal restrictions. The observer verified a responsive window at the screen point. The user shortcut armed selection, the popup identified **Supermium browser window**, and the guest shut down normally. The custom frame offered keyboard coverage. Its extra caption button was unverified. An earlier retry in `browser-up-34` armed selection while the browser was starting but failed to acquire the outline. The revised test waits for a responsive target. The KVM guest had no NIC. The QuoolAI.exe SHA-256 is `776155e7791b18cbf87e60a5280a28a79f1f038fc3889a7dbf1dcc5555284346`.

```sh
python3 vm/quoolai_lab.py --browser --image .work/public-up-34/disk.qcow2 --iso .work/probe-36.iso --output .work/repeat-supermium
```

## Release regression, 2026-11-30

The same installed QuoolAI.exe, SHA-256 `776155e7791b18cbf87e60a5280a28a79f1f038fc3889a7dbf1dcc5555284346`, passed the normal guest scenario in all three configurations. The guest observer waited for Explorer's Start menu, confirmed the Classic and XP25 Aero theme values and kept the original application's normal input active after cancellation. The probe and private mock model served only the test. The released program used its normal context, caption and provider code paths.

| Guest | Run under `.work/` | Input QCOW2 SHA-256 | Time observed from selection through the offline popup |
| --- | --- | --- | ---: |
| KVM UP | accept-up-38 | `40f0a662748d5af25b9e097bfe55605948de6fa090ac7571b1d958cc8bb734c2` | 5,859 ms |
| KVM MP | accept-mp-38 | `2443f380a2b6089b80851dedb3046402e2606fd8adf6c9e70e3717d695790255` | 4,860 ms |
| TCG UP | accept-tcg-38 | same as KVM UP | 5,459 ms |

Each run recorded the stock question-mark path, the ordinary caption and second-click cancellation, Screen resolution offline, F1, a registered control, generated and cached answers, click suppression, the credential-window exclusion, both theme checks and guest shutdown. The selection intervals include host input injection and polling. Each directory contains the exact launch arguments, screenshots, checks, guest-origin shutdown event and a QCOW2 structural check. Earlier attempts in `release-up-35`, `release-mp-35`, `release-tcg-35` and `release-up-37` retained their original results. The paid OpenAI endpoint still requires an authenticated test. The Ollama regression appears below. Private TLS local inference is recorded separately in `model-kvm-08`.

```sh
python3 vm/quoolai_lab.py --image .work/public-up-34/disk.qcow2 --iso .work/probe-38.iso --output .work/repeat-quool-release-up
python3 vm/quoolai_lab.py --cpus 2 --image .work/public-mp-34/disk.qcow2 --iso .work/probe-38.iso --output .work/repeat-quool-release-mp
python3 vm/quoolai_lab.py --accel tcg --image .work/public-up-34/disk.qcow2 --iso .work/probe-38.iso --output .work/repeat-quool-release-tcg
```

## System Properties Advanced, 2026-12-02

System Properties Advanced displays three Settings buttons. QuoolAI checks the recognized system dialog and the three sibling resource IDs before assigning individual articles. The control IDs come from the Advanced page in `shell/cpls/system/sysdm.rc` and `resource.h` in the preserved reference tree. Selecting a button uses its numeric identity. The assistant does not read a user's profile list or crash dumps.

| Resource ID | Offline article |
| --- | --- |
| 110 | Performance Options |
| 210 | User Profiles |
| 150 | Startup and Recovery |

The UP KVM guest in `.work/sysdm-up-45` selected all three buttons on the installed property page. Each correct built-in article opened and the original Advanced page stayed open after each selection. The guest shut down normally and the test disk passed its structural check. `sysdm-up-43` retained a QMP timeout from the earlier attempt. Two cross-builds reproduced the released QuoolAI executable with SHA-256 `ef50e9e8b45626391dde8f9bfa1c7c6178f515df862416b8f3166914f73b466e`. The frozen staged image SHA-256 is `9347e7f6ad2b3eef49ac6b2f8bc7d0af96947642c5a994dcbbc568c9ee714104`.

```sh
cc -Wall -Wextra -Werror -o .work/https/sysdm-context-43 tests/quool_context.c components/quoolai/context.c
.work/https/sysdm-context-43
python3 vm/quoolai_lab.py --system-controls --image .work/sysdm-image-43/disk.qcow2 --iso .work/sysdm-probe-45.iso --output .work/repeat-system-controls
```

## Ollama in an isolated XP25 guest, 2026-12-02

The KVM UP run in `.work/ollama-up-48` selected Screen resolution, opened the built-in help and used Ask AI. QuoolAI sent the built-in setting reference and standard control type through the private TLS relay. Numeric control IDs stayed in the guest. Ollama returned a 125-word article. The native popup identified it as a fresh AI explanation. The guest shut down normally and the test disk passed structural validation. The screenshot, launch arguments and shutdown event are in the run directory.

The host used [Ollama v0.12.11](https://github.com/ollama/ollama/releases/tag/v0.12.11), Linux AMD64 archive SHA-256 `fb140ea4243706d0087b0108418ee5c6f74edcebf5f14e2f289b8e36bd303d0f`, and the project-retained [Qwen2.5 1.5B Instruct GGUF](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF), SHA-256 `6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e`. The imported GGUF needed an explicit Qwen chat template in this Ollama version. The initial template-free run `ollama-up-47` passed transport and returned an off-topic, 376-word response. The configured run used the [Modelfile template mechanism](https://docs.ollama.com/modelfile), with the template and logs in `.work/ollama-41/`.

The XP image SHA-256 is `a17d901396adf03472b3cccfa05671ef8c6f9775d04cb39b8193359c03f1f664`. It contains the revision 34 QuoolAI executable and adds the private test CA. The normal package uses the public-root bundle. The lab configures its local endpoint before starting QuoolAI and launches Display Properties through the installed control panel. The provider test covers one setting. The article described resolution in pixels and included an unverified detail about display behavior. The popup marks details as potentially inferred. The live authenticated OpenAI route remains unverified.

```sh
python3 vm/quoolai_lab.py --image .work/ollama-image-41/disk.qcow2 --iso .work/sysdm-probe-45.iso --output .work/repeat-ollama --model-port 19350
```

The command expects the private `tests/quool_model_tls.py` relay on TCP 19350, forwarding to the host's Ollama loopback endpoint. Attach the test CA only to a disposable image.

## Standalone combined disk check, 2026-12-02

The standalone combined disk also passed the UP KVM System Properties regression and shut down normally. The independent run is `.work/sysdm-package-up-49`. The parent is a private reflink copy of `../xp25-doctorai/.work/doctorai/standalone-up-46/disk.qcow2`, SHA-256 `f36eb86708d025750c7bd1d5bd489f423ec3b78753bf5083d60759d8d7dbe770`. It contains both assistants and has no backing disk. The preceding attempt reached the XP25 desktop and displayed offline help. Its keyboard-based harness did not reach the System Properties page. The retest launched the actual control panel from the disposable test guest's startup script.
