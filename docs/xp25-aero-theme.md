# XP25 Aero: a Vista-inspired visual style

Branch `xp25-aero`. This record covers the theme architecture (phase 1), the XP25 Aero style (phase 2) and
how it is built, signed, installed and tested. Aero Glass (phase 3) starts only after the base style passes
the compatibility tests. Nothing here changes Explorer, Winlogon or the NT 5.1 system, and `Source/` is only
read.

## Phase 1: how XP25 draws visual styles

All source references are to `Source/XPSP1/NT/shell/themes` unless stated otherwise.

* **`.msstyles`.** A visual style is a resource-only DLL. `packthem` builds it from a `themes.ini` (colour schemes,
  sizes, substitution tables, `[File.*]` mappings), one class-data `.ini` per scheme and size, and 32-bit bitmaps.
  It parses the `.ini` files with the same parser `uxtheme.dll` uses (`themeldr`), writes an `.rc`, and runs
  `rc.exe` and `link /noentry`. The parser premultiplies 32-bit alpha when it loads an image (`themeldr/parser.cpp`),
  so the bitmaps are plain BGRA.
* **Renderer (`uxtheme.dll`).** It draws themed parts for comctl32 v6 controls, Explorer and the shell, and paints
  window frames, captions and caption buttons through user32's theme hooks (`uxtheme/nctheme.cpp`).
  * Caption buttons all have the same width: `SM_CYSIZE` × the close button image's aspect ratio.
  * An inactive frame uses states 5–8 (`MAKE_BTNSTATE`).
  * A frame image with `Transparent`/`AlphaThreshold` also shapes the window region, which gives rounded corners.
  * Menus are not drawn by the theme on XP; only their colours and `FlatMenus` come from `[SysMetrics]`.
* **Themes service** (`shsvcs.dll`, `shell/services/themesrv`). It loads the active style into a shared section
  per session and turns the theme hooks on and off. It calls `uxtheme.dll` through private ordinals 20–33, 63 and
  66.
* **Display Properties** (`themeui.dll`, `desk.cpl`).
  * The Appearance tab lists the styles found as `Resources\Themes\<name>\<name>.msstyles` (`EnumThemes`, ordinal 8).
  * The Themes tab lists `Resources\Themes\*.theme`.
* **Explorer** (XP25's own build from this source). It themes the taskbar as `Taskbar` and `TaskBand`, the Start
  button as `Start::Button` (`explorer/tray.cpp`), and the tray as `TrayNotify` and `Clock`. The Start button is a
  button with the flag and the text "start". A round orb without text would need an Explorer change, which this
  phase does not make.

### Signatures: the decisive constraint

* **Verification.** `uxtheme.dll` loads a style only if it carries a signature that verifies with the one RSA key
  compiled into it (`themeldr/signing.cpp`, `s_keyPublic1`). Enumeration (Display Properties) and the service's
  `LoadTheme` both ask it first.
* **The format,** reproduced on the host and confirmed against Luna's own signature:
  * SHA-1 over the file from offset 0x130 to the start of the signature, then over the verifier's description
    string in UTF-16LE;
  * RSA PKCS#1 v1.5, 1024-bit, stored byte-reversed;
  * a 128-byte signature, then a 16-byte tail `{0x84692426, 128, file size}`.
* **The reference tree also contains the matching private key** (`packthem/localsign.h`). It is the production
  key: the SP3 `uxtheme.dll` in the image holds exactly `s_keyPublic1` (file offset 0x19d58). XP25 does not use
  it: signing with it would forge Microsoft's signature with a leaked secret.
* **A source-built `uxtheme.dll` is not an option either.**
  * The image runs the SP3 binary (6.0.2900.5512) next to the SP3 Themes service (6.0.2900.5853) and Display
    Properties (6.0.2900.6437).
  * Those import ordinals 65 (`SetSystemVisualStyle`: `themeui.dll`, `sethc.exe`, `accwiz.exe`) and 66
    (`shsvcs.dll`), which the reference source does not export. They also share the SP3 layout of the theme
    section.
  * Rebuilding the service and Display Properties from the SP1-era source would bring back fixed vulnerabilities
    (the 2013 `themeui` update is MS13-071).

  The importers were found by scanning image-04 (23 importers; the ordinal imports above).
* **Decision (user, 2026-11-24): an XP25 trust key.**
  * The installed SP3 `uxtheme.dll` and its `dllcache` copy get one data change: the 148-byte public key is
    replaced by XP25's, and the PE checksum is updated. Nothing else changes (`build/vstyle_sign.py patch-uxtheme`
    checks this).
  * XP25 signs the styles it trusts with the matching private key: Luna and XP25 Aero.
  * Luna's content is byte-identical. Only its 128 signature bytes change.
  * A style signed only by Microsoft no longer loads until XP25 signs it.
  * The private key stays on the host (`.work/aero-<date>/keys`, 0600); the public key is
    `components/aero/xp25-vstyle-public.blob`.

### What the existing engine can and cannot do

| Vista element | XP theme engine |
| --- | --- |
| Glossy dark/blue frames, caption gradient and sheen | Yes: frame images |
| Rounded top corners | Yes: window region from the caption image's alpha (hard edge, no anti-aliasing against the desktop) |
| Vista-like caption buttons, red close button | Yes; all buttons share one width |
| Blue hover and press states on buttons, check boxes, radio buttons, scroll bars, tabs | Yes: image states |
| Dark taskbar, task buttons, tray | Yes: `Taskbar`, `TaskBand`, `TrayNotify` parts |
| Start "orb" | Partly: an orb-ended button behind the existing flag and text |
| Menus | Colours only (no images); XP draws menus itself |
| Window drop shadows | No (menus and tooltips have XP's own shadow) |
| Translucent frames, blur, transparent taskbar | No: needs rendering support (phase 3) |
| Vista fonts | Segoe UI is not on XP and is not redistributable; XP25 Aero uses Tahoma |

## Phase 2: the XP25 Aero style (v0.3 desktop milestone; full-screen blocked)

### Pipeline

1. **Generate.** `components/aero/generate.py` draws every bitmap from code: gradients, glass sheen, rounded
   outlines, glyphs, wallpaper. It writes `themes.ini` (scheme "Aero (dark glass)", size Normal) and the class
   data `Aero\Aero.ini`. Every section with an image gets `BgType = ImageFile`: without it, window parts fall back
   to `BorderFill` and draw as white frames (run `visual-up-01`).
2. **Pack in the build VM.** `build/prepare_aero.py` → `build/native-aero-build.cmd`:
   * checks that the VM's `shell/themes/{inc,themeldr,packthem}` match the reference tree byte for byte;
   * builds `themeldr` and `packthem` from it;
   * packs the style unsigned (`packthem -d`) and parses it again (`packthem -p`: "No errors parsing theme
     file").
3. **Sign on the host.** `build/vstyle_sign.py sign` with the XP25 key.
4. **Package an engineering image.** `build/package_aero_image.py`:
   * image-04 (`378e9edd…8183`) plus the FltMgr update (the agent's rules);
   * offline, the trust-key patch of `uxtheme.dll` (system32 and dllcache: `2c4a2d5b…` → `5d114d97…`) and Luna
     re-signed (`dd8e86e5…` → `cac55bae…`, identical before the signature);
   * one boot with the install CD (`components/aero/install/aero-setup.cmd`), which copies the style, its
     `.theme` and the wallpaper in the guest and checks them with the probe.

   `--cd-only` builds just an install CD, for testing a new style on an existing image.
5. **Test.** `vm/aero_visual.py` boots a fresh overlay and logs XP25 on. It optionally installs from the CD,
   applies XP25 Aero with `aero_probe` (`SetSystemVisualStyle`), and takes a screenshot at each step:
   * desktop, Notepad, Control Panel, Start menu;
   * Display Properties (Themes and Appearance);
   * maximize, restore, minimize, desktop context menu, Explorer;
   * Luna, Windows Classic, XP25 Aero again.

   It then turns the guest off from the Start menu.

### Results so far

| Run | Result |
| --- | --- |
| `aero-pack-01` | **Failed**: `packthem` keeps quotes in `-o` and reads a trailing space before cmd's `>` as part of the directory; it exited 0 without a file |
| `aero-pack-02` (v0.1) | Packed, parsed without errors; signed `89486c40…` |
| `image-01` (`7166cc60…`) | Patched `uxtheme.dll` accepts the XP25-signed Luna and XP25 Aero (`CheckThemeSignature` 0); `EnumThemes` lists Luna and XP25 Aero. The script reported failure because its marker parser ignored `XP25_AERO_` lines; the guest's own log shows every copy at 0 (`checks-correction.json`) |
| `visual-up-01` (v0.1) | **Failed**: every theme switch returned 0, but captions and frames were white (no `BgType`), and the guest did not turn off (the scenario typed into Notepad, whose save prompt blocked the shutdown) |
| `aero-pack-03` | **Failed**: `DefaultPaneSize` is a RECT (`0, 0, width, height`) |
| `aero-pack-04` (v0.2) | Packed, parsed without errors; signed `48326879…` |
| `visual-up-02` (v0.2, KVM 1 vCPU) | **Pass**: installed from the CD; XP25 Aero, Luna, Classic and XP25 Aero again all return 0; the user's theme is `XP25Aero.msstyles\|Aero\|NormalSize`; normal turn-off. Dark glass captions with rounded corners and white text, Vista-style caption buttons, Display Properties lists "XP25 Aero" / "Aero (dark glass)" with a matching preview, dark Start menu with a dark places pane, dark taskbar |

Evidence: `.work/aero-20261124/` (`pack-media-*`, `style-*`, `image-01`, `cd-02`, `runs/visual-up-*`).

### Known gaps (v0.2)

* The Log Off and Turn Off icons are black squares. `StartPanel.LogoffButtons` is a strip of three 24×24 icons
  (Eject, Log Off, Turn Off; `explorer/desktop2/logoff.cpp`), not a button background.
* Toolbars draw black boxes beside Back and Forward (`Toolbar.SplitButtonDropdown` is not defined).
* Explorer's task pane still looks like Luna: it is drawn by a separate `shellstyle.dll` per scheme.
* Not yet themed: header, list view, tree view, spin, trackbar, status bar, explorer bars.
* The lab's hardware profile opens a Found New Hardware wizard (QEMU's VGA, PCI 1234:1111, has no XP driver).
  The scenario cancels it; under libvirt it does not appear.
* The lab screen is 640×480, so the Start menu reports that some items do not fit.


## Resumption: 2026-11-25 (host), 2026-11-26 UTC

The interrupted `aero-pack-05` had completed its native pack and parse before the subscription stop.
Recovered it read-only with `vm/read_guest.py`; the 60 generated input files exactly match its media
manifest (`.work/aero-resume-20261125/recovery-provenance.json`). This established provenance, not
runtime compatibility.

`visual-up-03` rejects that candidate with `XP25_AERO_APPLY=0x900700b7` and stays on Luna. The
reference loader explains the rejection: `CThemeLoader::AddIndex` synthesizes an absent class parent;
`AddIndexInternal` rejects a later explicit definition of the same parent with `ERROR_ALREADY_EXISTS`
(`shell/themes/uxtheme/loader.cpp`). `[Header.HeaderItem]` preceded `[Header]`. Reordered the two;
the host regression now checks explicit parents precede their children. `packthem -p` alone misses
this loader failure. This failed run was stopped, its disk frozen, and a failure screenshot and
`failure.json` retained. Its first timing/memory records describe **Luna**, not Aero.

The test harness now requires the selected theme and complete measurements, refuses two-vCPU tests
without an MP kernel and HAL, records input hashes and probe observations, and preserves failures.
A standard-user scenario creates `AeroTest` only in its disposable overlay, restarts, logs on with
that account and checks its actual token's Administrators membership before testing theme selection.
The optional application scenario inspects the supplied Paint, Solitaire and Pinball and records the
result of requesting Pinball's full-screen mode. A request or process start alone is not proof of a
working full-screen game. Removal first requires a successful return to Luna before deleting files.

All new evidence goes under `.work/aero-resume-20261125/`; visual runs retain the existing
`.work/aero-20261124/runs/` convention. The first new probe build failed because `/tmp` was on a full
root filesystem; the retained `probe-05/build.log` records this. Using a private `TMPDIR` under
`.work/` builds successfully; no system cleanup was performed. The first failure cleanup exposed
Python 3.10's lack of `hashlib.file_digest`; the harness now hashes in bounded chunks.

### Glass investigation

The native reference implementation (`windows/core/ntuser/kernel/sprite.c`,
`_SetLayeredWindowAttributes`, `_UpdateLayeredWindow`) supports whole-window opacity and explicitly
supplied per-pixel surfaces. Whole-window opacity also fades application clients and text. Supplying
per-pixel surfaces would require controlling those windows' complete rendering; a theme's frame images
do not provide that contract. The two layered-window paths also have incompatible redirection state.
Neither API implements a compositor's live backdrop blur. An external overlay would additionally need
verified z-order, clipping, movement, activation, full-screen and desktop-switch handling.

Consequently the base style retains opaque frame artwork and the existing native window behavior.
No global hooks, injection, secure-desktop changes, DWM claims, or unverified glass controls have been
added. Aero Glass remains a separate development phase, conditional on the full base compatibility
checks; ordinary frame imagery is not evidence of translucent composition.


### Full-screen failure retained

The corrected v0.3 style applies in `visual-up-04`. Its screenshots show the repaired Start-menu
icons, repaired toolbar dropdowns, Display Properties preview, Paint and Solitaire. Pinball starts
windowed, but requesting full screen with F4 yields a blue screen naming `win32k.sys`:
`STOP 0x000000D3 (0xBFA18CD4, 0x000000FF, 0x00000000, 0x80AB722B)`.
The guest subsequently emits a guest-reset shutdown event, not a normal shutdown. The harness
freezes the failed disk (`3dc9337547b30a1100652be1beaecd37565ea305f4764b988e967144b82ea6f2`),
last display and failure record. No timing or restoration pass is inferred from this run. A separate
Luna control is queued to determine whether this is specific to the new theme. The ordinary desktop
and removal sequence is independently being run in `visual-up-05` without Pinball.


### Desktop, restoration, removal and measurements

`visual-up-05` (KVM UP, 1 GiB, no NIC) completes the desktop scenario, Aero → Luna → Classic → Aero,
removal back to Luna, and a **guest-requested normal shutdown**. Every runtime/removal gate passes.
The original `result.json` is retained alongside `validated-result.json`: only four host comparisons
were corrected to recognize the recorded `%SystemRoot%` REG_EXPAND_SZ paths as `C:\WINDOWS`. No guest
record or disk was changed by that correction. `validation_correction` names the four checks and
hashes the original result and corrected validator; the regression covers expandable paths.

All timings below are mean microseconds per operation over 200 synchronous calls in the same session,
with the same open applications. Memory is system-wide commit/available physical KiB after each
switch. It is **not** an isolated allocation measurement or a sustained performance benchmark; the
host is memory-constrained and running unrelated VMs. One short sample does not establish a ranking.

| Style | Frame repaint µs | Resize µs | System commit KiB | Available physical KiB |
| --- | ---: | ---: | ---: | ---: |
| Aero | 2229 | 8347 | 150176 | 737452 |
| Luna | 2200 | 8212 | 150384 | 736716 |
| Classic | 2068 | 5575 | 148452 | 738588 |

The screenshots confirm normal/maximum/minimum window states, context menus, Date/Time controls,
Explorer's tree pane, Display Properties' selection/preview, and the restored Luna and Classic styles.
The original Explorer shell task pane remains; not every possible control, DPI, orientation or window
state has been verified. The lab is 640×480 with unaccelerated standard VGA, including its known
hardware wizard and Start-menu size warning.

### Using the engineering payload

The signed v0.3 style is `.work/aero-resume-20261125/XP25Aero-v03.msstyles`; the current install CD is
`cd-06/aero-install.iso` there. SHA-256 values and executed commands are in `artifact-hashes-final.txt`,
`executed-commands.md`, the CD manifest and each run's `inputs.json`/`journal.jsonl`.

This CD requires the engineering image's XP25 visual-style trust key and re-signed Luna, as described
in phase 1; it is not a stock-XP trust-patch installer. In a disposable child of that frozen image:

1. Attach the install CD as D:. As an administrator run `D:\aero-setup.cmd`.
2. In Display Properties → Appearance choose **XP25 Aero**, **Aero (dark glass)**, **Normal** and Apply.
   The Themes tab also lists the provided `.theme` file, which includes the generated wallpaper.
3. Restore Luna (Windows XP style) or Windows Classic from Appearance without a restart.
4. To remove Aero, as an administrator run `D:\aero-remove.cmd` from the CD. It first requires a
   successful Luna selection, then removes the Aero style, `.theme` and wallpaper. It retains the
   XP25 trust key and re-signed Luna. The originals recorded by phase 1 are for an offline system
   rollback, not a live overwrite of loaded DLLs.

No files have been installed on the production XP25-Winlogon-Fix VM or sent to an external service.


### Luna control result

`pinball-luna-control-01` confirms Luna is active from the guest's ThemeManager record, launches
Pinball windowed, and requests full screen without ever installing or applying the v0.3 style. It
reproduces the **same** `win32k.sys` STOP 0xD3 and all four parameters above. The failure is therefore
not specific to Aero being active on this engineering baseline. This is not a stock-SP3 or different
display-driver comparison, and it does not establish the precise underlying defect. Full-screen game
compatibility remains **failed**, not waived. The control disk hash is
`75acd684b868712bf05c20de5584cf690d13a4b706a14397d6d4933e4a20f08d`; its experiment source, selected
Luna record, QMP journal, screenshots and `failure.json` are preserved with it.

The MP matrix uses the already-recorded FltMgr-repair job's source-built MP candidate
`2a1d755be7e37aec387887b324a8498895457188f3ec154d3d2f91c62e7cf77a` (verified against that job's
`collect.json`) and the matching HAL `69ca3e7109b94c3f1505d681ded1ebc04df448668a67069bc4e847f3116756e6`.
The earlier kx01 MP copy under `mp-inputs` was prepared but not used as the test kernel; the actual
replacement sources/hashes and readback checks are recorded in each run's inputs and offline journal.


### v0.3 artifact hashes

| Artifact | SHA-256 |
| --- | --- |
| Frozen input engineering disk (`image-01/setup/disk.qcow2`) | `7166cc604e78edbe4f30b8e2ce9b03085ce07ecdc623143e2bc0d85be2af91fb` |
| Corrected native pack media (`pack-media-06/native-aero.iso`) | `de57fe52bdf707b239fef9232c5c4da9cd1bbd0d9a9a5732b2fc4a864aa761b8` |
| Corrected native build disk (`aero-pack-06`) | `3df1a64024492ca40ff6eee63b76e408cf4c77514182289f9deed843f370e246` |
| Signed XP25 Aero v0.3 | `6ca7660c4e606f8cda08f54869548eb05e1d955b4624f51faa84c998b97b5717` |
| Final probe (`probe-07`, rebuilt byte-identically in `probe-08`) | `8960a9dd4d461d82ef378fcd087d3f0bd57e7f5ded5fd47f38f4ac89171dd75b` |
| Install CD (`cd-06/aero-install.iso`) | `a76977484b500acd2ab6d9a212e87fd28c3d7a86db98388ecc92cbb9808beb67` |

The guest probe is an i386 PE with OS/subsystem 5.1, no C runtime, and only `kernel32.dll`,
`user32.dll`, `advapi32.dll` imports; every named import is checked against the supplied XP SDK.
`probe-08/result.json` binds its final source hash and exact compiler command to the same executable
bytes used by the runs. The private signing key remains on the host and is not in the CD or commit.


### MP result

`visual-mp-01` passes all 16 smoke gates: installed payload, Aero selection and current-user record,
Notepad display, Aero/Luna/Classic measurements and restoration, final Aero selection, and the guest's
normal shutdown. Its QMP event is `SHUTDOWN` with `{"guest": true, "reason": "guest-shutdown"}`;
the disk is checked and frozen. This is the two-vCPU KVM configuration with the explicit MP inputs
above; the full Control Panel/Explorer/application/removal scenario was run under UP, not repeated
under MP. TCG and the standard-user scenario are still pending.


### Additional evidence limits

The successful removal was checked again offline in `removal-offline/result.json`: all three Aero
payload files are absent; Luna and `uxtheme.dll` retain their exact baseline hashes. The fallback-key
and re-signed Luna setup is therefore retained as intended. The negative restore-failure branch of
the removal script has not been induced in a guest.

Power is requested from the Start menu in these scenarios. The generic `xp_lab.py finish` helper's
`normal-shutdown.json` uses a legacy `shutdown.exe` trigger label; the actual trigger is visible in
the QMP input journal, and the accepted outcome is the separate guest-shutdown event. A guest reset,
blue screen, host `quit`, or a process disappearing never counts as a normal shutdown here.


### TCG result

`visual-tcg-01` passes all 16 smoke gates and normal shutdown with QEMU software CPU emulation
(`tcg,thread=single`, one vCPU). The unaccelerated display draws Aero and Notepad; current-user records
confirm Aero → Luna → Classic → Aero. Mean frame/resize µs are 5599/27511 (Aero), 5254/36468 (Luna),
and 1919/10211 (Classic), each over 200 operations. These are short observations under this emulated
configuration, with longer GUI settling delays; they do not predict hardware or game performance.
The standard-user result follows below.


### Standard-user result

After an administrator installs the payload, `visual-standard-01` creates a blank-password test
account only in that disposable overlay, performs a real guest restart, and logs on as `AeroTest`.
The probe reports `XP25_AERO_IDENTITY=standard|AeroTest` using `CheckTokenMembership` against the
Administrators SID. That session applies Aero with HRESULT 0, reads back its own current-user theme
record and renders Notepad with the theme; its timing probe also succeeds. Restoration to Luna and Classic, reapplying Aero, all 16 runtime gates, and a guest-requested normal
shutdown also pass. Theme selection is exercised through the native API;
Display Properties' UI was visually checked under the administrator session, not this account.


### Final resumption checkpoint

The v0.3 **opaque desktop** milestone is verified. `visual-up-05` passes 19 desktop/restoration/removal
checks; MP, TCG and the standard-user scenarios each pass 16 smoke checks, with the standard-user
identity checked separately. The offline removal check passes and 17 focused host tests pass
(`host-paths.log`). Source/ is unchanged. Native build logs, exact commands, original/corrected result
records, screenshots, input/output hashes and three failed guest disks remain local. Nothing was
pushed or installed on a production VM.

| Run | Scope | Terminal result |
| --- | --- | --- |
| `visual-up-03` | Interrupted candidate, Header child before parent | Rejected (`0x900700b7`); failure frozen; timings were Luna |
| `visual-up-04` | Corrected style; full desktop plus Paint, Solitaire, Pinball | Desktop/app screenshots; Pinball full-screen STOP 0xD3; failure frozen |
| `visual-up-05` | Corrected style; full desktop, measurements, switching and removal | 19 checks pass, normal shutdown; path-normalization correction preserved |
| `pinball-luna-control-01` | Same baseline/hardware, Luna active, no v0.3 install/apply | Identical full-screen STOP 0xD3; failure frozen |
| `visual-mp-01` | KVM, 2 vCPUs, matching source MP kernel/HAL | 16 smoke checks pass, normal shutdown |
| `visual-tcg-01` | TCG, 1 vCPU | 16 smoke checks pass, normal shutdown |
| `visual-standard-01` | KVM UP; actual `AeroTest` session after restart | Non-admin token confirmed; 16 smoke checks pass, normal shutdown |

`results-summary.json` under the resumption evidence root indexes every terminal record, raw metrics,
image/CD hashes, MP replacements, frozen output hashes and verdicts. `executed-commands.md` and
`commands.jsonl` record reproduction commands; the experiment driver and Luna control source are
retained there too. Fresh output/run names are required for reproduction.

**Still open:** the full-screen `win32k.sys` failure (also under Luna), sustained application/game
stability, other display drivers/resolutions/DPI and orientations, complete control coverage and the
Explorer shell task pane. Aero Glass, live blur, transparent frames/taskbar, compositor shadows and
transition effects are not implemented. The requested base compatibility gate therefore remains
qualified by the full-screen failure; no completed Aero Glass phase is claimed.


The final outer matrix tool-session poll reported exit 143; `matrix-driver-terminal.json` retains
that observation. It is not used as a test verdict. The individual subprocess finishes, four passing
runtime records, actual guest-shutdown events, frozen checkpoints and zero remaining experiment
QEMU processes were independently checked at completion.
