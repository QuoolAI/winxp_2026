# Pinball full-screen repair

2026-11-26 host / 2026-11-27 UTC. Pinball repair installed on `xp25-aero`; evidence root
`.work/pinball-20261126/`. The destination is the existing `XP25-Winlogon-Fix` virt-manager domain
(UUID `109cc56c-5c51-486a-a6c8-18f85317571a`), using a new child of its own preserved disk/data.
Other domain definitions are unchanged. The kernel, Win32 components and game were preserved.

## Original failure evidence

The previous Aero milestone retained `visual-up-04` and `pinball-luna-control-01`. Both show
`STOP 0xD3 (0xBFA18CD4, 0xFF, 0, 0x80AB722B)` on F4. The latter starts on Luna and never applies
Aero v0.3. Native driver/OS composition, not just the theme, therefore needs investigation.

No minidump was in `Windows/Minidump` before reboot. Recovered `PAGEDUMP` from the frozen guest's
pagefile, with `DumpType=4` (i386 triage), using the supplied `ntiodump.h` layout. Original pagefile
and extracted triage bytes are retained under `dump-inventory/`, with hashes and extraction logs.
The original module list identifies win32k at BF800000 and framebuf at BFA8C000. Installed win32k
hash matches the R-1 patched-02 binary (`f698e04d02f041f767a9a22bfb52c640ff0e1c3373bd616f18e180fc50dae4dd`);
framebuf matches native build-15 (`2054ab5d568bdb5cc3abf5f1b8e8259c41f6e6954776e88023a43f48b0ad998c`).

The captured stack includes display-settings changes, device/surface creation, framebuf's 8-bit
palette failure message/debug-break path, and the secondary kernel exception handler fault on
win32k's paged scope data. A raw stack scan is supporting evidence, not a fully unwound call stack.
Do not treat removal of the debug break or a zero build exit as a palette/gameplay fix.

## Diagnostic builds

`pinball-fb-diag-01` builds the supplied Microsoft framebuf source in the native build VM with a
palette-IOCTL status print. It compiles successfully, but that print enters the failing debug path;
its physical-memory capture does not provide a trustworthy formatted status. `pinball-fb-diag-02`
uses a bounded volatile in-memory record instead, retaining the original error handling. Its native
compilation also passes. The generic build runner lost shutdown input to the Found New Hardware
wizard; cancelling it and repeating shutdown yields a confirmed guest shutdown before extraction.
All diagnostics are temporary generated copies under `.work/`; Source/ is unchanged.

The Aero probe now has a read-only `display` command: current width/height/color depth plus the visible
Pinball window's rectangle/style/PID. It builds as an i386 PE 5.1 with only the existing XP DLL imports.
Its detached, bounded `watch-display` command records mode/window changes without opening a console
over the game. This distinguishes a real 8-bit full-screen mode and subsequent desktop restoration
from process presence alone.

## Palette failure and correction

The second framebuf diagnostic records palette IOCTL status **87**, mode index 8, 8 bpp, 256 palette
entries starting at zero (`runs/fb-diag-02/palette-trace.json`). A hardware breakpoint after the
original SP3 VGA miniport's BIOS palette call records successful VideoPortInt10 return, but BIOS
AX=0100 instead of 004F (`runs/vga-break-01/palette-bios.json`). The miniport's `NonVgaHardware` is
true and it consequently declines its existing direct DAC fallback.

An independent 512-byte real-mode firmware probe reproduces the BIOS response with QEMU standard
VGA: VBE info/mode-info/set-mode return 004F; controller capabilities are 0001, mode attributes 00BB,
and palette function 4F09 returns 0100 (`vbe-palette-serial.log`). This is firmware-call evidence,
not an OS boot test. The controller supports VGA registers (capability bit 02 clear), while the
selected mode has non-VGA timing/layout (mode attribute bit 20 set).

`InitializeModeTable` incorrectly derives `NonVgaHardware` from that per-mode timing bit. Its sole
consumer gates the DAC fallback in `VgaSetColorLookup`. The correction derives it from the
controller's `VBE_CAP_NOT_VGA` capability. It preserves the existing VBE-first operation and still
forbids direct DAC access on a controller advertising non-VGA hardware.

The source patch is `components/display/vga-palette-controller.patch`. `build/prepare_video.py`
checks the original source hash and prepares disposable native build media. Native control and
candidate miniports both build successfully (`pinball-vga-01`), followed by a guest-requested build
VM shutdown. Symbol comparison records 95 identical symbols, two relocation-only changes and two
different symbols (`InitializeModeTable` and the `ntoskrnl_NULL_THUNK_DATA` data bucket); no symbols
added or dropped. These source-built binaries are retained as build evidence, not installed in the
regression guests or the user's VM.

To retain the installed SP3 miniport's other fixes, `build/patch_vga_palette.py` applies the same
decision to that exact binary. It requires SHA-256
`b9cfdefcd66aa139f3dc2f967b184669532922563ad5a71769babdc4370d065e`; unknown versions are refused.
Only 16 bytes at file offset/RVA 36B2 and the PE checksum change. The output hash is
`08e425c71d11c1e8dba946398f50f231d07dc360e9b7f6b77971a0206ef38c71`.
No imports, sections, detours, framebuf, win32k or kernel changes are needed.

The bounded instruction substitution loads `InfoBlock` from the existing local and stores
`Capabilities & 2` in the existing BOOLEAN (its sole consumer tests zero/nonzero). To fit in place,
DEC/JNE consumes the existing 0/1 `LinearModeSupported` local instead of CMP/JE; its value is assigned
anew before the next iteration and is not subsequently read. The exact input hash binds those
stack/register/lifetime assumptions. The old and new machine-code blocks, including their actual
short branches, execute on the host across all 256 capability values × 256 mode attribute values ×
2 linear flags (131,072 cases). The test checks the corrected guard, equivalent linear/banked
branch, preserved nonvolatile registers and adjacent data. This host test is not guest execution.
Seven focused Pinball host tests and the existing 17 Aero tests pass.

## Runtime verification

`runs/fixed-up-01` records three full-screen/windowed cycles on each of Luna and Aero, gameplay
input/screenshots, native 640×480×8 full-screen and restoration to 32 bpp. It then fails to stop its
observer because UI input after game closure activates the pending hardware wizard/browser. Its
failure and forced disposable-guest termination are retained; it is **not** a normal-shutdown pass.
The harness now avoids a redundant Enter when the game has already closed.

`runs/fixed-up-02` passes all six cycles, gameplay, game closure, observer closure and actual
guest-requested shutdown. Its frozen disk hash is
`6269acf849d5fc8733febd490aa329ee8532943644afd58809ee2a85807b7df6`; `qemu-img check` passes.
Its offline `fixed-up-02-readback/files.json` confirms both active and cached miniports have the
patched hash. The outer command session later reported exit 143 despite the completed pass result;
the native observations, guest SHUTDOWN event, QMP shutdown state and frozen image are independently
retained and checked. `normal-shutdown.json` uses the helper's generic shutdown.exe trigger label;
the actual journaled input was Start → Turn Off, and the event explicitly says guest-shutdown.

`runs/fixed-mp-tcg-01` boots with the matching MP kernel/HAL, installs/verifies both themes and
starts the observer, then times out waiting for `XP25_AERO_CURRENT` before launching Pinball.
The theme-apply marker appears twice instead; final screen is an ordinary Luna desktop, not a
bugcheck. Its failed result/frozen disk are retained. This provides **no MP/TCG full-screen verdict**;
do not infer either support or a game failure from it. Registered VM runtime/reboot checks pass below.

## Registered virt-manager VM

The registered VM was shut down normally before staging (`virt-manager/shutdown-event-01.json`).
Its current top disk was preserved by a verified read-only reflink `before-clean-update.qcow2`,
SHA-256 `263149d330f7cb4ead91796c3e9a0974a30f1d7f053c6d86a8736edf62252934`, retaining its absolute
backing chain. `updated-01/disk.qcow2` is a new writable child. Exact-version offline checks and
readback cover active/cached vga.sys, active/cached SP3 uxtheme.dll with the existing XP25 public
key, and Luna re-signed with the existing XP25 key. Original file bytes and a full manifest are in
`updated-01/`; the private key is not on the CD or in the guest. Only the disk and temporary CD
devices were updated through libvirt, without redefining the domain or its credentials/network.
The original disk path and ready-to-use `rollback-disk.xml` are preserved.

`virt-manager/runtime-result.json` passes all 12 gates: three genuine full-screen/windowed cycles
per theme, 8 bpp plus game geometry, restoration to this VM's **800×600×32** desktop, both style
signatures, enumeration, installer copies, closed game/observer, actual shutdown, exact patched-file
readback and unchanged core/game files. Full-screen mode is **640×480×8**; the game's window API
rectangle covers the screen (801×601, retaining the old desktop extent). VNC screenshots independently
show the full game filling the 640×480 output. Luna gameplay reaches score 21,500; the disposable
UP run also records a running game/score. This is a short regression, not a sustained play test.

The original fast UI typing lost the initial drive letter in one install request; the resulting
file-not-found screen is retained. The command was entered slowly, visually checked, and repeated
successfully. The pending hardware wizard was cancelled with an ordinary VNC mouse click. The
first public-API cycle script's outer host session also ended with 143 after its second full-screen
entry; the guest remained running. Remaining cycles were completed in short, journaled public-API
steps. The native log independently contains all six transitions and complete restoration.

After the registered VM's first test shutdown (`shutdown-event-02.json`), its frozen `post-test.qcow2`
hash is `deb79d8733ca05370206a9cca22cb243cd7fd3a035300d4d453611c827c928d9`; image check passes.
`post-test-files/`, `post-test-extra/` and `unchanged-originals*` record the readback. The first
extraction used lowercase `pinball.exe` and an incorrect framebuf subdirectory; corrected extraction
uses the actual `PINBALL.EXE` and `system32/framebuf.dll`. Original failed-path logs are retained.

The kernel (`2942bd37…3c6cb3`), win32k (`f698e04d…ae4dd`), framebuf (`2054ab5d…ad998c`) and
Pinball executable (`2bbc8234…ac67bc`) are byte-identical before/after.

The next boot also passes an actual 640×480×8 full-screen entry, 800×600×32 restoration, game and
observer closure, normal shutdown (`shutdown-event-03.json`) and exact active/cached file readback
(`reboot-result.json`, `post-reboot-files/`). Its frozen disk hash is
`9ef842e8332f2000c56e99713c7cd00e98334085776288ef65ab234bd9a53d66`; image check passes.

**Separate theme limitation:** the post-reboot registry still reports Aero while new windows render
with Luna. Opening the installed `XP25 Aero.theme` directly produces the native missing-theme-file
error. Neither is a Pinball crash. Selecting XP25 Aero → Aero through Display Properties' Appearance
tab works and applies the generated wallpaper; the screenshots are retained. No automatic Aero
appearance persistence or standalone `.theme` loading claim is made. The miniport repair persists
independently of theme selection; both actual appearances were tested before reboot.

The test CD was removed from the domain configuration, the description updated, and the VM started
again. All configuration outside its two disk devices and description compares unchanged; all three
other domain definitions match their original SHA-256 (`domain-preservation.json`). Only QEMU standard
VGA on this NT 5.1 x86 composition is verified. Other firmware, physical GPUs/drivers, other games and
long sessions remain untested. No startup workaround or third-party guest runtime was added.

For rollback, shut down `XP25-Winlogon-Fix` normally, then restore its original disk device:

```sh
virsh -c qemu:///system update-device XP25-Winlogon-Fix \
  .work/pinball-20261126/virt-manager/rollback-disk.xml --config
virsh -c qemu:///system start XP25-Winlogon-Fix
```

The retained original top disk is in the sibling `xp25-winlogon-ui` project; the read-only clean
backup and all new disk layers are in this project's private evidence root. Do not delete or move
backing files while either disk chain is needed.

## Reproduction commands and inputs

All generated trees, native tooling, diagnostic code, binaries, media and disks stay under `.work/`.
No reference-source edits, Microsoft downloads, public uploads or pushes were performed.

```sh
python3 build/prepare_video.py --output .work/pinball-20261126/video-media-01
python3 vm/native_build_run.py --name pinball-vga-01 \
  --base .work/merlin-os-20261124/reference/builder-buildvm.qcow2 \
  --media .work/pinball-20261126/video-media-01/native-video.iso \
  --started XP25_VIDEO_STARTED --exit-marker XP25_VIDEO_BUILD_EXIT --timeout 900
python3 build/patch_vga_palette.py \
  --input .work/pinball-20261126/miniport-files/WINDOWS/system32/drivers/vga.sys \
  --output .work/pinball-20261126/sp3-patched-01
python3 -m unittest discover -s tests -p 'test_pinball.py' -v
TMPDIR="$PWD/.work/pinball-20261126/tmp" python3 -m unittest discover -s tests -p 'test_aero.py' -v
python3 vm/pinball_lab.py --output .work/pinball-20261126/runs/fixed-up-02 \
  --image .work/aero-20261124/image-01/setup/disk.qcow2 \
  --image-sha256 7166cc604e78edbe4f30b8e2ce9b03085ce07ecdc623143e2bc0d85be2af91fb \
  --iso .work/pinball-20261126/install-cd-02/aero-install.iso \
  --stage /WINDOWS/system32/drivers/vga.sys=.work/pinball-20261126/sp3-patched-01/vga.sys \
  --stage /WINDOWS/system32/dllcache/vga.sys=.work/pinball-20261126/sp3-patched-01/vga.sys \
  --cycles 3 --dwell 5
```

Use fresh output paths when repeating. Native build/media commands, complete module/memory records,
QMP journals, libvirt UI command journals, and all failed attempts remain in the private evidence root.

| Artifact | SHA-256 |
| --- | --- |
| Native build control VGA (not deployed) | `51c04fcce7aea9eacdf406c53d0cd4dd2ff40f44328d4dfd3fce80f84461cfd3` |
| Native source-patched VGA (not deployed) | `9b6c6855d9ebe77709cdf0f3a32fd5f54f943224631788826c901b7ee7a3c11a` |
| Native build input disk | `76d47c8d7c13c323fe85be0f0aefa6041a14100cfe07e48001f40dd3ac6188af` |
| Native VGA build ISO | `987d3b5d16995b7be90e3dc9bde9bd7c32a831ce40d2d0d100a88dc1e1dacfba` |
| Native VGA build result disk | `a4ae0a10a2c989d127497655bc29e7a5e0f22080332422d0449ddd0dfdf1a769` |
| Runtime install CD | `118fce3a8a147f7b5621ccf276d71c07f72cdc78c5001262d9ad1f9974a4c76f` |
| Runtime native observer/probe | `f913f6e6e537fd7fd4164eac1ba9e9a264237e528c18cd678e95bd8793a75f40` |
| Signed Aero v0.3 style | `6ca7660c4e606f8cda08f54869548eb05e1d955b4624f51faa84c998b97b5717` |

## Host incident and preservation

A read-only `virsh screenshot` request for the running target at 23:42:10Z disconnected its monitor;
libvirt then reported `shut off (crashed)`. No target disk or XML modification preceded that request.
The host root volume was full; the precise QEMU failure is unconfirmed (its root-owned log was not
readable without a sudo password). This is not a guest-requested shutdown. The target's current disk
was preserved immediately as `virt-manager/pre-update.qcow2` (read-only reflink, full backing chain
recorded), SHA-256 `aa822ca6440dd6bbf93fe5a9f87c1fba29e14e50b08f33e11a668a106cab5713`;
`qemu-img check` passes. Inactive definitions of all domains were saved before any changes.

Relocated three immutable, hash-verified pip HTTP cache entries (2,061,658,178 bytes total) from the
full root volume into `host-cache/`, retaining symlinks at every original location. The first symlink
attempt also hit the reserved-space threshold; after completing the other two moves, all links and
hashes were verified. Nothing was discarded; `host-cache/relocation.json` records original/new paths,
lengths and hashes. This restored about 745 MiB usable root space. The VM was restarted on its
unchanged original disk and Windows' logon screen verified using local VNC, avoiding QMP screendump
and root-volume temporary files. The VNC client keeps credentials out of logs; private XML is 0600.
No repair is installed in the target yet. Other domains were not stopped or redefined.
