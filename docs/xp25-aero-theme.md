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

## Phase 2: the XP25 Aero style (in progress)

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
