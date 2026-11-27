# XP25 Aero Themes-tab loading repair

2026-11-26 host / 2026-11-27 UTC. Evidence: `.work/theme-file-20261127/`.
Installed live in `XP25-Winlogon-Fix`, UUID `109cc56c-5c51-486a-a6c8-18f85317571a`.

## Cause and change

The generated `XP25 Aero.theme` omitted all standard desktop icon entries. XP's native
`CThemePage::_OnSetIcons` (`shell/themes/themeui/themepg.cpp`) calls `ITheme::GetIcon`
for five values and returns the final call's HRESULT. The final value is the empty
Recycle Bin icon. An absent value returns `ERROR_FILE_NOT_FOUND` through
`CThemeFile::_getThemeSetting` and `GetIcon` (`themefile.cpp`); the Themes tab aborts
before setting the visual style and displays the generic missing-theme-file dialog.

`components/aero/generate.py` now emits the four standard CLSID sections and their
five values, matching Luna's existing explorer.exe, mydocs.dll and shell32.dll icon
references. All other theme settings are unchanged. No native DLL, kernel, driver,
style signature or bitmap change is required. Source/ is unchanged.

The new host regression reads the actual native consumer's five-icon list and checks
every generated value against Luna's default references. All 18 focused Aero tests pass.

## Native verification

Disposable NIC-free KVM guest: `pc-i440fx-8.2`, qemu32, one vCPU, 1 GiB, standard VGA,
NT 5.1 x86 XP25. Frozen input is the previously verified Pinball-repaired VM copy,
SHA-256 `9ef842e8332f2000c56e99713c7cd00e98334085776288ef65ab234bd9a53d66`.

* The unchanged old file, opened as `D:\control.theme`, produces the exact native
  missing-file error (`lab/control-missing-file.png`). Its style/wallpaper paths still
  refer to the same installed, valid files as the corrected file.
* Corrected file: direct `.theme` opening succeeds (`lab/direct-corrected-load.png`).
* The real Display Properties **Themes** tab applies Windows XP, then XP25 Aero;
  Windows Classic, then XP25 Aero. Selected names, preview, caption/taskbar rendering
  and desktop wallpaper are recorded. These checks use the native CPL, not a private
  visual-style API bypass (`windows-xp-applied`, `classic-applied`, `returned-aero-01/02`).
* The repair script is tested on the old installed file: exact input comparison,
  original-file backup, copy and byte comparison succeed (`lab/repair-result.png`).
* Guest-requested shutdown, image check and offline readback pass. Frozen result disk:
  `1526284356553e2bc0222c430d2a7df05fd8b85f8c56a1d05fa042d774f5ed93`.
  Readback confirms the corrected file, original backup, unchanged signed style and
  unchanged Pinball-patched VGA driver (`lab-readback/files.json`).

Initial UI captures named `original-error`/`old-control-error` show a Run box or
Explorer, so they are not failure verdicts. The subsequent actual error dialog and
successful native CPL selections are the comparison evidence. QMP inputs and commands
are retained in `lab/journal.jsonl`; the lab input helper is retained beside it.

## Registered VM update

The VM was awake at its desktop after dismissing its XP logo screen saver. No reboot
or disk replacement was needed. Its own CD was temporarily replaced **live only** by
the repair CD and restored afterwards; its persistent CD configuration was preserved.

The native command script refuses an unknown input, backs up the exact original to
`C:\xp25\theme-file-20261127\original.theme`, and replaces only
`C:\WINDOWS\Resources\Themes\XP25 Aero.theme`. It compares the result byte for byte
against the known repair CD; the recorded console reports `XP25_THEMEFIX_RESULT=0`
(`target-update-result.png`). This is native FC comparison evidence against a host-hashed
payload; no guest SHA-256 utility or offline read of the running disk is claimed.

In this registered VM, direct opening now loads XP25 Aero without the error. Its
Themes tab then applies Windows XP and returns to XP25 Aero successfully
(`target-windows-xp.png`, `target-returned-aero.png`). The VM is left running on Aero.
Existing Pinball repairs and guest data were retained. Other VM definitions were not changed.

Rollback, if needed: copy the saved `original.theme` over the installed theme file and
reopen Display Properties. This restores the previous manifest, including its known
loading defect. This repair does not establish automatic Aero appearance persistence
across login/reboot, which remains a separate limitation from the earlier milestone.

## Artifacts and commands

| Artifact | SHA-256 |
| --- | --- |
| Original 385-byte theme | `99fd175a5ee2d8fd656df9a401610caf26bbc4be9d406a54170bc06aa6cc34bc` |
| Corrected 1067-byte theme | `276c7e064e9f95f45710641dc14a707620bf81684a5f8238888b16eee3af9427` |
| Corrected full install CD | `a478623c0f1dc47f77ee6e9b9b625d92b4a9cd1ecb0845daf60bebb240bc3e98` |
| Small repair/control CD | `89a33fc28c27ffd9b12c6a666330f7ed752723ccf428721a75dc354110b8d0c2` |
| Repair CMD | `05c73e2adeb8094233b844c98249f3e64cca7d511ec6cdeeef8bfefbca750a82` |
| Signed style, unchanged | `6ca7660c4e606f8cda08f54869548eb05e1d955b4624f51faa84c998b97b5717` |
| VGA, unchanged | `08e425c71d11c1e8dba946398f50f231d07dc360e9b7f6b77971a0206ef38c71` |

```sh
TMPDIR="$PWD/.work/theme-file-20261127/tmp" python3 -m unittest discover -s tests -p 'test_aero.py' -v
python3 build/package_aero_image.py --cd-only \
  --output .work/theme-file-20261127/cd-01 \
  --style .work/aero-resume-20261125/XP25Aero-v03.msstyles \
  --probe .work/pinball-20261126/probe-02/aero_probe.exe
```

Repeat with fresh output paths. Generated media and all VM evidence stay under `.work/`.
No source/toolchain download, public upload, push or third-party guest runtime was used.
