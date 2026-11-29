# MEA XP25 desktop refresh

2026-11-28 local time. Private evidence and build inputs are under
`.work/mea-refresh-20261128/`.

## Disconnect diagnosis

MEA's Guacamole log records successful VNC startup followed by
an error handling a VNC message. The broker log records the client leaving
and the transient VM being cleaned up. The reconnect starts another VM
and encounters the same early display changes.

A local probe using the same guacd 1.6.0 container reproduces the failure.
A raw RFB client authenticates and stays connected, including through a
separate relay authentication check. The protocol capture records the
failure during the changes between 640×480 and 720×400. Raw encoding,
hextile, 16-bit requested depth and disabling client display resizing leave
the failure reproducible. Limiting the wire capture to basic resize messages
also fails. A delayed handoff passes a 52-second control check.

The broker opens its private boot log before handing ownership to libvirt.
It waits for XP25 Winlogon's `session_interactive` event before opening its
own VNC connection. Startup is bounded at 45 seconds and a disconnect during
startup cancels that VM. It also refuses a replacement connection if the
previous session fails to finish cleanup. VNC forwarding and authentication
use the existing configuration. The candidate guest reaches the ready
marker in 15 seconds and holds the Guacamole connection for 55 seconds with
graphic updates. Test media and protocol logs are private.

## Image and System Properties

`build/prepare_sysdm.py` edits the en-US General dialog resource in the
template's installed `sysdm.cpl`. It removes the registration heading and
four value controls and moves the existing Computer heading and hardware
controls into the freed space. Native System Properties shows the processor,
frequency and RAM together under Computer. The existing PE resource writer
checks executable sections, imports, exports and resource round-trip.
The template caches the same updated CPL in `dllcache`.

The image is a frozen child of the existing shared template, retaining its
automatic logon setup. The active and cached SP3 VGA files receive the
previously verified Pinball fix. The active and cached theme loader use the
existing XP25 public key, and Luna is signed with the matching key.
Windows installs Aero v0.3 and the corrected `.theme` manifest from the
existing install CD. The setup guest automatically reaches the desktop,
enumerates Aero and Luna successfully, opens System Properties and turns off
normally. Offline extraction verifies all seven replaced files and the
three files installed by the Aero CD.

| Artifact | SHA-256 |
| --- | --- |
| Refreshed frozen template | `47839c6e428800621f1723969f2b9a5d1461e2d7722f121e88c8f5d683af5d2d` |
| Updated System Properties | `80dfc2e87ccc35cb21774c9e26704c2eaa65fc3e52ebaa628aec9444e00d6ee6` |
| Active and cached VGA | `08e425c71d11c1e8dba946398f50f231d07dc360e9b7f6b77971a0206ef38c71` |
| Corrected Aero manifest | `276c7e064e9f95f45710641dc14a707620bf81684a5f8238888b16eee3af9427` |
| Aero install CD | `a478623c0f1dc47f77ee6e9b9b625d92b4a9cd1ecb0845daf60bebb240bc3e98` |

The local evidence includes `prepare.py`, the original and replacement file
hashes, QEMU command and journal, System Properties screenshot, exact
offline readback, broker and protocol logs and the activation record.
The focused host suites cover branding, the broker, Aero and Pinball.

The broker uses the refreshed template. The previous frozen image and
owner-only broker configuration backup are retained. Restoring the previous
configuration and restarting the broker while its seat is idle selects the
earlier image. The updated broker also accepts the earlier template's
interactive desktop marker.

After activation, guacd connects through the live private relay and the
broker to a fresh desktop with the default MEA VNC settings. Its framebuffer
arrives at 16 seconds and graphics continue through the 52-second test.
The broker destroys the guest on disconnect. This covers the relay and
Guacamole decoder. Browser sign-in and the MEA lease screen were outside the
test. The administrator VM remains on its own disk.
