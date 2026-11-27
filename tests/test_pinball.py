"""A native full-screen observation must prove mode and window state together."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'vm'))
import pinball_lab as lab


class DisplayGateTests(unittest.TestCase):
    def row(self):
        return dict(width=640, height=480, bpp=8, pinball=1, left=0, top=0,
                    right=640, bottom=480, style=0x90000000, pid=123)

    def test_real_borderless_eight_bit_window_passes(self):
        self.assertTrue(lab.fullscreen(self.row()))

    def test_process_or_mode_alone_does_not_pass(self):
        for key, value in [('pinball', 0), ('pid', 0), ('bpp', 32), ('right', 320),
                           ('bottom', 240), ('style', 0x90c00000), ('style', 0)]:
            row = self.row()
            row[key] = value
            self.assertFalse(lab.fullscreen(row), (key, value))

    def test_windowed_state_requires_restored_depth_and_caption(self):
        row = self.row()
        self.assertFalse(lab.windowed(row, 32))
        row.update(bpp=32, style=0x10c00000)
        self.assertTrue(lab.windowed(row, 32))

    def test_truncated_or_failed_probe_records_are_rejected(self):
        text = 'XP25_AERO_DISPLAY=no_mode\nXP25_AERO_DISPLAY=width:640 height:480\n'
        self.assertEqual(lab.displays(text), [])
        values = ' '.join('%s:%s' % (k, format(v, 'x') if k == 'style' else v) for k, v in self.row().items())
        self.assertEqual(lab.displays('XP25_AERO_DISPLAY=' + values), [self.row()])


class MiniportPatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(ROOT / 'build'))
        import patch_vga_palette
        import prepare_video
        cls.patch = patch_vga_palette
        cls.source = prepare_video

    def test_unknown_binary_is_refused(self):
        with self.assertRaises(ValueError):
            self.patch.patch(bytes(20992))

    def test_source_uses_controller_hardware_capabilities(self):
        relative, original, patched = self.source.patched_source()
        self.assertEqual((ROOT / 'Source/XPSP1/NT' / relative).read_bytes(), original)
        self.assertIn(b'NonVgaHardware = (ModeBlock->ModeAttributes & 0x20)', original)
        self.assertIn(b'NonVgaHardware = (InfoBlock->Capabilities & VBE_CAP_NOT_VGA)', patched)

    def test_i386_instruction_blocks_exhaustive_flags_and_branch(self):
        """Execute the exact old/new bytes, including their short branches, on 131072 flag combinations.

        A real i386 ELF runs on the x86 Linux test host; it is never a guest component.
        It checks the hardware guard and preserves the linear/banked branch decision.
        """
        import shutil
        import subprocess
        import tempfile
        if not shutil.which('as') or not shutil.which('ld'):
            self.skipTest('GNU assembler/linker unavailable')
        assembly = '''.intel_syntax noprefix
.code32
.section .text
.global _start
_start:
loop_case:
 mov ebp,OFFSET frame+64
 mov edi,OFFSET info+512
 mov esi,OFFSET mode
 mov eax,[caps]
 or eax,0xaabbcc00
 mov [info+10],eax
 mov eax,[attrs]
 mov [info+512],ax
 mov ebx,0x12345678
 mov edx,0x76543210
 mov eax,[linear]
 mov BYTE PTR [ebp-1],al
 mov DWORD PTR [ebp-32],OFFSET info
 mov DWORD PTR [mode+0x34],0xa5a5a5a5
 call old_fragment
 movzx eax,BYTE PTR [mode+0x34]
 mov ecx,[attrs]
 shr ecx,5
 and ecx,1
 cmp eax,ecx
 jne failed
 call check_linear
 mov eax,[linear]
 mov BYTE PTR [ebp-1],al
 mov DWORD PTR [mode+0x34],0xa5a5a5a5
 call new_fragment
 movzx eax,BYTE PTR [mode+0x34]
 mov ecx,[caps]
 and ecx,2
 cmp eax,ecx
 jne failed
 call check_linear
 inc DWORD PTR [linear]
 cmp DWORD PTR [linear],2
 jb loop_case
 mov DWORD PTR [linear],0
 inc DWORD PTR [attrs]
 cmp DWORD PTR [attrs],256
 jb loop_case
 mov DWORD PTR [attrs],0
 inc DWORD PTR [caps]
 cmp DWORD PTR [caps],256
 jb loop_case
 mov eax,1
 xor ebx,ebx
 int 0x80
failed:
 mov eax,1
 mov ebx,1
 int 0x80
check_linear:
 mov eax,[linear]
 cmp eax,[branch]
 jne failed
 cmp ebx,0x12345678
 jne failed
 cmp edx,0x76543210
 jne failed
 cmp ebp,OFFSET frame+64
 jne failed
 cmp esi,OFFSET mode
 jne failed
 cmp edi,OFFSET info+512
 jne failed
 cmp BYTE PTR [mode+0x35],0xa5
 jne failed
 ret
old_fragment:
 .byte OLD_BYTES
 mov DWORD PTR [branch],1
 ret
 .org old_fragment+109,0x90
 mov DWORD PTR [branch],0
 ret
new_fragment:
 .byte NEW_BYTES
 mov DWORD PTR [branch],1
 ret
 .org new_fragment+109,0x90
 mov DWORD PTR [branch],0
 ret
.section .data
caps: .long 0
attrs: .long 0
linear: .long 0
branch: .long -1
frame: .space 128,0
info: .space 1024,0
mode: .space 64,0
'''.replace('OLD_BYTES', ','.join(str(x) for x in self.patch.ORIGINAL)).replace('NEW_BYTES', ','.join(str(x) for x in self.patch.PATCHED))
        private = ROOT / '.work/pinball-tests'
        private.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=private) as temporary:
            directory = Path(temporary)
            source, obj, exe = (directory / name for name in ('flags.S', 'flags.o', 'flags'))
            source.write_text(assembly)
            subprocess.run(['as', '--32', str(source), '-o', str(obj)], check=True, capture_output=True)
            subprocess.run(['ld', '-m', 'elf_i386', '-o', str(exe), str(obj)], check=True, capture_output=True)
            try:
                run = subprocess.run([str(exe)], capture_output=True, timeout=10)
            except OSError as error:
                self.skipTest('host cannot execute i386 ELF: ' + str(error))
            self.assertEqual(run.returncode, 0, run.stderr.decode(errors='replace'))


if __name__ == '__main__':
    unittest.main()
