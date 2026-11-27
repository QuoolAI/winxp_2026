"""XP25 Aero: visual-style signatures with the XP25 key and the uxtheme.dll trust-anchor patch."""
import importlib.util
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class VisualStyleSignatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = load('vstyle_sign', 'build/vstyle_sign.py')
        from cryptography.hazmat.primitives.asymmetric import rsa
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        cls.other = rsa.generate_private_key(public_exponent=65537, key_size=1024)

    def test_reference_key_is_the_1024_bit_blob_uxtheme_holds(self):
        blob = self.v.reference_key()
        self.assertEqual(len(blob), 148)
        self.assertEqual(self.v.key_to_blob(self.v.blob_to_key(blob))[20:], blob[20:])

    def test_sign_then_verify_and_resign_replaces_the_tail(self):
        body = bytes(range(256)) * 40
        signed = self.v.sign(body, self.key)
        self.assertEqual(len(signed), len(body) + 144)
        self.assertEqual(signed[:len(body)], body)
        tag, size, total = struct.unpack_from('<IIQ', signed, len(signed) - 16)
        self.assertEqual((tag, size, total), (0x84692426, 128, len(signed)))
        self.assertTrue(self.v.verify(signed, self.key.public_key()))
        self.assertFalse(self.v.verify(signed, self.other.public_key()))
        resigned = self.v.sign(signed, self.other)
        self.assertEqual(len(resigned), len(signed), 'the old signature is replaced, not stacked')
        self.assertTrue(self.v.verify(resigned, self.other.public_key()))

    def test_header_area_is_outside_the_signature_and_the_body_is_not(self):
        signed = bytearray(self.v.sign(bytes(4096), self.key))
        signed[0x40] ^= 1                              # inside the first 0x130 bytes: allowed to change
        self.assertTrue(self.v.verify(bytes(signed), self.key.public_key()))
        signed[0x200] ^= 1
        self.assertFalse(self.v.verify(bytes(signed), self.key.public_key()))

    def test_uxtheme_patch_changes_only_the_key_and_the_checksum(self):
        old = self.v.reference_key()
        pe = bytearray(0x400)
        pe[0:2] = b'MZ'
        struct.pack_into('<I', pe, 0x3c, 0x80)
        pe[0x80:0x84] = b'PE\0\0'
        image = bytes(pe) + b'\x90' * 100 + old + b'\xcc' * 300
        new = self.v.key_to_blob(self.key.public_key())
        out, at = self.v.patch_uxtheme(image, new)
        self.assertEqual(out[at:at + 148], new)
        checksum, field = self.v.pe_checksum(out)
        self.assertEqual(struct.unpack_from('<I', out, field)[0], checksum)
        diff = {i for i in range(len(image)) if image[i] != out[i]}
        self.assertLessEqual(diff, set(range(at, at + 148)) | set(range(field, field + 4)))
        with self.assertRaises(ValueError):
            self.v.patch_uxtheme(image + old, new)        # the key must occur exactly once

    def test_committed_public_key_is_a_valid_blob(self):
        blob = (ROOT / 'components/aero/xp25-vstyle-public.blob').read_bytes()
        self.assertEqual(self.v.blob_to_key(blob).key_size, 1024)
        self.assertNotEqual(blob, self.v.reference_key())


class StyleSourceTests(unittest.TestCase):
    """The generated style tree: what packthem and uxtheme need, checked without Windows."""

    @classmethod
    def setUpClass(cls):
        import tempfile
        cls.tmp = tempfile.TemporaryDirectory()
        cls.gen = load('aero_generate', 'components/aero/generate.py')
        cls.root, cls.images = cls.gen.generate(Path(cls.tmp.name))
        cls.ini = (cls.root / 'Aero' / 'Aero.ini').read_bytes().decode('ascii')
        cls.sections = {}
        current = None
        for line in cls.ini.splitlines():
            line = line.strip()
            if line.startswith('['):
                current = line[1:-1]
                cls.sections[current] = {}
            elif '=' in line and current and not line.startswith(';'):
                k, v = line.split('=', 1)
                cls.sections[current][k.strip().lower()] = v.strip()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_every_image_section_names_its_background_type(self):
        """Without BgType = ImageFile a window part falls back to BorderFill: a white frame."""
        missing = [s for s, kv in self.sections.items() if 'imagefile' in kv and 'bgtype' not in kv]
        self.assertEqual(missing, [])
        self.assertEqual(self.sections['Window']['bgtype'], 'ImageFile')

    def test_referenced_images_exist_and_are_32_bit(self):
        for s, kv in self.sections.items():
            if 'imagefile' in kv:
                path = self.root / kv['imagefile'].replace('\\', '/')
                self.assertTrue(path.exists(), s)
                data = path.read_bytes()
                self.assertEqual(data[:2], b'BM')
                self.assertEqual(struct.unpack_from('<H', data, 28)[0], 32, s)

    def test_image_strips_divide_by_their_image_count(self):
        for s, kv in self.sections.items():
            if 'imagefile' in kv and int(kv.get('imagecount', '1')) > 1:
                data = (self.root / kv['imagefile'].replace('\\', '/')).read_bytes()
                w, h = struct.unpack_from('<ii', data, 18)
                n = int(kv['imagecount'])
                size = h if kv.get('imagelayout', 'vertical').lower() == 'vertical' else w
                self.assertEqual(size % n, 0, s)

    def test_rect_properties_have_four_values(self):
        for s, kv in self.sections.items():
            for key in ('defaultpanesize', 'sizingmargins', 'contentmargins', 'captionmargins'):
                if key in kv:
                    self.assertEqual(len(kv[key].split(',')), 4, (s, key))

    def test_caption_buttons_have_eight_states(self):
        for part in ('CloseButton', 'MaxButton', 'MinButton', 'RestoreButton', 'HelpButton'):
            self.assertEqual(self.sections['Window.' + part]['imagecount'], '8', part)

    def test_explicit_parents_precede_children(self):
        """XP synthesizes missing parents and then rejects a later explicit parent as a duplicate.

        packthem -p does not exercise CThemeLoader::AddIndex, so parsing alone misses this.
        """
        names = list(self.sections)
        folded = {name.lower(): i for i, name in enumerate(names)}
        for i, name in enumerate(names):
            base = name.split('(', 1)[0]
            parents = [base] if base != name else []
            if '.' in base:
                parents.append(base.rsplit('.', 1)[0])
            for parent in parents:
                if parent.lower() in folded:
                    self.assertLess(folded[parent.lower()], i, name)

    def test_themes_ini_maps_the_class_file(self):
        text = (self.root / 'themes.ini').read_bytes().decode('ascii')
        self.assertIn('FileName = Aero\\Aero.ini', text)
        self.assertIn('[ColorScheme.Aero]', text)
        self.assertIn('DisplayName = XP25 Aero', text)

    def test_desktop_theme_supplies_every_icon_read_by_the_themes_tab(self):
        """An absent final GetIcon value aborts XP's Themes tab with file-not-found.

        Check the native consumer's list against the generated manifest and keep
        the installed Windows defaults for each icon (no new icon dependencies).
        """
        import configparser
        import re
        consumer = (ROOT / 'Source/XPSP1/NT/shell/themes/themeui/themepg.cpp').read_text(encoding='latin1')
        block = consumer[consumer.index('LPCWSTR s_Icons['):]
        block = block[:block.index('};')]
        icons = [s.replace('\\\\', '\\') for s in re.findall(r'L"([^"]+)"', block)]
        self.assertEqual(len(icons), 5)
        generated = configparser.ConfigParser(interpolation=None)
        generated.read_string(self.gen.THEME_FILE)
        reference = configparser.ConfigParser(interpolation=None)
        reference.read(ROOT / 'Source/XPSP1/NT/shell/themes/themefiles/pro/luna.theme', encoding='latin1')
        for icon in icons:
            section, key = icon.rsplit(':', 1)
            self.assertTrue(generated.has_option(section, key), icon)
            self.assertEqual(generated[section][key], reference[section][key], icon)

    def test_no_luna_artwork_names(self):
        """The art is generated; no file of Luna's blue scheme is reused by name."""
        luna = {p.name.lower() for p in (ROOT / 'Source/XPSP1/NT/shell/themes/themedir/luna/blue').iterdir()}
        ours = {p.name.lower() for p in (self.root / 'Aero').iterdir() if p.suffix == '.bmp'}
        self.assertTrue(ours)
        # Names can coincide (e.g. button.bmp); the content may not.
        for name in ours & luna:
            ours_bytes = (self.root / 'Aero' / name).read_bytes() if (self.root / 'Aero' / name).exists() else \
                next(p for p in (self.root / 'Aero').iterdir() if p.name.lower() == name).read_bytes()
            theirs = (ROOT / 'Source/XPSP1/NT/shell/themes/themedir/luna/blue' / name).read_bytes()
            self.assertNotEqual(ours_bytes, theirs, name)


class VisualRunGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import sys
        sys.path.insert(0, str(ROOT / 'vm'))
        cls.visual = load('aero_visual', 'vm/aero_visual.py')

    def passing(self):
        result = {k: '0x00000000' for k in ('apply_aero', 'apply_luna', 'classic', 'apply_aero_again')}
        result.update(current_aero='active|' + self.visual.STYLE + '|Aero|NormalSize',
                      current_final='active|' + self.visual.STYLE + '|Aero|NormalSize',
                      current_luna='active|' + self.visual.LUNA + '|NormalColor|NormalSize',
                      current_classic='inactive|||',
                      normal_shutdown=True, installed_from_cd=True)
        for style in ('aero', 'luna', 'classic'):
            result['perf_' + style] = 'frame_us:240 resize_us:701 n:200'
            result['mem_' + style] = 'commit_kb:123456 avail_phys_kb:500000'
        return result

    def test_complete_runtime_record_passes(self):
        self.assertTrue(all(self.visual.result_checks(self.passing()).values()))

    def test_expandable_systemroot_theme_path(self):
        result = self.passing()
        for key in ('current_aero', 'current_final', 'current_luna'):
            result[key] = result[key].replace(r'C:\WINDOWS', '%SystemRoot%')
        self.assertTrue(all(self.visual.result_checks(result).values()))

    def test_missing_or_failed_measurements_fail(self):
        for value in (None, 'no_window', 'no_counter', 'frame_us:0 resize_us:2 n:200',
                      'frame_us:12 resize_us:24 n:100'):
            result = self.passing()
            result['perf_aero'] = value
            self.assertFalse(self.visual.result_checks(result)['perf_aero'], value)

    def test_wrong_theme_and_missing_shutdown_fail(self):
        result = self.passing()
        result.update(current_final='inactive|||', normal_shutdown=False, installed_from_cd=False)
        checks = self.visual.result_checks(result)
        for key in ('current_final', 'normal_shutdown', 'installed_from_cd'):
            self.assertFalse(checks[key], key)


if __name__ == '__main__':
    unittest.main()
