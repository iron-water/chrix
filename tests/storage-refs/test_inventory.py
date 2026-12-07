"""Inventory-gate regressions. The synthetic bundle contains only text; no product is launched."""
import argparse
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch

import guest_session as gs


# Independent test vectors from this source, never computed from the directory being verified.
MANIFEST = b'{"payload.txt":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}\n'
PIN = '8846e58366c6d9067629b481ce7de7f848a351a8b177b799b53540200299b51f'


class InventoryTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.bundle = root / 'bundle'
        self.bundle.mkdir()
        self.manifest = self.bundle / 'inventory.json'
        self.manifest.write_bytes(MANIFEST)
        self.payload = self.bundle / 'payload.txt'
        self.payload.write_bytes(b'abc')
        self.enterContext(patch.object(gs, 'PRIVATE', root / 'reports'))
        self.enterContext(redirect_stdout(io.StringIO()))

    def test_explicit_pin_not_automatic_trust(self):
        self.assertEqual(gs.verify_package(self.bundle, PIN.upper()), PIN)
        with self.assertRaisesRegex(ValueError, 'inventory SHA-256'):
            gs.verify_package(self.bundle)  # A new bundle must not replace the default pin.

    def test_hash_before_parsing_manifest_or_reading_payload(self):
        self.manifest.write_bytes(b'not JSON')
        with patch.object(gs, 'sha') as read_payload, self.assertRaisesRegex(ValueError, 'inventory SHA-256'):
            gs.verify_package(self.bundle, PIN)
        read_payload.assert_not_called()

    def test_invalid_pins_never_mean_default(self):
        for bad in ('', '0' * 63, '0' * 65, 'g' * 64, PIN + '\n'):
            with self.subTest(bad=bad), self.assertRaises(argparse.ArgumentTypeError):
                gs.inventory_pin(bad)

    def test_missing_and_extra_files_are_refused(self):
        extra = self.bundle / 'extra.txt'
        extra.write_bytes(b'extra')
        with self.assertRaisesRegex(ValueError, 'file set mismatch'):
            gs.verify_package(self.bundle, PIN)
        extra.unlink()
        self.payload.unlink()
        with self.assertRaisesRegex(ValueError, 'file set mismatch'):
            gs.verify_package(self.bundle, PIN)

    def test_both_clis_refuse_wrong_pin_or_changed_file_before_launch(self):
        with patch.object(gs.Session, 'cli') as launch:
            for kind in ('park', 'storage'):
                entry = gs.ROOT / 'tools' / f'chrix-{kind}-check.py'
                for pin, content, reason in [('0' * 64, b'abc', 'inventory SHA-256'),
                                             (PIN, b'abd', 'file hash mismatch: payload.txt')]:
                    self.payload.write_bytes(content)
                    argv = [str(entry), '--bundle', str(self.bundle), '--expected-inventory-sha256', pin]
                    with self.subTest(kind=kind, reason=reason), patch.object(sys, 'argv', argv):
                        old = set(gs.PRIVATE.glob(f'{kind}-*/report.json'))
                        with self.assertRaises(SystemExit) as exit_status:
                            runpy.run_path(str(entry), run_name='__main__')
                        self.assertEqual(exit_status.exception.code, 1)
                        report_path, = set(gs.PRIVATE.glob(f'{kind}-*/report.json')) - old
                        report = json.loads(report_path.read_bytes())
                        self.assertIn(reason, report['error'])
                        self.assertEqual(report['expectedInventorySha256'], pin)
                        self.assertEqual(report['boots'], [])
                        self.assertNotIn('inventorySha256', report)
            launch.assert_not_called()

    def test_pre_and_post_checks_use_the_same_explicit_pin(self):
        self.assertEqual(gs.run('intact', self.bundle, lambda s: 'busy', expected_inventory_sha256=PIN), 77)

        def modify_payload(s):
            self.assertEqual(s.report['inventorySha256'], PIN)
            self.payload.write_bytes(b'abd')

        self.assertEqual(gs.run('changed', self.bundle, modify_payload, expected_inventory_sha256=PIN), 1)
        report = json.loads(next(gs.PRIVATE.glob('changed-*/report.json')).read_bytes())
        self.assertIn('file hash mismatch: payload.txt', report['error'])
        self.assertNotIn('packageUnchanged', report)

    def test_postcheck_cannot_adopt_a_new_self_consistent_manifest(self):
        def rewrite_manifest(s):
            self.manifest.write_bytes(MANIFEST + b'\n')  # Same file hashes, different inventory bytes.

        self.assertEqual(gs.run('repacked', self.bundle, rewrite_manifest, expected_inventory_sha256=PIN), 1)
        report = json.loads(next(gs.PRIVATE.glob('repacked-*/report.json')).read_bytes())
        self.assertIn('inventory SHA-256', report['error'])
        self.assertNotIn('packageUnchanged', report)


if __name__ == '__main__':
    unittest.main()
