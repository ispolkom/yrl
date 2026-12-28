"""Synthetic app-local settings only; no real user config or credentials."""
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch
from local_preferences import Preferences, PreferencesError, PreferenceStore, decode
from local_ui_text import apply_presentation_preferences, english, presentation_css


class PreferencesTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.root=Path(temp.name);self.dir=self.root/'yrl';self.file=self.dir/'ui-preferences.json';self.store=PreferenceStore(self.file)
        self.addCleanup(apply_presentation_preferences,Preferences())

    def test_absence_does_not_create_directory(self):
        self.assertEqual(self.store.load(),Preferences());self.assertFalse(self.dir.exists())

    def test_explicit_roundtrip_only_two_nonsecret_choices(self):
        self.assertTrue(self.store.save(Preferences('en','light')))
        self.assertEqual(self.store.load(),Preferences('en','light'))
        self.assertEqual(json.loads(self.file.read_bytes()),{'version':1,'language':'en','theme':'light'})
        self.assertEqual(stat.S_IMODE(self.file.stat().st_mode),0o600);self.assertEqual(list(self.dir.iterdir()),[self.file])
        self.assertTrue(self.store.save(Preferences('ru','dark')));self.assertEqual(self.store.load(),Preferences('ru','dark'))

    def test_invalid_data_or_unknown_fields_rejected(self):
        for raw in (b'{"version":1,"language":"en","theme":"light","password":"fixture"}',b'{"version":1,"language":"en","language":"ru","theme":"light"}',b'{"version":true,"language":"en","theme":"light"}',b'{"version":1,"language":"x","theme":"light"}',b'x'*4097):
            with self.subTest(raw=raw[:32]),self.assertRaises(PreferencesError):decode(raw)

    def test_symlink_to_other_file_never_replaced_or_read(self):
        self.dir.mkdir();other=self.root/'other';other.write_bytes(b'preserve');self.file.symlink_to(other)
        with self.assertRaises(PreferencesError):self.store.load()
        with self.assertRaises(PreferencesError):self.store.save(Preferences('ru','light'))
        self.assertTrue(self.file.is_symlink());self.assertEqual(other.read_bytes(),b'preserve')

    def test_linked_directory_refused(self):
        other=self.root/'other';other.mkdir();self.dir.symlink_to(other,target_is_directory=True)
        with self.assertRaises(PreferencesError):self.store.save(Preferences())
        self.assertFalse(list(other.iterdir()))

    def test_hardlink_refused(self):
        self.dir.mkdir();other=self.root/'other';other.write_bytes(b'preserve');os.link(other,self.file)
        with self.assertRaises(PreferencesError):self.store.save(Preferences())
        self.assertEqual(other.read_bytes(),b'preserve')

    def test_write_failure_preserves_previous_and_no_stage(self):
        self.store.save(Preferences('en','light'));before=self.file.read_bytes()
        with patch('local_preferences.os.replace',side_effect=OSError('synthetic')):
            with self.assertRaises(PreferencesError):self.store.save(Preferences('ru','dark'))
        self.assertEqual(self.file.read_bytes(),before);self.assertEqual(list(self.dir.iterdir()),[self.file])

    def test_post_publish_sync_uncertainty_distinguished(self):
        real=os.fsync;calls=0
        def sync(fd):
            nonlocal calls
            calls+=1
            if calls==2:raise OSError('synthetic directory sync')
            real(fd)
        with patch('local_preferences.os.fsync',side_effect=sync):self.assertFalse(self.store.save(Preferences('ru','dark')))
        self.assertEqual(self.store.load(),Preferences('ru','dark'));self.assertEqual(list(self.dir.iterdir()),[self.file])

    def test_preference_explicit_override_and_default_environment(self):
        with patch.dict(os.environ, {'LC_ALL':'en_US.UTF-8','YRL_THEME':'dark'}):
            self.assertTrue(english());self.assertEqual(presentation_css(b'#0D1117'),b'#0D1117')
            apply_presentation_preferences(Preferences('ru','light'))
            self.assertFalse(english());self.assertTrue(english('en'));self.assertEqual(presentation_css(b'#0D1117'),b'#F5F7FA')
            apply_presentation_preferences(Preferences());self.assertTrue(english());self.assertEqual(presentation_css(b'#0D1117'),b'#0D1117')

    def test_default_path_respects_absolute_xdg_only(self):
        with patch.dict(os.environ,{'XDG_CONFIG_HOME':str(self.root)}):self.assertEqual(PreferenceStore.default().path,self.file)
        with patch.dict(os.environ,{'XDG_CONFIG_HOME':'relative'}):self.assertTrue(PreferenceStore.default().path.is_absolute())


if __name__=='__main__':unittest.main()
