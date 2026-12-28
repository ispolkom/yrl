import os
import unittest
from unittest.mock import patch
from local_ui_text import t, english

class LocalLanguageTests(unittest.TestCase):
    def test_explicit_languages(self):
        self.assertEqual(t('Имя','Name',language='ru_RU.UTF-8'),'Имя')
        self.assertEqual(t('Имя','Name',language='en-GB'),'Name')
        self.assertFalse(english('C.UTF-8'))
    def test_locale_precedence(self):
        with patch.dict(os.environ, {'LANG':'en_US.UTF-8','LC_ALL':'ru_RU.UTF-8'},clear=True):
            self.assertEqual(t('Имя','Name'),'Имя')
        with patch.dict(os.environ, {'LANG':'ru_RU.UTF-8','LC_MESSAGES':'en_US.UTF-8'},clear=True):
            self.assertEqual(t('Имя','Name'),'Name')


class LocalPaletteTests(unittest.TestCase):
    def test_explicit_light_replaces_only_known_tokens(self):
        from local_ui_text import presentation_css
        self.assertEqual(presentation_css(b"#0D1117 #00D4AA #123456", "light"), b"#F5F7FA #00796B #123456")
        self.assertEqual(presentation_css(b"#0D1117", "dark"), b"#0D1117")
        self.assertEqual(presentation_css(b"#0D1117", "arbitrary"), b"#0D1117")

    def test_light_readability(self):
        from local_ui_text import LIGHT_PALETTE as p
        def luminance(h):
            c=[int(h[i:i+2],16)/255 for i in (1,3,5)]
            c=[x/12.92 if x<=.04045 else ((x+.055)/1.055)**2.4 for x in c]
            return sum(x*y for x,y in zip(c,(.2126,.7152,.0722)))
        def contrast(a,b):
            x,y=sorted((luminance(p[a]),luminance(p[b])))
            return (y+.05)/(x+.05)
        for fg,bg in (("#E6EDF3","#161B22"),("#A6B0BD","#161B22"),("#33E0C0","#203841"),("#00D4AA","#161B22")):
            self.assertGreaterEqual(contrast(fg,bg),4.5)


class LocalMainLanguageTests(unittest.TestCase):
    def test_fixed_profile_and_build_diagnostics(self):
        from local_ui_text import profile_feedback, build_error_feedback
        self.assertIn("Порт TCP",profile_feedback("TCP port must be from 1 to 65535.",language="ru"))
        self.assertIn("public key",profile_feedback("Executor public key must have exactly 64 hexadecimal digits.",language="en"))
        self.assertNotIn("arbitrary",profile_feedback("arbitrary diagnostic",language="ru"))
        self.assertIn("не установлен",build_error_feedback("The managed YRL CLI is not installed.",language="ru"))
    def test_build_literals_unchanged(self):
        from local_ui_text import build_feedback
        from build_info import BuildInfo
        info=BuildInfo("0.1.0","a"*40,True,"x86_64-linux","b"*64)
        for locale in ("ru","en"):
            text=build_feedback(info,language=locale)
            self.assertIn(info.revision,text);self.assertIn(info.lock,text);self.assertIn(info.target,text)
        self.assertIn("доверие сервера не проверены",build_feedback(info,language="ru"))

    def test_signin_diagnostics_are_fixed_not_input_echoes(self):
        from local_ui_text import session_settings_feedback
        self.assertIn("размер",session_settings_feedback("Connection settings are too long.",language="ru"))
        self.assertEqual(session_settings_feedback("Connection settings are too long.",language="en"),"Connection settings are too long.")
        self.assertEqual(session_settings_feedback("arbitrary sensitive field",language="en"),"Invalid sign-in settings.")
