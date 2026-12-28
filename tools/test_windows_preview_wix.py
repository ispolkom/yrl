import os
from pathlib import Path
import tempfile
import unittest
import xml.etree.ElementTree as ET

import windows_preview_inventory as inventory
import windows_preview_wix as wix

NS = {"w": wix.NS}
ICON = Path(os.environ.get("YRL_TEST_ICON", Path(__file__).resolve().parents[1]
                           / "windows/Yrl.Client/Assets/Yrl.ico"))


class Authoring(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.TemporaryDirectory()
        self.addCleanup(self.home.cleanup)
        home = Path(self.home.name)
        self.source = home / "src"
        self.source.mkdir()
        self.parent = home / "staging"
        self.parent.mkdir()
        for name in inventory.REQUIRED | {"client-resource.dat"}:
            (self.source / name).write_bytes(b"synthetic " + name.encode("ascii"))
        _, self.pin = inventory.create(self.source)

    def stage(self, **kw):
        args = dict(source=self.source, parent=self.parent, expected=self.pin, icon=ICON, version="0.0.1")
        return wix.make_input(**(args | kw))

    def test_exact_pinned_payload_and_logo(self):
        result = self.stage()
        self.assertEqual(inventory.verify(result / "payload", self.pin), len(inventory.REQUIRED)+1)
        self.assertTrue((result / "YrlInstallerIcon.ico").read_bytes() == ICON.read_bytes())
        tree = ET.parse(result / "YrlPreview.wxs")
        paths = {f.get("Source") for f in tree.findall(".//w:File", NS)}
        self.assertEqual(paths, {"payload/" + item.name for item in self.source.iterdir()})

    def test_per_user_only_and_no_launch_actions(self):
        tree = ET.parse(self.stage() / "YrlPreview.wxs")
        self.assertEqual(tree.find(".//w:Package", NS).get("InstallScope"), "perUser")
        self.assertIsNotNone(tree.find(".//w:Directory[@Id='LocalAppDataFolder']/w:Directory/w:Directory/w:Directory[@Id='INSTALLDIR']", NS))
        for tag in ("CustomAction", "ServiceInstall", "ServiceControl", "Environment", "RemoveExistingProducts"):
            self.assertEqual(tree.findall(f".//w:{tag}", NS), [])
        for key in tree.findall(".//w:RegistryValue", NS):
            self.assertEqual((key.get("Root"),key.get("KeyPath")), ("HKCU","yes"))
            self.assertNotIn("Run", key.get("Key"))
        self.assertEqual(tree.find(".//w:UpgradeVersion", NS).get("OnlyDetect"), "yes")
        self.assertIn("NOT ALLUSERS", {n.text for n in tree.findall(".//w:Condition", NS)})

    def test_start_menu_targets_installed_gui_only(self):
        tree = ET.parse(self.stage() / "YrlPreview.wxs")
        menu = tree.find(".//w:Directory[@Id='ProgramMenuFolder']", NS)
        self.assertIsNotNone(menu)
        component = menu.find("w:Component[@Id='PreviewStartMenu']", NS)
        self.assertIsNotNone(component)
        self.assertEqual(len(tree.findall(".//w:Shortcut", NS)), 1)
        shortcut = component.find("w:Shortcut", NS)
        executable = tree.find(".//w:File[@Name='Yrl.Client.exe']", NS)
        self.assertEqual(shortcut.get("Target"), "[#" + executable.get("Id") + "]")
        self.assertEqual(shortcut.get("WorkingDirectory"), "INSTALLDIR")
        self.assertEqual(shortcut.get("Icon"), tree.find(".//w:Icon", NS).get("Id"))
        self.assertIsNone(shortcut.get("Arguments"))
        self.assertIsNone(shortcut.get("Advertise"))
        self.assertEqual(component.find("w:RegistryValue", NS).get("Root"), "HKCU")
        self.assertIsNotNone(tree.find(".//w:Feature/w:ComponentRef[@Id='PreviewStartMenu']", NS))
        self.assertEqual(component.findall("w:RemoveFolder", NS), [])

    def test_deterministic_and_versioned_product_only(self):
        a = (self.stage() / "YrlPreview.wxs").read_bytes()
        b = (self.stage() / "YrlPreview.wxs").read_bytes()
        self.assertEqual(a,b)
        c = (self.stage(version="0.0.2") / "YrlPreview.wxs").read_bytes()
        pa = ET.fromstring(a).find("w:Product",NS)
        pc = ET.fromstring(c).find("w:Product",NS)
        self.assertNotEqual(pa.get("Id"),pc.get("Id"))
        self.assertEqual(pa.get("UpgradeCode"),pc.get("UpgradeCode"))
        self.assertEqual([x.get("Guid") for x in pa.findall(".//w:Component",NS)],
                         [x.get("Guid") for x in pc.findall(".//w:Component",NS)])

    def test_changed_payload_refused(self):
        (self.source / "Yrl.Client.exe").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError,"payload SHA-256"):
            self.stage()
        self.assertEqual(list(self.parent.iterdir()),[])

    def test_changed_pin_and_icon_refused(self):
        with self.assertRaisesRegex(ValueError,"manifest SHA-256"):
            self.stage(expected="a"*64)
        altered = self.parent / "altered.ico"
        altered.write_bytes(b"fake mark")
        with self.assertRaisesRegex(ValueError,"pinned YANDI mark"):
            self.stage(icon=altered)
        self.assertEqual(list(self.parent.iterdir()),[altered])

    def test_non_directory_source_refused(self):
        with self.assertRaisesRegex(ValueError,"source must be an existing directory"):
            self.stage(source=self.source / "Yrl.Client.exe")
        self.assertEqual(list(self.parent.iterdir()),[])

    def test_invalid_parent_and_msi_versions_refused(self):
        with self.assertRaisesRegex(ValueError,"outside"):
            self.stage(parent=self.source)
        for text in ("1.2", "1.02.3", "1.2.3-rc", "256.0.0", "0.256.0", "0.0.65536"):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError,"MSI version"):
                self.stage(version=text)
        self.assertEqual(list(self.parent.iterdir()),[])


if __name__ == "__main__":
    unittest.main()
