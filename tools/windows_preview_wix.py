#!/usr/bin/env python3
"""Stage a pinned Windows Preview payload and author its per-user x64 WiX input.

This is not a signer or a Windows installer runner. Use a private lab parent
and an independently obtained manifest SHA-256. Compile in the returned folder.
"""
import argparse
import hashlib
from pathlib import Path
import re
import shutil
import stat
import tempfile
import uuid
import xml.etree.ElementTree as ET

import windows_preview_inventory as inventory

NS = "http://schemas.microsoft.com/wix/2006/wi"
FAMILY = uuid.UUID("09a28a0f-6624-4d38-ac31-f79adc6b52c5")
ICON_SHA = "e819079a0855915d293827fcb66fff268fb44c04a957b80d0ae74b816adcbd87"
VERSION = re.compile(r"(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,4})")


def validate_version(text):
    if not VERSION.fullmatch(text):
        raise ValueError("use a canonical numeric MSI version (major.minor.build)")
    if any(int(n) > cap for n, cap in zip(text.split("."), (255, 255, 65535))):
        raise ValueError("MSI version field exceeds its limit")


def element(parent, tag, **attrs):
    return ET.SubElement(parent, f"{{{NS}}}{tag}", attrs)


def guid(label):
    return str(uuid.uuid5(FAMILY, label)).upper()


def author(files, version):
    validate_version(version)
    ET.register_namespace("", NS)
    root = ET.Element(f"{{{NS}}}Wix")
    p = element(root, "Product", Id=guid(f"preview-x64-product:{version}"),
                Name="YANDI Remote Link Preview", Language="1033", Version=version,
                Manufacturer="YANDI", UpgradeCode=str(FAMILY).upper())
    element(p, "Package", InstallerVersion="500", Compressed="yes",
            InstallScope="perUser")
    element(p, "Media", Id="1", Cabinet="yrl-preview.cab", EmbedCab="yes")
    element(p, "Icon", Id="YrlInstallerIcon.ico", SourceFile="YrlInstallerIcon.ico")
    element(p, "Property", Id="ARPPRODUCTICON", Value="YrlInstallerIcon.ico")
    upgrade = element(p, "Upgrade", Id=str(FAMILY).upper())
    element(upgrade, "UpgradeVersion", Minimum="0.0.0", IncludeMinimum="yes",
            OnlyDetect="yes", Property="YRL_PREVIEW_OTHER_VERSION")
    element(p, "Condition", Message="Run this Preview installer for your account only.").text = "NOT ALLUSERS"
    element(p, "Condition", Message="Uninstall the other YRL Preview version before installing this one.").text = (
        "Installed OR NOT YRL_PREVIEW_OTHER_VERSION"
    )
    target = element(p, "Directory", Id="TARGETDIR", Name="SourceDir")
    local = element(target, "Directory", Id="LocalAppDataFolder")
    programs = element(local, "Directory", Id="YrlUserPrograms", Name="Programs")
    vendor = element(programs, "Directory", Id="YrlVendorPrograms", Name="YANDI")
    dest = element(vendor, "Directory", Id="INSTALLDIR", Name="YRL")
    feature = element(p, "Feature", Id="PreviewPayload", Title="YANDI Remote Link Preview", Level="1")
    # Use the per-user Programs menu and a private HKCU key path. This
    # non-advertised shortcut targets the installed executable, not a command.
    menu = element(target, "Directory", Id="ProgramMenuFolder")
    shortcut = element(menu, "Component", Id="PreviewStartMenu",
                       Guid=guid("preview-x64-start-menu"), Win64="yes")
    exe_token = hashlib.sha256(b"yrl.client.exe").hexdigest()[:32]
    element(shortcut, "Shortcut", Id="YrlPreviewStartMenu",
            Name="YANDI Remote Link Preview", Target=f"[#File_{exe_token}]",
            WorkingDirectory="INSTALLDIR", Icon="YrlInstallerIcon.ico")
    element(shortcut, "RegistryValue", Id="Key_StartMenu", Root="HKCU",
            Key=r"Software\YANDI\YRL\Preview\Installer", Name="StartMenu",
            Type="integer", Value="1", KeyPath="yes")
    element(feature, "ComponentRef", Id="PreviewStartMenu")
    for name in sorted(files):
        token = hashlib.sha256(name.casefold().encode("ascii")).hexdigest()[:32]
        cid = "Payload_" + token
        component = element(dest, "Component", Id=cid, Guid=guid("preview-x64-file:" + name.casefold()), Win64="yes")
        element(component, "File", Id="File_" + token, Name=name, Source=f"payload/{name}", DiskId="1")
        element(component, "RegistryValue", Id="Key_" + token, Root="HKCU",
                Key=r"Software\YANDI\YRL\Preview\Installer", Name=token,
                Type="integer", Value="1", KeyPath="yes")
        if name == "Yrl.Client.exe":
            element(component, "RemoveFolder", Id="RemoveYrlProgramDirectory", On="uninstall")
        element(feature, "ComponentRef", Id=cid)
    ET.indent(root)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True) + b"\n"


def make_input(source, parent, expected, icon, version):
    validate_version(version)
    if not stat.S_ISREG(inventory.reject_link(icon).st_mode):
        raise ValueError("installer icon must be a regular file")
    with icon.open("rb") as stream:
        icon_bytes = stream.read(1024 * 1024 + 1)
    if hashlib.sha256(icon_bytes).hexdigest() != ICON_SHA:
        raise ValueError("installer icon is not the pinned YANDI mark")
    if not stat.S_ISDIR(inventory.reject_link(parent).st_mode):
        raise ValueError("private parent must be an existing directory")
    if not stat.S_ISDIR(inventory.reject_link(source).st_mode):
        raise ValueError("preview source must be an existing directory")
    source, parent = source.resolve(strict=True), parent.resolve(strict=True)
    if parent == source or source in parent.parents:
        raise ValueError("private parent must be outside the source package")
    stage = Path(tempfile.mkdtemp(prefix="yrl-msi-", dir=parent))
    try:
        # Keep authoring files outside the verified payload. MSI source files
        # are taken from the payload folder; the icon is for MSI metadata only.
        payload = stage / "payload"
        inventory.stage(source, stage, expected).rename(payload)
        files = inventory.verified_files(payload, expected)
        xml = author((*files, inventory.MANIFEST), version)
        for name, data in (("YrlInstallerIcon.ico", icon_bytes), ("YrlPreview.wxs", xml)):
            with (stage / name).open("xb") as stream:
                stream.write(data)
        return stage
    except (OSError, ValueError):
        shutil.rmtree(stage)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("private_parent", type=Path)
    parser.add_argument("--expected-manifest-sha256", required=True)
    parser.add_argument("--icon", type=Path, required=True)
    parser.add_argument("--version", required=True)
    a = parser.parse_args()
    try:
        stage = make_input(a.source, a.private_parent, a.expected_manifest_sha256, a.icon, a.version)
    except (OSError, ValueError) as err:
        parser.exit(1, f"MSI authoring refused: {err}\n")
    print(stage)


if __name__ == "__main__":
    main()
