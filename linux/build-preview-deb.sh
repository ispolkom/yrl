#!/usr/bin/env bash
# Build the unsigned, UI-only Linux desktop preview; never install it.
set -euo pipefail
export LC_ALL=C
[[ $# == 1 ]] || { echo "usage: $0 NEW-OUTPUT-DIR" >&2; exit 64; }
root=$(cd "$(dirname "$0")/.." && pwd)
out=$1
[[ ! -e "$out" && ! -L "$out" ]] ||
  { echo "Output path already exists." >&2; exit 64; }
[[ -z $(git -C "$root" --no-optional-locks status --porcelain --untracked-files=all) ]] ||
  { echo "Build requires a clean YRL checkout." >&2; exit 65; }
commit=$(git -C "$root" rev-parse --verify HEAD)
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git -C "$root" show -s --format=%ct "$commit")
version=$(python3 -B - "$root/Cargo.toml" <<'PY'
import re
import sys
import tomllib

with open(sys.argv[1], "rb") as source:
    version = tomllib.load(source)["workspace"]["package"]["version"]
if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
    raise SystemExit("Unsupported preview base version")
print(version)
PY
)
version="${version}~preview+git${SOURCE_DATE_EPOCH}.${commit:0:12}"
desktop="$root/linux/org.yrl.desktop.desktop"
logo="$root/docs/ux/yandi-node-logo.png"
asset_sha=f41096dcfaad54c80e760b045aa2ab9dd7da9854d10089dcd4d8b65afc3089a3
printf '%s  %s\n' "$asset_sha" "$logo" | sha256sum --status -c
desktop-file-validate "$desktop"
test -x /usr/bin/python3

mkdir -m 0700 -- "$out"
out=$(cd "$out" && pwd)
# The output parent is private; set predictable directory/file modes inside it.
umask 022
stage="$out/stage"
app="$stage/usr/lib/yrl/desktop"
doc="$stage/usr/share/doc/yrl-desktop-preview"
icons="$stage/usr/share/icons/hicolor/512x512/apps"
install -d -m 0755 "$stage/DEBIAN" "$app" "$doc" "$icons" "$stage/usr/share/applications"
install -m 0755 "$root/linux/yrl_desktop.py" "$app/yrl_desktop.py"
install -m 0644 "$root/linux/build_info.py" "$app/build_info.py"
for module in connection_profile session_state desktop_worker terminal_bridge terminal_frames catalog_bridge catalog_pane remote_catalog local_catalog local_folder local_catalog_pane local_selection local_integrity local_integrity_pane local_copy local_copy_dialog local_copy_queue local_copy_queue_dialog local_files_window local_ui_text local_preferences local_preferences_dialog local_profile_metadata local_profile_metadata_dialog local_history_dialog desktop_layout desktop_layout_demo download_frames files_bridge download_pane transfer_rate; do
    install -m 0644 "$root/linux/$module.py" "$app/$module.py"
done
install -m 0644 "$logo" "$app/yandi-node-logo.png"
/usr/bin/python3 -B - "$logo" "$icons/org.yrl.desktop.png" <<'PYICON'
import sys
import gi
gi.require_version("GdkPixbuf", "2.0")
from gi.repository import GdkPixbuf
icon = GdkPixbuf.Pixbuf.new_from_file_at_scale(sys.argv[1], 512, 512, True)
if (icon.get_width(), icon.get_height(), icon.get_has_alpha()) != (512, 512, True):
    raise SystemExit("Unexpected logo geometry or alpha")
icon.savev(sys.argv[2], "png", [], [])
PYICON
install -m 0644 "$desktop" "$stage/usr/share/applications/org.yrl.desktop.desktop"
install -m 0644 "$root/linux/README.md" "$doc/README"
{
  cat "$root/LICENSE"
  printf '\nOriginal YANDI mark:\n\n'
  cat "$root/docs/ux/YANDI_NODE_LOGO_LICENSE.txt"
} > "$doc/copyright"
printf 'source=%s\noriginal-logo-sha256=%s\n' "$commit" "$asset_sha" > "$doc/build-source"
cat > "$stage/DEBIAN/control" <<EOF
Package: yrl-desktop-preview
Version: $version
Section: net
Priority: optional
Architecture: all
Maintainer: YRL preview packaging <noreply@localhost>
Depends: python3, python3-gi, gir1.2-gtk-3.0, librsvg2-common
Description: YANDI Remote Link offline desktop preview
 Opens the native GTK application, shows public compile-time information from
 an existing managed YRL command-line client, and includes the original mark.
 This UI-only package contains no background service or network client.
EOF
find "$stage" -print0 | xargs -0 touch -h -d "@$SOURCE_DATE_EPOCH"
deb="yrl-desktop-preview_${version}_all.deb"
dpkg-deb --build --root-owner-group -Zxz -z6 --threads-max=1 "$stage" "$out/$deb"
(cd "$out" && sha256sum "$deb" > SHA256SUMS)
