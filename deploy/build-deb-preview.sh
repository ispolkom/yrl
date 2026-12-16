#!/usr/bin/env bash
# Package one already-built, clean, exact Linux preview generation for Debian 12.
set -euo pipefail
if [[ $# != 2 ]]; then echo "usage: $0 NEW-OUTPUT-DIR RELEASE-OUTPUT-DIR" >&2; exit 64; fi
root=$(cd "$(dirname "$0")/.." && pwd)
out=$1
release=$2
[[ ! -e "$out" ]] || { echo "output already exists" >&2; exit 64; }
release=$(cd "$release" && pwd)
[[ -f "$release/SHA256SUMS" ]] || { echo "missing release SHA256SUMS" >&2; exit 1; }
(cd "$release/artifacts" && sha256sum -c "$release/SHA256SUMS")
names=(yrl yrld yrl-relay yrl-audit yrl-release yrl-update)
python3 - "$release" <<'PY'
import json, pathlib, sys
p=pathlib.Path(sys.argv[1]); names=('yrl','yrld','yrl-relay','yrl-audit','yrl-release','yrl-update')
entries=[json.loads((p/'capabilities'/f'{name}.json').read_text()) for name in names]
base=entries[0]
for name, entry in zip(names,entries):
    assert entry['artifact']['name']==name and entry['component_role'] in ('client','server','relay','audit','release-tool','update-tool')
    for field in ('git_commit','source_tree_clean','yrl_version','target','rustc','cargo_lock_sha256'):
        assert entry[field]==base[field], f'{name}: mixed {field}'
    assert entry['compiled']==base['compiled'], f'{name}: mixed feature closure'
assert base['source_tree_clean'] is True, 'canonical DEB requires a clean source checkout'
assert base['target']=='x86_64-unknown-linux-gnu', 'wrong Linux target'
assert base['rustc'].startswith('rustc 1.96.0 '), 'wrong Rust toolchain'
print(base['git_commit'],base['yrl_version'],base['compiled']['cargo_features'])
PY
features=$(python3 - "$release/capabilities/yrl.json" <<'PY'
import json,sys
print(','.join(json.load(open(sys.argv[1]))['compiled']['cargo_features']))
PY
)
for name in "${names[@]}"; do
  python3 "$root/tools/build_manifest.py" verify --artifact "$release/artifacts/$name" --probe "$release/artifacts/$name" --expected-features "$features" --manifest "$release/capabilities/$name.json"
done
read -r commit version < <(python3 - "$release/capabilities/yrl.json" <<'PY'
import json,sys
x=json.load(open(sys.argv[1]));print(x['git_commit'],x['yrl_version'])
PY
)
[[ $(git -C "$root" rev-parse HEAD) == "$commit" ]] || { echo "package checkout differs from binary commit" >&2; exit 1; }
[[ -z $(git -C "$root" status --porcelain) ]] || { echo "package checkout must be clean" >&2; exit 1; }
for unit in audit broker executor firewall gatekeeper; do
  grep -Eq '^EnvironmentFile=-?/etc/yrl/yrl.env$' "$root/deploy/systemd/yrl-$unit.service" || {
    echo "yrl-$unit.service does not load the shared crypto policy" >&2
    exit 1
  }
done
feature_fingerprint=$(python3 - "$release/capabilities/yrld.json" <<'PY'
import hashlib, json, sys
features = json.load(open(sys.argv[1]))['compiled']['cargo_features']
assert len(features) == len(set(features)), 'Cargo feature list contains duplicates'
print(hashlib.sha256('\n'.join(sorted(features)).encode()).hexdigest()[:16])
PY
)
bundle_sha=$(sha256sum "$release/SHA256SUMS" | cut -d ' ' -f 1)
package_version="${version}+git${commit:0:12}.build001r3f${feature_fingerprint}b${bundle_sha:0:16}-1"
mkdir -m 0700 "$out"
out=$(cd "$out" && pwd)
stage="$out/stage-server"
install -d -m 0755 "$stage/DEBIAN" "$stage/usr/lib/yrl/bootstrap" "$stage/usr/share/yrl/systemd" "$stage/usr/share/yrl/capabilities" "$stage/usr/share/doc/yrl-server"
for name in "${names[@]}"; do
  install -m 0755 "$release/artifacts/$name" "$stage/usr/lib/yrl/bootstrap/$name"
  install -m 0644 "$release/capabilities/$name.json" "$stage/usr/share/yrl/capabilities/$name.json"
done
install -m 0755 "$root/deploy/install.sh" "$stage/usr/share/yrl/install.sh"
install -m 0755 "$root/deploy/deb/verify-managed.sh" "$stage/usr/share/yrl/verify-managed.sh"
install -m 0644 "$release/SHA256SUMS" "$stage/usr/share/yrl/release-SHA256SUMS"
printf 'yrl-server %s %s %s\n' "$package_version" "$commit" "$bundle_sha" > "$stage/usr/share/yrl/deb-identity"
install -m 0644 "$root/deploy/yrl.env.example" "$stage/usr/share/yrl/yrl.env.example"
install -m 0644 "$root/deploy/systemd/"* "$stage/usr/share/yrl/systemd/"
for name in INSTALL.md; do install -m 0644 "$root/deploy/$name" "$stage/usr/share/doc/yrl-server/$name"; done
for name in RELEASES.md UPDATES.md; do install -m 0644 "$root/docs/$name" "$stage/usr/share/doc/yrl-server/$name"; done
install -m 0644 "$root/LICENSE" "$stage/usr/share/doc/yrl-server/copyright"
python3 - "$release/capabilities/yrld.json" "$root/deploy/deb/preinst" "$stage/DEBIAN/preinst" <<'PY'
import json, pathlib, sys
capabilities = json.loads(pathlib.Path(sys.argv[1]).read_text())
auth = set(capabilities['compiled']['authentication'])
template = pathlib.Path(sys.argv[2]).read_text()
for marker, mechanism in (('@SUPPORTS_OPAQUE@', 'opaque-rfc9807'), ('@SUPPORTS_FIDO@', 'fido2')):
    assert template.count(marker) == 1, f'missing or repeated {marker}'
    template = template.replace(marker, 'yes' if mechanism in auth else 'no')
pathlib.Path(sys.argv[3]).write_text(template)
PY
chmod 0755 "$stage/DEBIAN/preinst"
for name in postinst prerm; do install -m 0755 "$root/deploy/deb/$name" "$stage/DEBIAN/$name"; done
cat > "$stage/DEBIAN/control" <<EOF
Package: yrl-server
Version: $package_version
Section: net
Priority: optional
Architecture: amd64
Maintainer: YRL preview packaging <noreply@localhost>
Depends: libc6 (>= 2.36), libgcc-s1, nftables, systemd, passwd, bash, coreutils, gnupg
Description: YRL isolated server components for Debian 12 preview tests
 Installs five separate systemd services without starting or enabling them.
 Automatic in-place package upgrades and unsigned release activation are disabled.
EOF
python3 - "$stage" <<'PY'
from pathlib import Path
import hashlib,sys
stage=Path(sys.argv[1]);lines=[]
for path in sorted((stage/'usr').rglob('*')):
    if path.is_file() and path.name!='SHA256SUMS':
        lines.append(f'{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(stage)}\n')
(stage/'usr/share/yrl/SHA256SUMS').write_text(''.join(lines))
PY
dpkg-deb --build --root-owner-group "$stage" "$out/yrl-server_${package_version}_amd64.deb"
(cd "$out" && sha256sum "yrl-server_${package_version}_amd64.deb" > SHA256SUMS)
echo "Preview DEB: $out/yrl-server_${package_version}_amd64.deb" >&2
