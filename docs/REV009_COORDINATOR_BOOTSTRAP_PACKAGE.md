# Opt-in Debian bootstrap package

The separate bootstrap-only preview installs
`/usr/libexec/yrl/activation/bootstrap` and its build provenance. It
does not install a systemd unit or maintainer script, change the normal
server package, create trust/selection state, select a coordinator on
install, or start a service. Building the preview is not permission to
install it on the production host.

The build validates the created DEB's data and control archives before
assigning its final filename and checksum. Only the checker, its three
accompanying documentation files, and required directories are accepted.
The control archive contains only package metadata. Entry type, ownership,
and modes are checked without extraction or execution. This is a package
boundary check, not a signature or installed generation-admission guarantee.

Build on Debian 12 with the locked offline Cargo cache:

```sh
deploy/build-bootstrap-preview.sh NEW-OUTPUT-DIRECTORY
```

The packaged entry point supports `check-selection`, which accepts no
paths or authority from its invocation. A separately managed, OS-owned
read-only view of `/etc/yrl/bootstrap-selection.pins` supplies the exact
installation, selector and independently verified release pins. Its
existing canonical-envelope format is `YRL-BOOTSTRAP-AUTHORITY-1` with
`selector` and `release` objects. `/etc/yrl/release-trust` supplies the
existing trust policy. Each fixed slot directory contains its own
coordinator executable and immutable signed carrier at `slot-a/release`
or `slot-b/release` below `/usr/libexec/yrl/activation`. The two
independently pinned selection files choose one slot; the checker
reads only that slot's carrier. Missing metadata in the selected slot
does not fall back to another slot or to `/opt/yrl/current`. Keep the old
slot's signed carrier as well as its executable until compatible
recovery has been independently confirmed.

The separate `check-layout` observation additionally checks the already
provisioned layout and both pinned locks through their read-only views.
It does not create, repair or initialize them, and is not required for
pre-provisioning `check-selection`. Missing or invalid inputs result in
code 78 and no action. The no-command entry point exits 64. Neither
successful check dispatches, marks READY or grants admission. To
prevent testing provisioning from appearing to establish trust, this
package does not include any fixture pins, signing material, selector
writer or service template. See the separate
[bootstrap deployment threat review](REV009_COORDINATOR_BOOTSTRAP_DEPLOYMENT_REVIEW.md)
for those installed requirements.

Before the per-slot carrier change, exact commit 35262ca7b5f02144f7e5c1b4953ef51ec6a1e1a2 produced the Debian 12
preview DEB SHA-256 was fb1233892b2ed6a1c74d35dcb098f8ada721c09bd31e18f30ec6a26a04b0aab5. Archive extraction confirmed
four payload files and no scripts or service units. The extracted entry
point denied absent authority (78) and execution with no command (64).
With the exact bootstrap payload in the disconnected Debian fixture,
the selected synthetic signed image was accepted through read-only
trust and artifact mounts. The same fixture denied a writable authority
view, a writable trust submount and a missing second selection copy.
The recorded bytes were unchanged. The package was not installed and
the synthetic coordinator was not executed. The guest fixture was
removed and the guest powered off with unchanged domain XML and empty
bridge.

The selector tests at exact commit
9ede25b7d4712e2865ae2ba786f74606e8ab0f9a passed 2/2 in debug and in
release. The first targeted build failed only in the temporary-path
borrow in the test fixture, and that transcript is retained separately.

At exact combined commit 2e11771a38717736ae06fc97ed9151555a40e9f8 the default-feature release workspace
library regression passed **405 tests, 0 failed, 26 ignored**.
This checks that integrating the opt-in checker and selector does not
change default package behavior; it does not install or activate any
managed services.

The unsigned DEB listed above was rebuilt from a second clean checkout
of the same source, with the same locked toolchain and offline cache,
and compared byte-for-byte. The digests and complete archive matched.
This verifies repeatability on this Debian host, not independent
cross-host reproducibility or a release signature.

Real dpkg also installed and purged the same 35262ca preview in a
temporary alternate root of the disconnected Debian guest. The
private package database used records of its two runtime dependencies
but did not install those dependencies into that root; the executable
was run using the guest runtime. The package reached installed status,
its entry point refused missing authority (78), and purge removed it.
The guest's actual package database and canonical bootstrap path
were unchanged. The alternate root was removed, and the guest shut
down with original XML and its bridge empty. This is package lifecycle
evidence, not a fully installed YRL service acceptance.

At exact commit 303536b0c59296071bf24dd9fa948aa9693cef79 the per-slot carrier DEB SHA-256 was 2ded08f2af71541605216f0120b2ceeeb7a8b39d0f4bbb056cce13ba779d3448.
The actual extracted bootstrap passed all five checks in disconnected
Debian, including refusal when the selected slot lacked its carrier
while the other slot still had a complete authentic fixture carrier.
The package was not installed, neither coordinator image was invoked,
and the guest was shut down with its original XML and empty bridge.

At exact combined commit 22e206d08e39ce4270870204429533ceb551c3ce the isolated default release workspace
library regression passed **411 tests, 0 failed, 27 ignored**.
The bootstrap-only DEB from the same commit had SHA-256 77aeeb1a27ff9d692fff55f6690f166bc99dc1555036cb2c8177fee4b2bde896.
Its extracted binary passed all five per-slot carrier checks in the
disconnected Debian guest. This is not package installation or
managed role acceptance. The guest was cleaned and stopped with
unchanged original XML and empty bridge.
