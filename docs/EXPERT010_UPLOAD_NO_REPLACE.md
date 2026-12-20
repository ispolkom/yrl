# Upload creation without silent replacement (preview proposal)

Legacy PUT publishes by ordinary rename after verifying the staged bytes.
This can replace an existing regular file, and a client-side destination
check is not a guarantee against a file appearing during transfer.

In this branch the final publication uses the existing atomic no-replace
primitive from the filesystem MOVE operation. A collision, including an
existing symlink, is refused. The existing error frame carries the
existing E_EXISTS value. No protocol layout, credentials, permissions,
hashing or durability barrier are changed. A filesystem without the
required primitive fails closed rather than replacing an existing entry.

This changes intentional legacy PUT-overwrite behavior too. Do not deploy
as a drop-in update for overwrite workflows until reviewed. An existing
older server is not protected by an updated client. No release, installed
test or complete REV-009 acceptance is implied by these local tests.
