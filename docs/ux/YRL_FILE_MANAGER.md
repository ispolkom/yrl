# YRL file workspace

Use the YANDI Node theme and the original white/gold mark, paired with the
YANDI Remote Link name. The common layout is a product contract, not a feature
claim for every client:

- Windows and Linux: a compact Files / Terminal / Transfers navigation; two
  independently selected file panes, Device and Server; grouped push/pull
  controls with explicit direction. Make column headers draggable for resizing
  and expose the full selected path and file name without using display text as
  the wire path.
- Android: the same Device / Server / Transfers concepts with one file pane at
  a time, accessible names for every icon, and documents chosen through the
  system picker. Don't require all-files access to imitate the desktop layout.
- Keep a transfer card separate from list selection. Show the file name,
  direction, current phase, progress, speed, approximate time remaining and
  result. Unknown size, late verification, stalls and pending cancellation
  must not show invented estimates. Pause/Resume is absent until the actual
  backend operation supports safe resumption. Never report success from the
  byte count: wait for verification and safe commit.
- Narrow windows, long Cyrillic names, raw non-UTF-8 names, keyboard navigation,
  high contrast, disconnect, cancel, storage exhaustion and conflicts are
  explicit acceptance cases. Don't silently overwrite a file. Show clear
  distinctions between cancelled, failed and outcome unknown.
- The upper status reflects the active account and connected server. Do not
  present both server pins as verified before authenticated checks have passed.

The first Windows delivery covers names/paths and the download status card.
Desktop two-pane browsing, Windows upload, and parity of transfer controls are
separate implementation and installed acceptance steps.
