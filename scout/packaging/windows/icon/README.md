# vulna.ico

The tray icon and the Add/Remove Programs icon, built from `brand/vulna-mark.png`
— the shield mark the brand guide designates for "app header, favicons, avatars".

It is committed rather than generated at build time so a Windows build box needs
no image tooling. Regenerate it only when the mark itself changes:

```bash
# From the repository root, on macOS:
sips -p 512 512 brand/vulna-mark.png --out /tmp/square.png
for s in 16 32 48 64 128 256; do sips -z $s $s /tmp/square.png --out /tmp/icon-$s.png; done
python3 scout/packaging/windows/icon/build-ico.py
```

The mark is 512x483, so it is padded to a square before resizing. Scaling it to
fit a square instead would distort the shield.

Six sizes are packed — 16 through 256 — because Windows picks per context and per
DPI: 16 in the notification area, larger in Programs and Features and on a
high-DPI display. A single-size icon looks correct in one place and blurred
everywhere else.
