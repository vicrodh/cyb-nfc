# CYB NFC Studio

My intention when buying this reader was to start experimenting with RFID/NFC support in my app QBZ (https://github.com/vicrodh/qbz/), inspired by what Qobine does (https://github.com/SofusA/qobine), but I ended up buying junk from AliExpress. A replacement is already on the way, but the frustration made me want to squeeze as much usefulness as possible out of this thing. My recommendation is still: do not buy it; but if you already did and have no better option, this is one way to avoid throwing more e-waste into a drawer.

## What This Is

CYB NFC Studio is an open source, Linux-friendly application for the cheap CYBDZKJ-BSJ / TCC-TSY-TBY NFC reader.

It is a partial rescue project, not a hardware miracle. The reader is not PC/SC, not CCID, and not compatible with normal desktop NFC tooling. This application does not turn it into a proper standards-compliant reader. If you need broad compatibility with existing software, buy a real PC/SC-compatible NFC reader.

What this project tries to provide is a safer and more useful alternative to the suspicious vendor software bundled with the device.

The intended application scope is:

- inspect the connected reader;
- read compatible NTAG/NDEF tags;
- write basic NDEF records, starting with URLs;
- verify tags after writing;
- provide a desktop GUI that can stay minimized to the system tray;
- expose a reusable Rust backend crate;
- later support additional NDEF payloads and diagnostic workflows.

## What This Is Not

This project does not promise:

- universal NFC support;
- PC/SC compatibility;
- support for every tag family;
- reliable behavior with the low-quality tags bundled with the reader;
- cloning protected cards;
- changing factory UIDs;
- bypassing cryptographic authentication;
- replacing a proper NFC reader in professional or security-sensitive workflows.

The cloning boundary must stay explicit. Copying NDEF data or user memory between compatible writable Type 2 tags may be feasible. Cloning protected access cards, secure formats, original amiibo data, or anything requiring cryptographic authentication is not the goal.

## Why This Exists

The device mounts a storage volume containing a `.url` file that points to vendor-provided software. That software is opaque and suspicious enough that using it as the main workflow is not acceptable.

At the same time, the hardware is not completely useless. It can beep, detect compatible tags, read NTAG memory, and write NDEF data once spoken to using its private USB protocol.

This project exists to document that protocol, replace the unsafe workflow, and provide a clean user-facing tool for the subset of NFC operations this reader can realistically perform.

## How It Was Made To Work

Normal NFC tools did not detect the reader because it does not behave like a PC/SC device. USB inspection showed a device like this:

```text
VID:PID       0483:4343
Manufacturer CYBDZKJ-BSJ
Product      TCC-TSY-TBY
Serial       BEGIN-2025
```

The reader exposes a mass-storage interface plus a custom HID/vendor-style interface. Useful communication happens through USB endpoints:

```text
OUT 0x02
IN  0x82
```

By probing the device and comparing responses, a simple frame format was identified:

```text
55 CMD_HI CMD_LO LEN_HI LEN_LO PAYLOAD... CHK_HI CHK_LO
```

One important detail is that the checksum must match the vendor behavior, including what appears to be a bug or at least a non-obvious implementation detail. Reproducing that behavior was required before the device would accept commands reliably.

Known commands so far:

```text
0x0055 beep
0x0083 NTAG info
0x0081 NTAG read
0x0082 NTAG write dump/NDEF
0x0084 format
0x0085 per-page progress
```

A Python probe script was built first to validate the protocol over `libusb`. It can list the device, trigger the beeper, read tag metadata, dump NTAG pages, decode NDEF URLs, write URL records, and report timing information.

Example fast URL read:

```bash
sudo ./cyb_nfc_probe.py \
  --transport libusb \
  ntag-read-url \
  --mode fast \
  --timing
```

Observed timing with a good tag:

```text
full: info=0.231s read_full=1.254s total=1.485s pages=256
fast: info=0.242s read_until_url=0.130s total=0.372s pages=14
```

The fast mode stops after a complete NDEF URL is decoded, which makes it the preferred path for continuous listening.

## Current Status

This repository is a Rust workspace:

```text
crates/cyb-nfc-core
crates/cyb-nfc-slint
```

The planned split is:

- `cyb-nfc-core`: transport, protocol framing, NDEF parsing/encoding, read/write operations, and structured errors;
- `cyb-nfc-slint`: Slint desktop application with tray support and user-facing workflows.

The GUI currently uses the Python probe script as a provisional backend. This keeps the UI work moving while the protocol implementation is migrated into Rust. The final goal is for the GUI to call the Rust backend directly.

The desktop app currently targets:

- Linux desktop usage;
- Slint UI;
- no GTK dependency for tray handling;
- i18n from the start;
- read/listen workflows first;
- write workflows once readback verification is stable.

## Development

```bash
cd cyb-nfc
cargo test --workspace
cargo run -p cyb-nfc-slint
```

If the probe script lives somewhere else:

```bash
CYB_NFC_PROBE=/path/to/cyb_nfc_probe.py cargo run -p cyb-nfc-slint
```

Useful probe commands:

```bash
python3 ./cyb_nfc_probe.py --transport libusb list
python3 ./cyb_nfc_probe.py --transport libusb ntag-read-url --mode fast --timing
python3 ./cyb_nfc_probe.py --transport libusb ntag-write-url 'https://example.com/' --init-ndef --verbose
```

If permissions fail, a `udev` rule for `0483:4343` may be required. It is also possible that another process has already claimed the USB interface.

## Roadmap

Short term:

- move the USB protocol implementation from Python into `cyb-nfc-core`;
- keep the fast read mode as the default for listening;
- show operation timing in the GUI log;
- improve permission diagnostics;
- add reliable write-and-verify for URL records;
- document known-good and known-bad tag types.

Medium term:

- support additional NDEF records such as text, MIME, vCard, Wi-Fi, and raw URI payloads;
- add raw dump export/import for supported tags;
- add safe copy workflows for compatible writable tags;
- provide clearer destructive-operation confirmations;
- package a Linux desktop build;
- test on Raspberry Pi / arm64.

Long term:

- add a background daemon mode;
- expose a stable library API;
- support multiple backend transports where practical;
- optionally support proper PC/SC readers as a separate backend;
- maintain a compatibility matrix for reader firmware, tags, and platforms.

The goal is not to oversell bad hardware. The goal is to be honest about its limits, avoid unsafe vendor software, and make the useful parts of the device accessible from a clean open source tool.
