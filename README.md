# Janus

USB device security assessment tool for Linux. Enumerates connected USB devices, parses descriptors, and flags BadUSB indicators and anomalous interface configurations.

**Version:** 0.1.0  
**Requires:** Python 3.14, libusb, root access for raw descriptor reads

---

## What it checks

- Interface class audit — HID, mass storage, or CDC/network on devices that should not have them
- HID SubClass/Protocol — keyboard/mouse emulator detection
- HID report descriptor analysis — stub descriptors, combined keyboard/mouse, missing LED output report
- UVC Extension Unit GUID logging — flags unknown or suspicious vendor extension GUIDs on webcams
- VID:PID lookup against the `usb.ids` database
- Descriptor consistency — declared device class vs. actual interface set
- Known bad VID:PID list (Hak5 Rubber Ducky and similar)
- Serial number absence heuristic
- Unexpected interface count for declared device type
- VirusTotal MBR hash lookup for mass storage devices (requires API key)

---

## Installation

```bash
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Requires `libusb` on the host:

```bash
sudo dnf install libusb-devel
```

---

## Usage

```bash
sudo venv/bin/python janus.py
```

Root is required for full descriptor access. Running without root will enumerate devices but skip raw descriptor checks.

> **Note:** `sudo python janus.py` will fail if a virtualenv is active — `sudo` does not inherit the venv. Use the full path to the venv interpreter as shown above.

| Flag | Description |
|---|---|
| `--flags-only` | Suppress clean devices; show only flagged |
| `--json FILE` | Export full results to a JSON file |
| `--monitor` | Watch for USB plug/unplug events and assess each new device |
| `--trust VID:PID` | Add a device to the whitelist by hex VID:PID |
| `--note TEXT` | Label for the trusted device (used with `--trust`) |
| `--capture VID:PID` | Capture USB traffic for a device via usbmon to a pcap file |
| `--duration SECONDS` | Capture duration in seconds (default: 30, used with `--capture`) |
| `--vt-key KEY` | Set VirusTotal API key (saved to `data/config.json`) |

### Whitelisting a device

```bash
sudo venv/bin/python janus.py --trust 046d:c339
sudo venv/bin/python janus.py --trust 046d:c339 --note "Logitech PRO keyboard"
```

Without `--note`, the label is auto-populated from the live device if it is currently connected. Whitelist is stored in `data/whitelist.json` (gitignored) and created on first run.

### USB traffic capture

```bash
sudo venv/bin/python janus.py --capture 046d:c339 --duration 60
```

Requires debugfs mounted: `sudo mount -t debugfs none /sys/kernel/debug`. Output saved to `capture_<vid>_<pid>_<timestamp>.pcap` in the current directory. Ctrl+C stops the capture early and flushes the file cleanly.

### VirusTotal integration

```bash
sudo venv/bin/python janus.py --vt-key YOUR_API_KEY
```

Once set, mass storage devices are automatically checked on each scan. The MBR (first 512 bytes) of the block device is hashed and looked up against the VirusTotal database. API key is stored in `data/config.json` (gitignored).

---

## Output

Results are printed to stdout. Each device is listed with its VID:PID, declared class, and any flags raised. A summary verdict (PASS / FLAG) is given per device.
