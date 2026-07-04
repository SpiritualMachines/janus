from pathlib import Path

from core.models import RuleFlag, UsbDevice

_TYPE_MAIN = 0
_TYPE_GLOBAL = 1
_TYPE_LOCAL = 2

_TAG_USAGE_PAGE = 0
_TAG_USAGE = 0
_TAG_OUTPUT = 9

_PAGE_GENERIC_DESKTOP = 0x01
_USAGE_KEYBOARD = 0x06
_USAGE_MOUSE = 0x02

# Genuine boot-class keyboards typically run 60-100+ bytes once you account for
# modifier bits, LED output, key array, and consumer page entries. Attack tools
# like Rubber Ducky use the absolute minimum to satisfy the OS — usually under 20.
# 30 bytes gives comfortable headroom while staying well below any real keyboard.
_STUB_THRESHOLD = 30


def parse_descriptor_items(data: bytes) -> list[dict]:
    items = []
    i = 0
    while i < len(data):
        prefix = data[i]
        i += 1
        if prefix == 0xFE:
            if i < len(data):
                i += data[i] + 1
            continue
        tag = (prefix >> 4) & 0xF
        type_ = (prefix >> 2) & 0x3
        size = [0, 1, 2, 4][prefix & 0x3]
        if i + size > len(data):
            break
        value = (
            0
            if size == 0
            else int.from_bytes(data[i : i + size], byteorder="little", signed=True)
        )
        i += size
        items.append({"tag": tag, "type": type_, "value": value})
    return items


def find_hidraw_devices() -> list[dict]:
    results = []
    base = Path("/sys/class/hidraw")
    if not base.is_dir():
        return results
    for entry in base.iterdir():
        if not entry.is_symlink():
            continue
        resolved = entry.resolve()
        usb_dir = next(
            (
                p
                for p in resolved.parents
                if (p / "idVendor").is_file() and (p / "idProduct").is_file()
            ),
            None,
        )
        if not usb_dir:
            continue
        try:
            vid = int((usb_dir / "idVendor").read_text().strip(), 16)
            pid = int((usb_dir / "idProduct").read_text().strip(), 16)
        except (ValueError, OSError):
            continue
        results.append(
            {
                "hidraw": f"/dev/{entry.name}",
                "vid": vid,
                "pid": pid,
                # resolved is .../hidraw/hidrawN — two levels up is the HID interface
                # directory where the kernel exposes the report_descriptor sysfs file.
                "report_descriptor": resolved.parent.parent / "report_descriptor",
            }
        )
    return results


def _read_descriptor(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except OSError:
        return None


def _analyse_descriptor(hidraw_path: str, data: bytes) -> list[RuleFlag]:
    flags = []
    items = parse_descriptor_items(data)

    current_page = 0
    has_keyboard = False
    has_mouse = False
    has_output = False

    for item in items:
        if item["type"] == _TYPE_GLOBAL and item["tag"] == _TAG_USAGE_PAGE:
            current_page = item["value"] & 0xFFFF
        elif item["type"] == _TYPE_LOCAL and item["tag"] == _TAG_USAGE:
            # Mask to 16 bits — the parser uses signed ints and large usage IDs
            # (e.g. 0xFFFF consumer controls) come back negative without this.
            usage = item["value"] & 0xFFFF
            if current_page == _PAGE_GENERIC_DESKTOP:
                if usage == _USAGE_KEYBOARD:
                    has_keyboard = True
                elif usage == _USAGE_MOUSE:
                    has_mouse = True
        elif item["type"] == _TYPE_MAIN and item["tag"] == _TAG_OUTPUT:
            has_output = True

    # Only flag stub descriptors on devices claiming to be keyboards or mice —
    # vendor HID devices (hub controllers, etc.) legitimately use short descriptors
    if (has_keyboard or has_mouse) and len(data) < _STUB_THRESHOLD:
        flags.append(
            RuleFlag(
                rule_id="HID_STUB_DESCRIPTOR",
                severity="HIGH",
                description=f"{hidraw_path}: descriptor is {len(data)} bytes — suspiciously minimal for a real keyboard/mouse",
            )
        )

    if has_keyboard and has_mouse:
        flags.append(
            RuleFlag(
                rule_id="HID_COMBINED_KEYBOARD_MOUSE",
                severity="HIGH",
                description=f"{hidraw_path}: descriptor declares both keyboard and mouse — common shortcut in attack tools",
            )
        )

    # Real keyboards always declare an Output report for CapsLock/NumLock/ScrollLock LEDs
    if has_keyboard and not has_output:
        flags.append(
            RuleFlag(
                rule_id="HID_KEYBOARD_NO_LED",
                severity="MEDIUM",
                description=f"{hidraw_path}: keyboard with no Output report — real keyboards declare LED indicators",
            )
        )

    return flags


def check_hid_descriptors(device: UsbDevice) -> list[RuleFlag]:
    matches = [
        d
        for d in find_hidraw_devices()
        if d["vid"] == device.vid and d["pid"] == device.pid
    ]
    if not matches:
        return []

    flags = []
    for hid_dev in matches:
        data = _read_descriptor(hid_dev["report_descriptor"])
        if data is None:
            continue
        flags += _analyse_descriptor(hid_dev["hidraw"], data)
    return flags
