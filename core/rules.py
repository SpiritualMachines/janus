import json
from pathlib import Path

from core.hid import check_hid_descriptors
from core.models import AssessmentResult, RuleFlag, UsbDevice
from core.uvc import check_uvc_extension_units
from core.virustotal import check_virustotal

_KNOWN_BAD_PATH = Path(__file__).parent.parent / "data" / "known_bad.json"
_WHITELIST_PATH = Path(__file__).parent.parent / "data" / "whitelist.json"

_WHITELIST_DEFAULT = {
    "comment": "User whitelist. VIDs and PIDs in decimal. Add trusted devices to 'devices'; add rule IDs to 'suppressed_rules' to silence globally.",
    "devices": [],
    "suppressed_rules": [],
}

# USB interface class codes
CLASS_HID = 0x03
CLASS_MASS_STORAGE = 0x08
CLASS_CDC = 0x02
CLASS_CDC_DATA = 0x0A
CLASS_VIDEO = 0x0E
CLASS_AUDIO = 0x01
CLASS_HUB = 0x09
CLASS_VENDOR_SPECIFIC = 0xFF

# Device types where unexpected interfaces are flagged
# Maps declared device class to the set of interface classes that are acceptable
_EXPECTED_INTERFACES: dict[int, set[int]] = {
    CLASS_VIDEO: {CLASS_VIDEO, CLASS_AUDIO},  # webcam: video + optional mic
    CLASS_AUDIO: {CLASS_AUDIO},
    CLASS_MASS_STORAGE: {CLASS_MASS_STORAGE},
    CLASS_HUB: {CLASS_HUB},
}

# Maximum expected interface count per device class.
# Composite (0x00) and vendor-specific (0xFF) devices are excluded — no reliable bound.
_MAX_INTERFACES: dict[int, int] = {
    CLASS_HID: 4,  # keyboard + consumer control + vendor + 1 spare
    CLASS_AUDIO: 4,  # control + streaming in + streaming out + 1 spare
    CLASS_VIDEO: 6,  # video control + video streaming + audio control + audio streaming + 2 spare
    CLASS_MASS_STORAGE: 2,
    # CLASS_HUB excluded — multi-TT hubs legitimately have 2 interfaces; unexpected
    # interface classes on hubs are already caught by check_unexpected_interfaces
}

# HID subclass/protocol values for boot-class input devices
_HID_BOOT_SUBCLASS = 1
_HID_PROTOCOL_KEYBOARD = 1
_HID_PROTOCOL_MOUSE = 2


def _load_known_bad() -> dict:
    try:
        return json.loads(_KNOWN_BAD_PATH.read_text())
    except Exception:
        return {}


def _load_whitelist() -> dict:
    if not _WHITELIST_PATH.exists():
        _WHITELIST_PATH.write_text(json.dumps(_WHITELIST_DEFAULT, indent=2))
    try:
        return json.loads(_WHITELIST_PATH.read_text())
    except Exception:
        return _WHITELIST_DEFAULT


# Whitelist is re-read on every assessment rather than cached so that edits made
# while monitor mode is running take effect without restarting the process.


def check_known_bad(device: UsbDevice, known_bad: dict) -> list[RuleFlag]:
    flags = []

    vid_str = str(device.vid)
    if vid_str in known_bad.get("vendors", {}):
        entry = known_bad["vendors"][vid_str]
        product_name = entry.get("products", {}).get(str(device.pid), "unknown product")
        flags.append(
            RuleFlag(
                rule_id="KNOWN_BAD_VID",
                severity="HIGH",
                description=f"VID {device.vid:#06x} belongs to {entry['name']} ({entry.get('note', '')}): {product_name}",
            )
        )
        # Every product from a known-bad vendor is suspect — no point running
        # the individual VID:PID check against the same device.
        return flags

    for entry in known_bad.get("devices", []):
        if entry["vid"] == device.vid and entry["pid"] == device.pid:
            flags.append(
                RuleFlag(
                    rule_id="KNOWN_BAD_VIDPID",
                    severity="HIGH",
                    description=f"Known malicious VID:PID {device.vid:#06x}:{device.pid:#06x} — {entry['name']}: {entry.get('note', '')}",
                )
            )

    return flags


def check_hid_emulator(device: UsbDevice) -> list[RuleFlag]:
    # A pure-HID device (keyboard, mouse, gamepad) legitimately uses boot-protocol SubClass=1.
    # Only flag when boot-protocol HID coexists with non-HID interfaces — that is the BadUSB pattern.
    if not any(i.class_code != CLASS_HID for i in device.interfaces):
        return []
    flags = []
    for intf in device.interfaces:
        if intf.class_code != CLASS_HID:
            continue
        if (
            intf.subclass_code == _HID_BOOT_SUBCLASS
            and intf.protocol_code == _HID_PROTOCOL_KEYBOARD
        ):
            flags.append(
                RuleFlag(
                    rule_id="HID_KEYBOARD_EMULATOR",
                    severity="HIGH",
                    description=f"Interface {intf.number}: HID boot keyboard (SubClass=1, Protocol=1) alongside non-HID interfaces",
                )
            )
        elif (
            intf.subclass_code == _HID_BOOT_SUBCLASS
            and intf.protocol_code == _HID_PROTOCOL_MOUSE
        ):
            flags.append(
                RuleFlag(
                    rule_id="HID_MOUSE_EMULATOR",
                    severity="HIGH",
                    description=f"Interface {intf.number}: HID boot mouse (SubClass=1, Protocol=2) alongside non-HID interfaces",
                )
            )
    return flags


def check_unexpected_interfaces(device: UsbDevice) -> list[RuleFlag]:
    flags = []
    expected = _EXPECTED_INTERFACES.get(device.device_class)
    if expected is None:
        return flags  # no opinion on this device class

    for intf in device.interfaces:
        if intf.class_code == CLASS_VENDOR_SPECIFIC:
            continue
        if intf.class_code not in expected:
            label = _class_label(intf.class_code)
            flags.append(
                RuleFlag(
                    rule_id="UNEXPECTED_INTERFACE_CLASS",
                    severity="HIGH",
                    description=f"Interface {intf.number}: unexpected class {label} ({intf.class_code:#04x}) on device class {device.device_class:#04x}",
                )
            )
    return flags


def check_hid_on_non_hid(device: UsbDevice) -> list[RuleFlag]:
    flags = []
    # Composite devices (0x00) define class at the interface level, so a HID interface
    # is expected and normal. Vendor-specific devices may use HID for proprietary control
    # channels. Only flag when the device-level class is something unrelated to HID.
    if device.device_class in (CLASS_HID, 0x00, CLASS_VENDOR_SPECIFIC):
        return flags
    for intf in device.interfaces:
        if intf.class_code == CLASS_HID:
            flags.append(
                RuleFlag(
                    rule_id="HID_ON_NON_HID_DEVICE",
                    severity="HIGH",
                    description=f"Interface {intf.number}: HID interface on device declared as class {device.device_class:#04x}",
                )
            )
    return flags


def check_mass_storage_on_non_storage(device: UsbDevice) -> list[RuleFlag]:
    flags = []
    if device.device_class in (CLASS_MASS_STORAGE, 0x00, CLASS_VENDOR_SPECIFIC):
        return flags
    for intf in device.interfaces:
        if intf.class_code == CLASS_MASS_STORAGE:
            flags.append(
                RuleFlag(
                    rule_id="MASS_STORAGE_ON_NON_STORAGE",
                    severity="HIGH",
                    description=f"Interface {intf.number}: mass storage interface on device declared as class {device.device_class:#04x}",
                )
            )
    return flags


def check_network_interface(device: UsbDevice) -> list[RuleFlag]:
    flags = []
    for intf in device.interfaces:
        if intf.class_code in (CLASS_CDC, CLASS_CDC_DATA):
            flags.append(
                RuleFlag(
                    rule_id="NETWORK_INTERFACE",
                    severity="HIGH",
                    description=f"Interface {intf.number}: CDC/network interface ({intf.class_code:#04x}) — potential rogue network adapter",
                )
            )
    return flags


def check_interface_count(device: UsbDevice) -> list[RuleFlag]:
    max_count = _MAX_INTERFACES.get(device.device_class)
    if max_count is None:
        return []
    count = len(device.interfaces)
    if count > max_count:
        return [
            RuleFlag(
                rule_id="EXCESS_INTERFACES",
                severity="MEDIUM",
                description=f"{count} interfaces on device class {device.device_class:#04x} (expected at most {max_count})",
            )
        ]
    return []


def check_serial_absent(device: UsbDevice) -> list[RuleFlag]:
    # Only flag serial absence for device classes that normally carry one
    flaggable_classes = {CLASS_VIDEO, CLASS_AUDIO, CLASS_MASS_STORAGE}
    if device.device_class not in flaggable_classes and 0x00 not in flaggable_classes:
        return []
    if device.serial is None or device.serial == "":
        return [
            RuleFlag(
                rule_id="SERIAL_ABSENT",
                severity="LOW",
                description="No serial number present — many cheap BadUSB devices omit iSerial",
            )
        ]
    return []


def _class_label(code: int) -> str:
    labels = {
        CLASS_HID: "HID",
        CLASS_MASS_STORAGE: "Mass Storage",
        CLASS_CDC: "CDC",
        CLASS_CDC_DATA: "CDC-Data",
        CLASS_VIDEO: "Video",
        CLASS_AUDIO: "Audio",
        CLASS_HUB: "Hub",
        CLASS_VENDOR_SPECIFIC: "Vendor-Specific",
    }
    return labels.get(code, f"Unknown({code:#04x})")


def trust_device(vid: int, pid: int, note: str = "") -> bool:
    whitelist = _load_whitelist()
    devices = whitelist.setdefault("devices", [])
    if any(e.get("vid") == vid and e.get("pid") == pid for e in devices):
        return False  # already trusted
    entry: dict = {"vid": vid, "pid": pid}
    if note:
        entry["note"] = note
    devices.append(entry)
    _WHITELIST_PATH.write_text(json.dumps(whitelist, indent=2))
    return True


def assess_device(device: UsbDevice) -> AssessmentResult:
    whitelist = _load_whitelist()

    trusted = whitelist.get("devices", [])
    if any(e.get("vid") == device.vid and e.get("pid") == device.pid for e in trusted):
        return AssessmentResult(device=device, flags=[])

    suppressed = set(whitelist.get("suppressed_rules", []))

    known_bad = _load_known_bad()
    flags: list[RuleFlag] = []
    flags += check_known_bad(device, known_bad)
    flags += check_hid_emulator(device)
    flags += check_unexpected_interfaces(device)
    flags += check_interface_count(device)
    flags += check_hid_on_non_hid(device)
    flags += check_mass_storage_on_non_storage(device)
    flags += check_network_interface(device)
    flags += check_serial_absent(device)
    if device.device_class == CLASS_HID or any(
        i.class_code == CLASS_HID for i in device.interfaces
    ):
        flags += check_hid_descriptors(device)
    if device.device_class == CLASS_VIDEO or any(
        i.class_code == CLASS_VIDEO for i in device.interfaces
    ):
        flags += check_uvc_extension_units(device)
    flags += check_virustotal(device)

    if suppressed:
        flags = [f for f in flags if f.rule_id not in suppressed]

    return AssessmentResult(device=device, flags=flags)


def assess_all(devices: list[UsbDevice]) -> list[AssessmentResult]:
    return [assess_device(d) for d in devices]
