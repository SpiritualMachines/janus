import json
from pathlib import Path

import usb.core

from core.models import RuleFlag, UsbDevice

_UVC_GUIDS_PATH = Path(__file__).parent.parent / "data" / "uvc_guids.json"

_CLASS_VIDEO = 0x0E
_SUBCLASS_VIDEO_CONTROL = 0x01
_CS_INTERFACE = 0x24
_VC_EXTENSION_UNIT = 0x06


def _format_guid(b: bytes) -> str:
    # UVC stores GUIDs in Microsoft mixed-endian format: the first three fields
    # (Data1, Data2, Data3) are little-endian, the last two (Data4) are big-endian.
    # Reversing only the first three fields produces the canonical string representation.
    return (
        f"{int.from_bytes(b[0:4], 'little'):08x}-"
        f"{int.from_bytes(b[4:6], 'little'):04x}-"
        f"{int.from_bytes(b[6:8], 'little'):04x}-"
        f"{b[8:10].hex()}-"
        f"{b[10:16].hex()}"
    )


def find_uvc_extension_units(device) -> list[dict]:
    try:
        result = []
        for config in device.configurations():
            for intf in config.interfaces():
                if (
                    intf.bInterfaceClass != _CLASS_VIDEO
                    or intf.bInterfaceSubClass != _SUBCLASS_VIDEO_CONTROL
                ):
                    continue
                extra = intf.extra
                if not extra:
                    continue
                offset = 0
                while offset < len(extra):
                    bLength = extra[offset]
                    if bLength == 0 or offset + bLength > len(extra):
                        break
                    # UVC 1.5 spec table 3-9: VC_EXTENSION_UNIT descriptor is at
                    # minimum 24 bytes. Anything shorter is malformed and skipped.
                    if (
                        extra[offset + 1] == _CS_INTERFACE
                        and extra[offset + 2] == _VC_EXTENSION_UNIT
                        and bLength >= 24
                    ):
                        guid_bytes = extra[offset + 4 : offset + 20]
                        result.append(
                            {
                                "interface": intf.bInterfaceNumber,
                                "guid": _format_guid(guid_bytes),
                                "raw": guid_bytes.hex(),
                            }
                        )
                    offset += bLength
        return result
    except (usb.core.USBError, IndexError):
        return []


def _load_known_guids() -> dict:
    try:
        return json.loads(_UVC_GUIDS_PATH.read_text())
    except Exception:
        return {}


def check_uvc_extension_units(device: UsbDevice) -> list[RuleFlag]:
    if device.device_class != _CLASS_VIDEO and not any(
        i.class_code == _CLASS_VIDEO for i in device.interfaces
    ):
        return []

    # The model layer doesn't hold a reference to the raw pyusb device to keep
    # models serialisable. Re-query by VID:PID — acceptable cost for a check that
    # only runs on video-class devices.
    raw_device = usb.core.find(idVendor=device.vid, idProduct=device.pid)
    if raw_device is None:
        return []

    units = find_uvc_extension_units(raw_device)
    if not units:
        return []

    known = _load_known_guids()
    known_legit = {g.lower() for g in known.get("legitimate", {}).keys()}
    known_suspicious = {g.lower(): v for g, v in known.get("suspicious", {}).items()}

    flags = []
    for unit in units:
        guid = unit["guid"].lower()
        if guid in known_suspicious:
            entry = known_suspicious[guid]
            flags.append(
                RuleFlag(
                    rule_id="UVC_SUSPICIOUS_GUID",
                    severity="HIGH",
                    description=f"Interface {unit['interface']}: known suspicious Extension Unit GUID {unit['guid']} — {entry.get('note', '')}",
                )
            )
        elif guid not in known_legit:
            flags.append(
                RuleFlag(
                    rule_id="UVC_UNKNOWN_GUID",
                    severity="LOW",
                    description=f"Interface {unit['interface']}: unrecognised Extension Unit GUID {unit['guid']} — vendor-specific capability, verify with manufacturer",
                )
            )
    return flags
