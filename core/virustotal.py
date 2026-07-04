import hashlib
import json
from pathlib import Path

import requests

from core.models import RuleFlag, UsbDevice

_CONFIG_PATH = Path(__file__).parent.parent / "data" / "config.json"
_CONFIG_DEFAULT = {"virustotal_api_key": ""}

_CLASS_MASS_STORAGE = 0x08
_VT_API = "https://www.virustotal.com/api/v3/files"
_MBR_READ_BYTES = 512


def _load_config() -> dict:
    if not _CONFIG_PATH.exists():
        _CONFIG_PATH.write_text(json.dumps(_CONFIG_DEFAULT, indent=2))
    try:
        return json.loads(_CONFIG_PATH.read_text())
    except Exception:
        return _CONFIG_DEFAULT


def find_block_device(vid: int, pid: int) -> str | None:
    base = Path("/sys/block")
    if not base.is_dir():
        return None
    for entry in base.iterdir():
        device_link = entry / "device"
        if not device_link.exists():
            continue
        try:
            resolved = device_link.resolve()
        except OSError:
            continue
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
            dev_vid = int((usb_dir / "idVendor").read_text().strip(), 16)
            dev_pid = int((usb_dir / "idProduct").read_text().strip(), 16)
        except (ValueError, OSError):
            continue
        if dev_vid == vid and dev_pid == pid:
            return f"/dev/{entry.name}"
    return None


def vt_lookup_hash(api_key: str, sha256: str) -> dict:
    resp = requests.get(
        f"{_VT_API}/{sha256}",
        headers={"x-apikey": api_key},
        timeout=15,
    )
    # 404 means VT has never seen this hash — not inherently suspicious, just unknown.
    if resp.status_code == 404:
        return {}
    resp.raise_for_status()
    return resp.json()


def _hash_device(block_path: str) -> str | None:
    # Hashing only the MBR targets bootkit-style firmware implants rather than
    # trying to scan every file on the device. Full scans would require mounting,
    # which introduces its own risk surface when the device may be hostile.
    try:
        with open(block_path, "rb") as f:
            data = f.read(_MBR_READ_BYTES)
        return hashlib.sha256(data).hexdigest()
    except OSError:
        return None


def check_virustotal(device: UsbDevice) -> list[RuleFlag]:
    if device.device_class != _CLASS_MASS_STORAGE and not any(
        i.class_code == _CLASS_MASS_STORAGE for i in device.interfaces
    ):
        return []

    config = _load_config()
    api_key = config.get("virustotal_api_key", "").strip()
    if not api_key:
        return []

    block_path = find_block_device(device.vid, device.pid)
    if not block_path:
        return []

    sha256 = _hash_device(block_path)
    if not sha256:
        return []

    try:
        result = vt_lookup_hash(api_key, sha256)
    except requests.RequestException:
        return []

    if not result:
        return []

    stats = result.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)

    if malicious > 0 or suspicious > 0:
        return [
            RuleFlag(
                rule_id="VT_MALICIOUS_HASH",
                severity="HIGH",
                description=f"{block_path}: MBR hash {sha256[:16]}... flagged by VirusTotal — {malicious} malicious, {suspicious} suspicious",
            )
        ]
    return []
