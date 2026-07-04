from pathlib import Path

DEFAULT_IDS_PATH = Path("/usr/share/hwdata/usb.ids")


def load_ids(path: Path = DEFAULT_IDS_PATH) -> dict:
    ids: dict = {}
    current_vid: int | None = None
    try:
        # errors="replace" because some vendor name strings in the file contain
        # non-UTF-8 bytes, particularly in older entries with accented characters.
        with path.open(encoding="utf-8", errors="replace") as f:
            for line in f:
                if not line.strip() or line.startswith("#"):
                    continue
                if not line.startswith("\t"):
                    parts = line.split(None, 1)
                    # usb.ids also contains AT command, HID class, and language code
                    # sections with non-hex leading tokens. The 4-char length guard
                    # filters them without needing to track section headers.
                    if len(parts) == 2 and len(parts[0]) == 4:
                        try:
                            current_vid = int(parts[0], 16)
                            ids[current_vid] = {
                                "name": parts[1].strip(),
                                "products": {},
                            }
                        except ValueError:
                            current_vid = None
                elif current_vid is not None:
                    stripped = line.strip()
                    parts = stripped.split(None, 1)
                    if len(parts) == 2 and len(parts[0]) == 4:
                        try:
                            pid = int(parts[0], 16)
                            ids[current_vid]["products"][pid] = parts[1].strip()
                        except ValueError:
                            pass
    except FileNotFoundError:
        pass
    return ids


def lookup_vendor(ids: dict, vid: int) -> str | None:
    entry = ids.get(vid)
    return entry["name"] if entry else None


def lookup_product(ids: dict, vid: int, pid: int) -> str | None:
    entry = ids.get(vid)
    if not entry:
        return None
    return entry["products"].get(pid)
