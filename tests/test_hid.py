from core.hid import _analyse_descriptor

# Minimal HID descriptor items used to build test cases:
#   05 01       Usage Page (Generic Desktop)
#   09 06       Usage (Keyboard)
#   09 02       Usage (Mouse)
#   a1 01       Collection (Application)
#   75 01       Report Size (1)
#   95 08       Report Count (8)
#   05 07       Usage Page (Keyboard/Keypad)
#   19 e0       Usage Minimum (0xe0)
#   29 e7       Usage Maximum (0xe7)
#   15 00       Logical Minimum (0)
#   25 01       Logical Maximum (1)
#   81 02       Input (Data, Variable, Absolute)
#   91 02       Output (Data, Variable, Absolute)  <- LED report
#   c0          End Collection

_USAGE_PAGE_DESKTOP = bytes([0x05, 0x01])
_USAGE_KEYBOARD = bytes([0x09, 0x06])
_USAGE_MOUSE = bytes([0x09, 0x02])
_COLLECTION = bytes([0xA1, 0x01])
_END_COLLECTION = bytes([0xC0])
_INPUT = bytes([0x81, 0x02])
_OUTPUT = bytes([0x91, 0x02])
_PADDING = bytes(
    [0x75, 0x01, 0x95, 0x08, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00, 0x25, 0x01]
)
# 6KRO key array — standard second Input block on real keyboards
_KEY_ARRAY = bytes(
    [
        0x95,
        0x06,
        0x75,
        0x08,
        0x15,
        0x00,
        0x25,
        0x65,
        0x05,
        0x07,
        0x19,
        0x00,
        0x29,
        0x65,
        0x81,
        0x00,
    ]
)


def _make_keyboard(with_output: bool = True, pad: bool = True) -> bytes:
    body = _USAGE_PAGE_DESKTOP + _USAGE_KEYBOARD + _COLLECTION
    if pad:
        body += _PADDING + _INPUT + _KEY_ARRAY
    else:
        body += _INPUT
    if with_output:
        body += _OUTPUT
    body += _END_COLLECTION
    return body


def _make_combined_keyboard_mouse(pad: bool = True) -> bytes:
    body = _USAGE_PAGE_DESKTOP + _USAGE_KEYBOARD + _USAGE_MOUSE + _COLLECTION
    if pad:
        body += _PADDING
    body += _INPUT + _OUTPUT + _END_COLLECTION
    return body


def _rule_ids(data: bytes) -> set[str]:
    return {f.rule_id for f in _analyse_descriptor("/dev/hidraw0", data)}


def test_stub_keyboard_flagged():
    data = (
        _USAGE_PAGE_DESKTOP + _USAGE_KEYBOARD + _COLLECTION + _INPUT + _END_COLLECTION
    )
    assert len(data) < 30
    assert "HID_STUB_DESCRIPTOR" in _rule_ids(data)


def test_stub_non_keyboard_not_flagged():
    # Short descriptor with no keyboard/mouse usage — vendor HID device
    data = bytes([0x06, 0x00, 0xFF, 0x09, 0x01, 0xA1, 0x01, 0x81, 0x02, 0xC0])
    assert len(data) < 30
    assert "HID_STUB_DESCRIPTOR" not in _rule_ids(data)


def test_full_keyboard_no_stub():
    data = _make_keyboard(with_output=True, pad=True)
    assert len(data) >= 30
    assert "HID_STUB_DESCRIPTOR" not in _rule_ids(data)


def test_keyboard_no_led_flagged():
    data = _make_keyboard(with_output=False, pad=True)
    assert "HID_KEYBOARD_NO_LED" in _rule_ids(data)


def test_keyboard_with_led_no_flag():
    data = _make_keyboard(with_output=True, pad=True)
    assert "HID_KEYBOARD_NO_LED" not in _rule_ids(data)


def test_combined_keyboard_mouse_flagged():
    data = _make_combined_keyboard_mouse(pad=True)
    assert "HID_COMBINED_KEYBOARD_MOUSE" in _rule_ids(data)


def test_mouse_only_no_combined_flag():
    data = (
        _USAGE_PAGE_DESKTOP
        + _USAGE_MOUSE
        + _COLLECTION
        + _PADDING
        + _INPUT
        + _END_COLLECTION
    )
    assert "HID_COMBINED_KEYBOARD_MOUSE" not in _rule_ids(data)


def test_empty_descriptor_no_crash():
    assert _rule_ids(bytes()) == set()


def test_malformed_descriptor_no_crash():
    assert _rule_ids(bytes([0xFF, 0x00, 0xAB])) == set()
