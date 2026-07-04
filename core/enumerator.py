import usb.core
import usb.util

from core.ids import DEFAULT_IDS_PATH, load_ids, lookup_product, lookup_vendor
from core.models import UsbDevice, UsbEndpoint, UsbInterface

# Module-level cache — usb.ids is ~1MB and takes a noticeable amount of time to parse.
# Loading it once per process is fine; the file doesn't change at runtime.
_ids: dict = {}


def _get_ids() -> dict:
    global _ids
    if not _ids:
        _ids = load_ids(DEFAULT_IDS_PATH)
    return _ids


_TRANSFER_TYPES = {0: "Control", 1: "Isochronous", 2: "Bulk", 3: "Interrupt"}
_SPEEDS = {
    0: "Unknown",
    1: "Low (1.5Mbps)",
    2: "Full (12Mbps)",
    3: "High (480Mbps)",
    4: "Super (5Gbps)",
    5: "Super+ (10Gbps)",
}


def _parse_endpoint(ep) -> UsbEndpoint:
    transfer_type = _TRANSFER_TYPES.get(
        usb.util.endpoint_type(ep.bmAttributes), "Unknown"
    )
    direction = (
        "IN"
        if usb.util.endpoint_direction(ep.bEndpointAddress) == usb.util.ENDPOINT_IN
        else "OUT"
    )
    return UsbEndpoint(
        address=ep.bEndpointAddress,
        transfer_type=transfer_type,
        direction=direction,
    )


def _parse_interface(intf) -> UsbInterface:
    endpoints = [_parse_endpoint(ep) for ep in intf]
    return UsbInterface(
        number=intf.bInterfaceNumber,
        class_code=intf.bInterfaceClass,
        subclass_code=intf.bInterfaceSubClass,
        protocol_code=intf.bInterfaceProtocol,
        endpoints=endpoints,
    )


def _read_string(dev, index: int) -> str:
    if index == 0:
        return ""
    try:
        return usb.util.get_string(dev, index)
    except Exception:
        # pyusb raises USBError, ValueError, and occasionally ctypes errors depending
        # on the device state and kernel driver. Catching broadly is intentional here.
        return ""


def enumerate_devices() -> list[UsbDevice]:
    devices = []
    for dev in usb.core.find(find_all=True):
        try:
            cfg = dev.get_active_configuration()
        except usb.core.USBError:
            # device may require root or be in a transitional state
            cfg = None

        interfaces = []
        if cfg is not None:
            for intf in cfg:
                interfaces.append(_parse_interface(intf))

        ids = _get_ids()
        # String descriptors require root on most Linux kernels. Fall back to usb.ids
        # so we still get useful labels when running without elevated privileges.
        manufacturer = (
            _read_string(dev, dev.iManufacturer)
            or lookup_vendor(ids, dev.idVendor)
            or ""
        )
        product = (
            _read_string(dev, dev.iProduct)
            or lookup_product(ids, dev.idVendor, dev.idProduct)
            or ""
        )
        # Only attempt serial read if iSerialNumber index is non-zero. A zero index
        # means the descriptor field is absent, which is distinct from an unreadable one.
        serial_raw = _read_string(dev, dev.iSerialNumber) if dev.iSerialNumber else None

        devices.append(
            UsbDevice(
                bus=dev.bus,
                address=dev.address,
                vid=dev.idVendor,
                pid=dev.idProduct,
                device_class=dev.bDeviceClass,
                device_subclass=dev.bDeviceSubClass,
                device_protocol=dev.bDeviceProtocol,
                manufacturer=manufacturer,
                product=product,
                serial=serial_raw or None,
                speed=_SPEEDS.get(dev.speed, "Unknown"),
                interfaces=interfaces,
            )
        )

    return devices
