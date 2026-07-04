import time

import pyudev

from core.enumerator import enumerate_devices


def run_monitor(assess_fn, print_fn):
    ctx = pyudev.Context()
    monitor = pyudev.Monitor.from_netlink(ctx)
    monitor.filter_by(subsystem="usb", device_type="usb_device")

    # Track by (bus, address) rather than VID:PID so two identical devices on the
    # same host can be distinguished. Addresses are reassigned on each connection,
    # which is fine — we only need stable identity within a single monitor session.
    known_devices = {(int(d.bus), int(d.address)) for d in enumerate_devices()}

    print("Janus monitor active — press Ctrl+C to stop")

    # Using poll() rather than iterating directly over monitor because pyudev's
    # iterator changed its return type across versions (Device vs tuple). poll()
    # has a consistent interface.
    monitor.start()
    try:
        while True:
            device = monitor.poll()
            if device is None:
                continue
            if device.action == "add":
                time.sleep(0.5)  # wait for kernel to finalize device descriptors
                current = enumerate_devices()
                current_set = {(int(d.bus), int(d.address)) for d in current}
                new_set = current_set - known_devices

                dev_map = {(int(d.bus), int(d.address)): d for d in current}
                for bus, addr in new_set:
                    result = assess_fn(dev_map[(bus, addr)])
                    print_fn([result])

                known_devices.update(new_set)

            elif device.action == "remove":
                # Bus/address are still available in udev properties after disconnect;
                # pyusb can no longer reach the device at this point.
                bus = int(device.properties["BUSNUM"])
                addr = int(device.properties["DEVNUM"])
                print(f"disconnected: {bus:03d}:{addr:03d}")
                known_devices.discard((bus, addr))
    except KeyboardInterrupt:
        print("monitor stopped")
