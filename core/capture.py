import signal
import subprocess
from datetime import datetime
from pathlib import Path

_DEBUGFS_USB = Path("/sys/kernel/debug/usb")
_TCPDUMP = "/usr/bin/tcpdump"


def _debugfs_mounted() -> bool:
    return _DEBUGFS_USB.is_dir()


def _usbmon_iface(bus: int) -> str:
    return f"usbmon{bus}"


def capture_device(
    vid: int, pid: int, bus: int, duration: int, output_dir: Path
) -> Path:
    if not _debugfs_mounted():
        raise RuntimeError(
            "usbmon requires debugfs — run: sudo mount -t debugfs none /sys/kernel/debug"
        )

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_file = output_dir / f"capture_{vid:04x}_{pid:04x}_{timestamp}.pcap"
    iface = _usbmon_iface(bus)

    cmd = [
        _TCPDUMP,
        "-i",
        iface,
        "-w",
        str(out_file),
        "-Z",
        "root",  # prevent privilege drop — usbmon write requires root
    ]

    proc = subprocess.Popen(cmd)
    try:
        proc.wait(timeout=duration)
    except subprocess.TimeoutExpired:
        # Normal exit path — duration elapsed. SIGTERM lets tcpdump flush its
        # write buffer and close the pcap cleanly before the process exits.
        proc.send_signal(signal.SIGTERM)
        proc.wait()
    except KeyboardInterrupt:
        proc.send_signal(signal.SIGTERM)
        proc.wait()
        print("\ncapture stopped")

    # tcpdump exits 0 on clean stop; when we send SIGTERM Python sees a negative
    # returncode equal to -signal.SIGTERM. Both are expected outcomes here.
    if proc.returncode not in (0, -signal.SIGTERM, signal.SIGTERM):
        raise RuntimeError(f"tcpdump exited with code {proc.returncode}")

    return out_file
