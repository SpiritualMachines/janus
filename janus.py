#!/usr/bin/env python3
import argparse
import sys
from pathlib import Path

from core.capture import capture_device
from core.enumerator import enumerate_devices
from core.monitor import run_monitor
from core.report import export_json, print_results
from core.rules import assess_all, assess_device, trust_device
from core.virustotal import _CONFIG_PATH, _load_config


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Janus — USB device security assessment tool",
    )
    parser.add_argument(
        "--json",
        metavar="FILE",
        type=Path,
        default=None,
        help="export results to JSON file",
    )
    parser.add_argument(
        "--flags-only",
        action="store_true",
        help="only show devices with flags, suppress clean devices",
    )
    parser.add_argument(
        "--trust",
        metavar="VID:PID",
        help="add a device to the whitelist by hex VID:PID (e.g. 046d:c339)",
    )
    parser.add_argument(
        "--note",
        metavar="TEXT",
        default="",
        help="label for the trusted device (used with --trust)",
    )
    parser.add_argument(
        "--monitor",
        action="store_true",
        help="watch for USB plug/unplug events and assess each new device",
    )
    parser.add_argument(
        "--capture",
        metavar="VID:PID",
        help="capture USB traffic for a device via usbmon (e.g. 046d:c339)",
    )
    parser.add_argument(
        "--duration",
        metavar="SECONDS",
        type=int,
        default=30,
        help="capture duration in seconds (used with --capture, default: 30)",
    )
    parser.add_argument(
        "--vt-key",
        metavar="KEY",
        help="set VirusTotal API key (saved to data/config.json)",
    )
    args = parser.parse_args()

    if args.trust:
        try:
            vid_str, pid_str = args.trust.split(":")
            vid, pid = int(vid_str, 16), int(pid_str, 16)
        except ValueError:
            print("error: --trust expects hex VID:PID, e.g. 046d:c339", file=sys.stderr)
            sys.exit(1)
        note = args.note
        if not note:
            # If the device is currently plugged in, pull its label from live
            # enumeration so the whitelist entry is self-documenting without
            # requiring the user to type it manually.
            try:
                devices = enumerate_devices()
                match = next(
                    (d for d in devices if d.vid == vid and d.pid == pid), None
                )
                if match:
                    note = " ".join(filter(None, [match.manufacturer, match.product]))
            except Exception:
                pass
        added = trust_device(vid, pid, note)
        if added:
            label = f" ({note})" if note else ""
            print(f"trusted: {vid:04x}:{pid:04x}{label}")
        else:
            print(f"already trusted: {vid:04x}:{pid:04x}")
        sys.exit(0)

    if args.vt_key:
        import json

        # Merge into existing config rather than overwriting so any future keys
        # added to config.json are not silently discarded.
        cfg = _load_config()
        cfg["virustotal_api_key"] = args.vt_key
        _CONFIG_PATH.write_text(json.dumps(cfg, indent=2))
        print("VirusTotal API key saved")
        sys.exit(0)

    if args.capture:
        try:
            vid_str, pid_str = args.capture.split(":")
            vid, pid = int(vid_str, 16), int(pid_str, 16)
        except ValueError:
            print(
                "error: --capture expects hex VID:PID, e.g. 046d:c339", file=sys.stderr
            )
            sys.exit(1)
        try:
            devices = enumerate_devices()
            match = next((d for d in devices if d.vid == vid and d.pid == pid), None)
            if not match:
                print(f"error: device {vid:04x}:{pid:04x} not found", file=sys.stderr)
                sys.exit(1)
            # Bus number is needed to select the correct usbmon interface (usbmon1, etc.)
            out = capture_device(vid, pid, match.bus, args.duration, Path("."))
            print(f"capture saved: {out}")
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            sys.exit(1)
        sys.exit(0)

    if args.monitor:
        run_monitor(assess_device, print_results)
        sys.exit(0)

    try:
        devices = enumerate_devices()
    except Exception as exc:
        print(f"error: failed to enumerate USB devices: {exc}", file=sys.stderr)
        print("note: full descriptor access requires root", file=sys.stderr)
        sys.exit(1)

    if not devices:
        print("no USB devices found")
        sys.exit(0)

    results = assess_all(devices)
    print_results(results, show_passes=not args.flags_only)

    if args.json:
        export_json(results, args.json)
        print(f"\nresults written to {args.json}")

    # Non-zero exit on any flag so the tool can be used in shell scripts and CI pipelines.
    flagged = [r for r in results if r.verdict == "FLAG"]
    sys.exit(1 if flagged else 0)


if __name__ == "__main__":
    main()
