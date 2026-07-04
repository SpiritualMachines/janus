import dataclasses
import json
from pathlib import Path

from core.models import AssessmentResult

_SEP = "-" * 60


def _device_header(result: AssessmentResult) -> str:
    d = result.device
    vid_pid = f"{d.vid:04x}:{d.pid:04x}"
    label = " ".join(filter(None, [d.manufacturer, d.product])) or "Unknown"
    return f"[{vid_pid}] {label}  bus={d.bus} addr={d.address}"


def print_results(results: list[AssessmentResult], show_passes: bool = True) -> None:
    total = len(results)
    flagged = sum(1 for r in results if r.verdict == "FLAG")

    print(_SEP)
    print(f"Janus USB Assessment  —  {total} device(s)  {flagged} flagged")
    print(_SEP)

    for result in results:
        if result.verdict == "PASS" and not show_passes:
            continue
        print(_device_header(result))
        if result.flags:
            for flag in result.flags:
                print(f"  [{flag.severity}] {flag.rule_id}: {flag.description}")
        print(f"  verdict: {result.verdict}")
        print()


def export_json(results: list[AssessmentResult], path: Path) -> None:
    def serialise(obj):
        if dataclasses.is_dataclass(obj):
            return dataclasses.asdict(obj)
        raise TypeError(f"not serialisable: {type(obj)}")

    data = [dataclasses.asdict(r) for r in results]
    path.write_text(json.dumps(data, indent=2))
