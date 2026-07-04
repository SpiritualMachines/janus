from dataclasses import dataclass, field


@dataclass
class UsbEndpoint:
    address: int
    transfer_type: str
    direction: str


@dataclass
class UsbInterface:
    number: int
    class_code: int
    subclass_code: int
    protocol_code: int
    endpoints: list[UsbEndpoint] = field(default_factory=list)


@dataclass
class UsbDevice:
    bus: int
    address: int
    vid: int
    pid: int
    device_class: int
    device_subclass: int
    device_protocol: int
    manufacturer: str
    product: str
    # None means iSerial index was 0 (not present); empty string means present but unreadable.
    # The distinction matters for the serial absence heuristic.
    serial: str | None = None
    speed: str = ""
    interfaces: list[UsbInterface] = field(default_factory=list)


@dataclass
class RuleFlag:
    rule_id: str
    severity: str
    description: str


@dataclass
class AssessmentResult:
    device: UsbDevice
    flags: list[RuleFlag] = field(default_factory=list)
    verdict: str = ""

    def __post_init__(self):
        # Verdict is derived from flags at construction time. AssessmentResult is
        # treated as immutable after creation, so this is safe.
        self.verdict = "PASS" if not self.flags else "FLAG"
