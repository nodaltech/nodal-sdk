from typing import Dict, List, Literal, NotRequired, TypedDict


class GlobalIpMitigation(TypedDict):
    ext_ip: str


class IntExtIpMitigation(TypedDict):
    int_ip: str
    int_ports: List[int]
    ext_ip: str
    ext_ports: List[int]


class MacMitigation(TypedDict):
    mac: str


class IsolationMitigation(TypedDict):
    ip: str
    mac: str


class DomainMitigation(TypedDict):
    fqdn: str


class DeviceKey(TypedDict):
    Internal: NotRequired[str]
    External: NotRequired[str]
    RoutedInternal: NotRequired[str]


class IdentityData(TypedDict):
    name: str
    source: str


class IdentityMitigation(TypedDict):
    identity: IdentityData


class MitigationType(TypedDict):
    GlobalIp: GlobalIpMitigation
    IntExtIp: IntExtIpMitigation
    Mac: MacMitigation
    Isolation: IsolationMitigation
    Domain: DomainMitigation
    Identity: IdentityMitigation


class Mitigation(TypedDict):
    mitigation_id: str
    mitigator: str | None
    targets: MitigationType
    status: Literal["Requested", "Unrequested", "Enabled", "Disabled"]

    metadata: NotRequired[Dict[str, str]]

    tag: str
    case_id: str | None
    ts: float
    expiry: float | None  # None = permanent (0 on the wire)


class Event(TypedDict):
    event_id: str
    hash: NotRequired[int]
    weight: NotRequired[float]
    device: DeviceKey
    identity: NotRequired[IdentityData]
    peer: NotRequired[DeviceKey]
    description: str

    device_ip: NotRequired[str]
    peer_ip: NotRequired[str]
    trigger_packet: NotRequired[Dict]
    metadata: Dict[str, str]
    surprise: NotRequired[float]
    ts: float


class ChainInstance(TypedDict):
    score: float
    ts: float


class C2Chain(TypedDict):
    chain: List[DeviceKey]
    average: float
    instances: List[ChainInstance]
    ts: float


class Case(TypedDict):
    case_id: str
    group_id: NotRequired[str]
    variant: str
    description: str
    device_id: NotRequired[DeviceKey]
    identity: NotRequired[IdentityData]
    events: List[Event]
    chains: List[C2Chain]
    surprise: NotRequired[float]
    confidence: NotRequired[float]
    ts: float
    closed: bool

    summary: str
    ips: Dict[str, int]
    ns_ip: str
    actor_ip: NotRequired[str]
    fqdn: str
