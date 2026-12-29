from google.protobuf.internal import containers as _containers
from google.protobuf.internal import enum_type_wrapper as _enum_type_wrapper
from google.protobuf import descriptor as _descriptor
from google.protobuf import message as _message
from collections.abc import Iterable as _Iterable, Mapping as _Mapping
from typing import ClassVar as _ClassVar, Optional as _Optional, Union as _Union

DESCRIPTOR: _descriptor.FileDescriptor

class MitigationStatus(int, metaclass=_enum_type_wrapper.EnumTypeWrapper):
    __slots__ = ()
    MITIGATION_STATUS_UNSPECIFIED: _ClassVar[MitigationStatus]
    MITIGATION_STATUS_REQUESTED: _ClassVar[MitigationStatus]
    MITIGATION_STATUS_UNREQUESTED: _ClassVar[MitigationStatus]
    MITIGATION_STATUS_ENABLED: _ClassVar[MitigationStatus]
    MITIGATION_STATUS_DISABLED: _ClassVar[MitigationStatus]
MITIGATION_STATUS_UNSPECIFIED: MitigationStatus
MITIGATION_STATUS_REQUESTED: MitigationStatus
MITIGATION_STATUS_UNREQUESTED: MitigationStatus
MITIGATION_STATUS_ENABLED: MitigationStatus
MITIGATION_STATUS_DISABLED: MitigationStatus

class Event(_message.Message):
    __slots__ = ("event_id", "hash", "weight", "device", "peer", "description", "device_ip", "peer_ip", "trigger_packet", "identity", "metadata", "surprise", "ts")
    class MetadataEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    EVENT_ID_FIELD_NUMBER: _ClassVar[int]
    HASH_FIELD_NUMBER: _ClassVar[int]
    WEIGHT_FIELD_NUMBER: _ClassVar[int]
    DEVICE_FIELD_NUMBER: _ClassVar[int]
    PEER_FIELD_NUMBER: _ClassVar[int]
    DESCRIPTION_FIELD_NUMBER: _ClassVar[int]
    DEVICE_IP_FIELD_NUMBER: _ClassVar[int]
    PEER_IP_FIELD_NUMBER: _ClassVar[int]
    TRIGGER_PACKET_FIELD_NUMBER: _ClassVar[int]
    IDENTITY_FIELD_NUMBER: _ClassVar[int]
    METADATA_FIELD_NUMBER: _ClassVar[int]
    SURPRISE_FIELD_NUMBER: _ClassVar[int]
    TS_FIELD_NUMBER: _ClassVar[int]
    event_id: str
    hash: int
    weight: float
    device: DeviceKey
    peer: DeviceKey
    description: str
    device_ip: str
    peer_ip: str
    trigger_packet: PacketInformation
    identity: IdentityData
    metadata: _containers.ScalarMap[str, str]
    surprise: float
    ts: float
    def __init__(self, event_id: _Optional[str] = ..., hash: _Optional[int] = ..., weight: _Optional[float] = ..., device: _Optional[_Union[DeviceKey, _Mapping]] = ..., peer: _Optional[_Union[DeviceKey, _Mapping]] = ..., description: _Optional[str] = ..., device_ip: _Optional[str] = ..., peer_ip: _Optional[str] = ..., trigger_packet: _Optional[_Union[PacketInformation, _Mapping]] = ..., identity: _Optional[_Union[IdentityData, _Mapping]] = ..., metadata: _Optional[_Mapping[str, str]] = ..., surprise: _Optional[float] = ..., ts: _Optional[float] = ...) -> None: ...

class Case(_message.Message):
    __slots__ = ("case_id", "group_id", "variant", "description", "device_id", "identity", "events", "chains", "surprise", "confidence", "ts", "closed", "summary", "ips", "ns_ip", "actor_ip", "fqdn")
    class IpsEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: int
        def __init__(self, key: _Optional[str] = ..., value: _Optional[int] = ...) -> None: ...
    CASE_ID_FIELD_NUMBER: _ClassVar[int]
    GROUP_ID_FIELD_NUMBER: _ClassVar[int]
    VARIANT_FIELD_NUMBER: _ClassVar[int]
    DESCRIPTION_FIELD_NUMBER: _ClassVar[int]
    DEVICE_ID_FIELD_NUMBER: _ClassVar[int]
    IDENTITY_FIELD_NUMBER: _ClassVar[int]
    EVENTS_FIELD_NUMBER: _ClassVar[int]
    CHAINS_FIELD_NUMBER: _ClassVar[int]
    SURPRISE_FIELD_NUMBER: _ClassVar[int]
    CONFIDENCE_FIELD_NUMBER: _ClassVar[int]
    TS_FIELD_NUMBER: _ClassVar[int]
    CLOSED_FIELD_NUMBER: _ClassVar[int]
    SUMMARY_FIELD_NUMBER: _ClassVar[int]
    IPS_FIELD_NUMBER: _ClassVar[int]
    NS_IP_FIELD_NUMBER: _ClassVar[int]
    ACTOR_IP_FIELD_NUMBER: _ClassVar[int]
    FQDN_FIELD_NUMBER: _ClassVar[int]
    case_id: str
    group_id: str
    variant: str
    description: str
    device_id: DeviceKey
    identity: IdentityData
    events: _containers.RepeatedCompositeFieldContainer[Event]
    chains: _containers.RepeatedCompositeFieldContainer[C2ChainAggregator]
    surprise: float
    confidence: float
    ts: float
    closed: bool
    summary: str
    ips: _containers.ScalarMap[str, int]
    ns_ip: str
    actor_ip: str
    fqdn: str
    def __init__(self, case_id: _Optional[str] = ..., group_id: _Optional[str] = ..., variant: _Optional[str] = ..., description: _Optional[str] = ..., device_id: _Optional[_Union[DeviceKey, _Mapping]] = ..., identity: _Optional[_Union[IdentityData, _Mapping]] = ..., events: _Optional[_Iterable[_Union[Event, _Mapping]]] = ..., chains: _Optional[_Iterable[_Union[C2ChainAggregator, _Mapping]]] = ..., surprise: _Optional[float] = ..., confidence: _Optional[float] = ..., ts: _Optional[float] = ..., closed: _Optional[bool] = ..., summary: _Optional[str] = ..., ips: _Optional[_Mapping[str, int]] = ..., ns_ip: _Optional[str] = ..., actor_ip: _Optional[str] = ..., fqdn: _Optional[str] = ...) -> None: ...

class Mitigation(_message.Message):
    __slots__ = ("mitigation_id", "mitigator", "targets", "status", "metadata", "tag", "case_id", "ts", "expiry")
    class MetadataEntry(_message.Message):
        __slots__ = ("key", "value")
        KEY_FIELD_NUMBER: _ClassVar[int]
        VALUE_FIELD_NUMBER: _ClassVar[int]
        key: str
        value: str
        def __init__(self, key: _Optional[str] = ..., value: _Optional[str] = ...) -> None: ...
    MITIGATION_ID_FIELD_NUMBER: _ClassVar[int]
    MITIGATOR_FIELD_NUMBER: _ClassVar[int]
    TARGETS_FIELD_NUMBER: _ClassVar[int]
    STATUS_FIELD_NUMBER: _ClassVar[int]
    METADATA_FIELD_NUMBER: _ClassVar[int]
    TAG_FIELD_NUMBER: _ClassVar[int]
    CASE_ID_FIELD_NUMBER: _ClassVar[int]
    TS_FIELD_NUMBER: _ClassVar[int]
    EXPIRY_FIELD_NUMBER: _ClassVar[int]
    mitigation_id: str
    mitigator: str
    targets: MitigationType
    status: MitigationStatus
    metadata: _containers.ScalarMap[str, str]
    tag: str
    case_id: str
    ts: float
    expiry: float
    def __init__(self, mitigation_id: _Optional[str] = ..., mitigator: _Optional[str] = ..., targets: _Optional[_Union[MitigationType, _Mapping]] = ..., status: _Optional[_Union[MitigationStatus, str]] = ..., metadata: _Optional[_Mapping[str, str]] = ..., tag: _Optional[str] = ..., case_id: _Optional[str] = ..., ts: _Optional[float] = ..., expiry: _Optional[float] = ...) -> None: ...

class TransportInformation(_message.Message):
    __slots__ = ("protocol", "p_type", "p_subtype", "flags", "src_port", "dest_port")
    PROTOCOL_FIELD_NUMBER: _ClassVar[int]
    P_TYPE_FIELD_NUMBER: _ClassVar[int]
    P_SUBTYPE_FIELD_NUMBER: _ClassVar[int]
    FLAGS_FIELD_NUMBER: _ClassVar[int]
    SRC_PORT_FIELD_NUMBER: _ClassVar[int]
    DEST_PORT_FIELD_NUMBER: _ClassVar[int]
    protocol: str
    p_type: str
    p_subtype: str
    flags: int
    src_port: int
    dest_port: int
    def __init__(self, protocol: _Optional[str] = ..., p_type: _Optional[str] = ..., p_subtype: _Optional[str] = ..., flags: _Optional[int] = ..., src_port: _Optional[int] = ..., dest_port: _Optional[int] = ...) -> None: ...

class PacketInformation(_message.Message):
    __slots__ = ("src_ip", "dest_ip", "src_mac", "dest_mac", "src_dev_type", "dest_dev_type", "size", "ts", "transport")
    SRC_IP_FIELD_NUMBER: _ClassVar[int]
    DEST_IP_FIELD_NUMBER: _ClassVar[int]
    SRC_MAC_FIELD_NUMBER: _ClassVar[int]
    DEST_MAC_FIELD_NUMBER: _ClassVar[int]
    SRC_DEV_TYPE_FIELD_NUMBER: _ClassVar[int]
    DEST_DEV_TYPE_FIELD_NUMBER: _ClassVar[int]
    SIZE_FIELD_NUMBER: _ClassVar[int]
    TS_FIELD_NUMBER: _ClassVar[int]
    TRANSPORT_FIELD_NUMBER: _ClassVar[int]
    src_ip: str
    dest_ip: str
    src_mac: str
    dest_mac: str
    src_dev_type: str
    dest_dev_type: str
    size: int
    ts: float
    transport: TransportInformation
    def __init__(self, src_ip: _Optional[str] = ..., dest_ip: _Optional[str] = ..., src_mac: _Optional[str] = ..., dest_mac: _Optional[str] = ..., src_dev_type: _Optional[str] = ..., dest_dev_type: _Optional[str] = ..., size: _Optional[int] = ..., ts: _Optional[float] = ..., transport: _Optional[_Union[TransportInformation, _Mapping]] = ...) -> None: ...

class DeviceKey(_message.Message):
    __slots__ = ("internal", "external", "routed_internal")
    INTERNAL_FIELD_NUMBER: _ClassVar[int]
    EXTERNAL_FIELD_NUMBER: _ClassVar[int]
    ROUTED_INTERNAL_FIELD_NUMBER: _ClassVar[int]
    internal: str
    external: str
    routed_internal: str
    def __init__(self, internal: _Optional[str] = ..., external: _Optional[str] = ..., routed_internal: _Optional[str] = ...) -> None: ...

class IdentityData(_message.Message):
    __slots__ = ("name", "source")
    NAME_FIELD_NUMBER: _ClassVar[int]
    SOURCE_FIELD_NUMBER: _ClassVar[int]
    name: str
    source: str
    def __init__(self, name: _Optional[str] = ..., source: _Optional[str] = ...) -> None: ...

class ChainInstance(_message.Message):
    __slots__ = ("score", "ts")
    SCORE_FIELD_NUMBER: _ClassVar[int]
    TS_FIELD_NUMBER: _ClassVar[int]
    score: float
    ts: float
    def __init__(self, score: _Optional[float] = ..., ts: _Optional[float] = ...) -> None: ...

class C2ChainAggregator(_message.Message):
    __slots__ = ("chain", "average", "instances", "ts")
    CHAIN_FIELD_NUMBER: _ClassVar[int]
    AVERAGE_FIELD_NUMBER: _ClassVar[int]
    INSTANCES_FIELD_NUMBER: _ClassVar[int]
    TS_FIELD_NUMBER: _ClassVar[int]
    chain: _containers.RepeatedCompositeFieldContainer[DeviceKey]
    average: float
    instances: _containers.RepeatedCompositeFieldContainer[ChainInstance]
    ts: float
    def __init__(self, chain: _Optional[_Iterable[_Union[DeviceKey, _Mapping]]] = ..., average: _Optional[float] = ..., instances: _Optional[_Iterable[_Union[ChainInstance, _Mapping]]] = ..., ts: _Optional[float] = ...) -> None: ...

class MitigationType(_message.Message):
    __slots__ = ("int_ext_ip", "global_ip", "mac", "isolation", "domain", "identity")
    INT_EXT_IP_FIELD_NUMBER: _ClassVar[int]
    GLOBAL_IP_FIELD_NUMBER: _ClassVar[int]
    MAC_FIELD_NUMBER: _ClassVar[int]
    ISOLATION_FIELD_NUMBER: _ClassVar[int]
    DOMAIN_FIELD_NUMBER: _ClassVar[int]
    IDENTITY_FIELD_NUMBER: _ClassVar[int]
    int_ext_ip: IntExtIpTarget
    global_ip: GlobalIpTarget
    mac: MacTarget
    isolation: IsolationTarget
    domain: DomainTarget
    identity: IdentityTarget
    def __init__(self, int_ext_ip: _Optional[_Union[IntExtIpTarget, _Mapping]] = ..., global_ip: _Optional[_Union[GlobalIpTarget, _Mapping]] = ..., mac: _Optional[_Union[MacTarget, _Mapping]] = ..., isolation: _Optional[_Union[IsolationTarget, _Mapping]] = ..., domain: _Optional[_Union[DomainTarget, _Mapping]] = ..., identity: _Optional[_Union[IdentityTarget, _Mapping]] = ...) -> None: ...

class IntExtIpTarget(_message.Message):
    __slots__ = ("int_ip", "int_ports", "ext_ip", "ext_ports")
    INT_IP_FIELD_NUMBER: _ClassVar[int]
    INT_PORTS_FIELD_NUMBER: _ClassVar[int]
    EXT_IP_FIELD_NUMBER: _ClassVar[int]
    EXT_PORTS_FIELD_NUMBER: _ClassVar[int]
    int_ip: str
    int_ports: _containers.RepeatedScalarFieldContainer[int]
    ext_ip: str
    ext_ports: _containers.RepeatedScalarFieldContainer[int]
    def __init__(self, int_ip: _Optional[str] = ..., int_ports: _Optional[_Iterable[int]] = ..., ext_ip: _Optional[str] = ..., ext_ports: _Optional[_Iterable[int]] = ...) -> None: ...

class GlobalIpTarget(_message.Message):
    __slots__ = ("ext_ip",)
    EXT_IP_FIELD_NUMBER: _ClassVar[int]
    ext_ip: str
    def __init__(self, ext_ip: _Optional[str] = ...) -> None: ...

class MacTarget(_message.Message):
    __slots__ = ("mac",)
    MAC_FIELD_NUMBER: _ClassVar[int]
    mac: str
    def __init__(self, mac: _Optional[str] = ...) -> None: ...

class IsolationTarget(_message.Message):
    __slots__ = ("mac", "ip")
    MAC_FIELD_NUMBER: _ClassVar[int]
    IP_FIELD_NUMBER: _ClassVar[int]
    mac: str
    ip: str
    def __init__(self, mac: _Optional[str] = ..., ip: _Optional[str] = ...) -> None: ...

class DomainTarget(_message.Message):
    __slots__ = ("fqdn",)
    FQDN_FIELD_NUMBER: _ClassVar[int]
    fqdn: str
    def __init__(self, fqdn: _Optional[str] = ...) -> None: ...

class IdentityTarget(_message.Message):
    __slots__ = ("identity",)
    IDENTITY_FIELD_NUMBER: _ClassVar[int]
    identity: IdentityData
    def __init__(self, identity: _Optional[_Union[IdentityData, _Mapping]] = ...) -> None: ...
