"""Translate between the SDK's dict types (nodal_sdk.types) and the cb.common.v1 protos.

Components keep working with plain dicts in the shapes they always had
(e.g. ``mitigation["targets"]["Isolation"]["ip"]``, ``event["device"] == {"Internal": mac}``);
only the wire format changed.
"""

from __future__ import annotations

from typing import Any, Dict

from nodal_sdk.pb.cb.common.v1 import common_pb2 as pb

# ----------------- device keys --------------------

_DEVICE_KEY_FIELDS = {
    "Internal": "internal",
    "External": "external",
    "RoutedInternal": "routed_internal",
}
_DEVICE_KEY_NAMES = {v: k for k, v in _DEVICE_KEY_FIELDS.items()}


def device_key_to_pb(key: Dict[str, str]) -> pb.DeviceKey:
    if len(key) != 1:
        raise ValueError(f"DeviceKey must have exactly one of {list(_DEVICE_KEY_FIELDS)}: {key!r}")
    (kind, value), = key.items()
    if kind not in _DEVICE_KEY_FIELDS:
        raise ValueError(f"unknown DeviceKey kind {kind!r}")
    return pb.DeviceKey(**{_DEVICE_KEY_FIELDS[kind]: value})


def device_key_from_pb(key: pb.DeviceKey) -> Dict[str, str]:
    kind = key.WhichOneof("kind")
    return {_DEVICE_KEY_NAMES[kind]: getattr(key, kind)} if kind else {}


def _identity_from_pb(i: pb.IdentityData) -> Dict[str, str]:
    return {"name": i.name, "source": i.source}


# ----------------- mitigations --------------------

_STATUS_TO_PB = {
    "Requested": pb.MITIGATION_STATUS_REQUESTED,
    "Unrequested": pb.MITIGATION_STATUS_UNREQUESTED,
    "Enabled": pb.MITIGATION_STATUS_ENABLED,
    "Disabled": pb.MITIGATION_STATUS_DISABLED,
}
_STATUS_FROM_PB = {v: k for k, v in _STATUS_TO_PB.items()}

# dict key -> (oneof field, target message, fields)
_TARGETS = {
    "IntExtIp": ("int_ext_ip", pb.IntExtIpTarget),
    "GlobalIp": ("global_ip", pb.GlobalIpTarget),
    "Mac": ("mac", pb.MacTarget),
    "Isolation": ("isolation", pb.IsolationTarget),
    "Domain": ("domain", pb.DomainTarget),
    "Identity": ("identity", pb.IdentityTarget),
}
_TARGET_NAMES = {field: name for name, (field, _) in _TARGETS.items()}


def _target_from_pb(t: pb.MitigationType) -> Dict[str, Any]:
    field = t.WhichOneof("kind")
    if not field:
        return {}
    msg = getattr(t, field)
    if field == "identity":
        inner: Dict[str, Any] = {"identity": _identity_from_pb(msg.identity)}
    elif field == "int_ext_ip":
        inner = {
            "int_ip": msg.int_ip,
            "int_ports": list(msg.int_ports),
            "ext_ip": msg.ext_ip,
            "ext_ports": list(msg.ext_ports),
        }
    else:
        inner = {f.name: getattr(msg, f.name) for f in msg.DESCRIPTOR.fields}
    return {_TARGET_NAMES[field]: inner}


def _target_to_pb(targets: Dict[str, Any]) -> pb.MitigationType:
    out = pb.MitigationType()
    for name, inner in targets.items():
        if name not in _TARGETS:
            raise ValueError(f"unknown mitigation target {name!r}")
        field, cls = _TARGETS[name]
        if name == "Identity":
            msg = cls(identity=pb.IdentityData(**inner["identity"]))
        else:
            msg = cls(**inner)
        getattr(out, field).CopyFrom(msg)
        break  # oneof: first target wins
    return out


def mitigation_from_pb(m: pb.Mitigation) -> Dict[str, Any]:
    return {
        "mitigation_id": m.mitigation_id,
        "mitigator": m.mitigator or None,
        "targets": _target_from_pb(m.targets),
        "status": _STATUS_FROM_PB.get(m.status, "Unspecified"),
        "metadata": dict(m.metadata),
        "tag": m.tag,
        "case_id": m.case_id if m.HasField("case_id") else None,
        "ts": m.ts,
        # expiry is a plain double on the wire; 0 means "no expiry" (permanent)
        "expiry": m.expiry or None,
    }


def mitigation_to_pb(d: Dict[str, Any]) -> pb.Mitigation:
    m = pb.Mitigation(
        mitigation_id=d["mitigation_id"],
        mitigator=d.get("mitigator") or "",
        targets=_target_to_pb(d.get("targets") or {}),
        status=_STATUS_TO_PB[d["status"]],
        metadata={str(k): str(v) for k, v in (d.get("metadata") or {}).items()},
        tag=d.get("tag") or "",
        ts=d.get("ts") or 0.0,
        expiry=d.get("expiry") or 0.0,
    )
    if d.get("case_id") is not None:
        m.case_id = d["case_id"]
    return m


# ----------------- events --------------------


def _packet_from_pb(p: pb.PacketInformation) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        f.name: getattr(p, f.name) for f in p.DESCRIPTOR.fields if f.name != "transport"
    }
    t = p.transport
    out["transport"] = {"protocol": t.protocol}
    for f in ("p_type", "p_subtype", "flags", "src_port", "dest_port"):
        if t.HasField(f):
            out["transport"][f] = getattr(t, f)
    return out


def _packet_to_pb(d: Dict[str, Any]) -> pb.PacketInformation:
    known = {f.name for f in pb.PacketInformation.DESCRIPTOR.fields}
    p = pb.PacketInformation(**{k: v for k, v in d.items() if k in known and k != "transport"})
    if d.get("transport"):
        tknown = {f.name for f in pb.TransportInformation.DESCRIPTOR.fields}
        p.transport.CopyFrom(
            pb.TransportInformation(**{k: v for k, v in d["transport"].items() if k in tknown})
        )
    return p


def event_to_pb(d: Dict[str, Any]) -> pb.Event:
    e = pb.Event(
        event_id=d["event_id"],
        device=device_key_to_pb(d["device"]),
        description=d.get("description") or "",
        metadata={str(k): str(v) for k, v in (d.get("metadata") or {}).items()},
        ts=d["ts"],
    )
    if d.get("hash") is not None:
        e.hash = d["hash"]
    if d.get("weight") is not None:
        e.weight = d["weight"]
    if d.get("surprise") is not None:
        e.surprise = d["surprise"]
    if d.get("peer"):
        e.peer.CopyFrom(device_key_to_pb(d["peer"]))
    if d.get("device_ip"):
        e.device_ip = d["device_ip"]
    if d.get("peer_ip"):
        e.peer_ip = d["peer_ip"]
    if d.get("identity"):
        e.identity.CopyFrom(pb.IdentityData(**d["identity"]))
    if d.get("trigger_packet"):
        e.trigger_packet.CopyFrom(_packet_to_pb(d["trigger_packet"]))
    return e


def event_from_pb(e: pb.Event) -> Dict[str, Any]:
    d: Dict[str, Any] = {
        "event_id": e.event_id,
        "device": device_key_from_pb(e.device),
        "description": e.description,
        "metadata": dict(e.metadata),
        "ts": e.ts,
    }
    for f in ("hash", "weight", "surprise", "device_ip", "peer_ip"):
        if e.HasField(f):
            d[f] = getattr(e, f)
    if e.HasField("peer"):
        d["peer"] = device_key_from_pb(e.peer)
    if e.HasField("identity"):
        d["identity"] = _identity_from_pb(e.identity)
    if e.HasField("trigger_packet"):
        d["trigger_packet"] = _packet_from_pb(e.trigger_packet)
    return d


# ----------------- cases --------------------


def case_from_pb(c: pb.Case) -> Dict[str, Any]:
    d: Dict[str, Any] = {
        "case_id": c.case_id,
        "variant": c.variant,
        "description": c.description,
        "events": [event_from_pb(e) for e in c.events],
        "chains": [
            {
                "chain": [device_key_from_pb(k) for k in ch.chain],
                "average": ch.average,
                "instances": [{"score": i.score, "ts": i.ts} for i in ch.instances],
                "ts": ch.ts,
            }
            for ch in c.chains
        ],
        "ts": c.ts,
        "closed": c.closed,
        "summary": c.summary,
        "ips": dict(c.ips),
        "ns_ip": c.ns_ip,
        "fqdn": c.fqdn,
    }
    for f in ("group_id", "surprise", "confidence", "actor_ip"):
        if c.HasField(f):
            d[f] = getattr(c, f)
    if c.HasField("device_id"):
        d["device_id"] = device_key_from_pb(c.device_id)
    if c.HasField("identity"):
        d["identity"] = _identity_from_pb(c.identity)
    return d
