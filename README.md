# Nodal SDK

Python SDK for building external components that integrate with [Nodal Cyberbrain](https://nodaltechnologies.com).

The SDK provides three component types for interacting with the Cyberbrain over gRPC with mutual TLS:

- **Mitigator** — Receives block/unblock requests and enacts firewall rules
- **Feeder** — Pushes security events into the Cyberbrain from external sources
- **Reporter** — Subscribes to cases and events for downstream reporting

## Installation

Install from source:

```bash
git clone https://github.com/nodaltech/nodal-sdk.git && cd nodal-sdk
pip install -e .
```

**Dependencies:** `grpcio`, `protobuf`, `cryptography`, `requests`

## Quick Start

Every component follows the same pattern: create an instance, register with Ghost (the Cyberbrain's auth proxy), then run your logic in an async loop.

If the Cyberbrain is hosted elsewhere, or can't reach your component, see [Connecting to the Cyberbrain](#connecting-to-the-cyberbrain).

```python
import asyncio

async def main():
    # 1. Create your component
    # 2. Register with Ghost
    # 3. Run your event loop

if __name__ == "__main__":
    asyncio.run(main())
```

### Registration

All components authenticate through Ghost before communicating with the Cyberbrain. Call `register()` with:

- **ip** — The IP address the Cyberbrain reaches your component at, or `None` with `connect_brain_uri`
- **handshake_uri** — The Ghost handshake endpoint (e.g. `http://localhost:8080/api/components/handshake`)
- **token** — A shared secret configured in Ghost
- **ca_cert** *(optional)* — A file with the only CA certificate to trust. By default the component trusts its Ghost's, which it gets while enrolling
- **connect_brain_uri** *(optional)* — Connect to the Cyberbrain instead, see [below](#connecting-to-the-cyberbrain)

```python
await component.register("127.0.0.1", "http://localhost:8080/api/components/handshake", "my_token")
```

Under the hood, the SDK generates a private key and a certificate signing request, and sends the CSR to Ghost together with an HMAC-SHA256 keyed by the token (the token itself never leaves the component). Ghost returns a certificate for `<component_name>.<component_type>` signed by its CA, and the CA's own certificate, with an HMAC that the SDK checks. Only a Ghost that knows the token can make that, so nothing has to be copied by hand. It then starts a gRPC server on the component's port. The Cyberbrain connects in over mutual TLS: it presents its own Ghost-issued certificate, and the component only serves a caller whose certificate is from that CA and names it as a brain (`<name>.brain`).

The key and certificate are stored in `./certs/<component_name>/`. Every start enrolls again with the same key, which renews the certificate and tells Ghost the component's current address. The stored certificate is only used while Ghost can't be reached. Ghost locks a token to the first key that enrolls with it, so keep `component.key`: if it is lost, remove the component's enrollment in Ghost before the component can enroll again (Ghost answers 409 until then).

The gRPC services are defined in `proto/` (`cb.components.v1`); the generated code lives in `nodal_sdk/pb/`, is committed, and is rebuilt with `scripts/gen_proto.sh`. Components still work with plain dicts (see `nodal_sdk/types.py`); the SDK converts to and from protobuf.

### Connecting to the Cyberbrain

A component and the Cyberbrain keep one connection open between them, and either side can make it. What they send each other over it is the same.

```
Default: the Cyberbrain connects          With connect_brain_uri: the component connects

  Cyberbrain ───────► component             Cyberbrain ◄─────── component
                      opens a port          opens a port
```

| | The Cyberbrain connects | The component connects |
|---|---|---|
| Use it when | Both are on the same network | The Cyberbrain is hosted, or the component is behind NAT or a firewall |
| Who opens a port | The component | The Cyberbrain, one for all components |
| `register()` gets | `ip`, and the port given to the constructor | `connect_brain_uri` |

Each component chooses for itself, so one Cyberbrain can have both kinds.

**1. Start the Cyberbrain with a port for components.** Without this it only makes connections, and accepts none:

```bash
dib --bind 0.0.0.0:3334      # or DIB_BIND=0.0.0.0:3334
```

**2. Give the component that address.** It needs no `ip` or port of its own:

```python
ghost = "https://ghost.example.com/api/components/handshake"
brain = "https://brain.example.com:3334"

feeder = Feeder("my-feed")
await feeder.register(None, ghost, "token", connect_brain_uri=brain)
```

`Reporter` and `Mitigator` work the same way. Without a port in the address it's 443. The examples do this when `CONNECT_BRAIN_URI` is set in their config.

`register()` returns once Ghost has enrolled the component. The connection itself is made in the background, and retried every 10 seconds for as long as the component runs. To switch an existing component to the other direction, change its `register()` call and restart it: Ghost tells the Cyberbrain.

**While they're disconnected, messages are lost in both directions.** Events from a feeder are dropped, and the Cyberbrain doesn't repeat cases or mitigation requests. A mitigator that's away when a block is requested won't enact it.

Security is the same in both directions: mutual TLS with certificates from Ghost. The component only connects to a server whose certificate says `brain.brain`, so the Cyberbrain has to have its default name, `brain`. The Cyberbrain only accepts components that enrolled this way, under their own name and type.

What the component prints:

| Message | Meaning |
|---|---|
| `connected to brain at ...` | The Cyberbrain accepted the component |
| `CAN'T REACH BRAIN ... Connection refused` | Nothing listens there. Was the Cyberbrain started with `--bind`, and is the port right? |
| `CAN'T REACH BRAIN ... Tls handshake failed` | Something else answers there, or the Cyberbrain belongs to another Ghost |
| `CAN'T REACH BRAIN ... PERMISSION_DENIED` | The Cyberbrain isn't expecting this component. Right after enrolling, the next try may work. Otherwise check that it's connected to the same Ghost |
| `LOST BRAIN ...` | The connection ended, and is being retried |

## Mitigator

Mitigators receive mitigation requests from the Cyberbrain and enact network blocks (firewall rules, ACLs, device isolation, etc.). The SDK handles deduplication, expiry tracking, and persistence via a local SQLite database.

```python
import asyncio
from nodal_sdk import Mitigator
from nodal_sdk.mitigator import Mitigation

async def main():
    mitigator = Mitigator("my-firewall", 2000)
    await mitigator.register("127.0.0.1", "http://localhost:8080/api/components/handshake", "token")

    async def enable(mitigation: Mitigation) -> Mitigation | None:
        data = mitigation.get_data()

        if "IntExtIp" in data["targets"]:
            target = data["targets"]["IntExtIp"]
            # Block traffic between target["int_ip"] <-> target["ext_ip"]
            # target["int_ports"] and target["ext_ports"] are also available

        elif "GlobalIp" in data["targets"]:
            target = data["targets"]["GlobalIp"]
            # Block all traffic to/from target["ext_ip"]

        elif "Isolation" in data["targets"]:
            target = data["targets"]["Isolation"]
            # Isolate device with target["mac"] / target["ip"]

        elif "Domain" in data["targets"]:
            target = data["targets"]["Domain"]
            # Block target["fqdn"]

        mitigation.set_enabled()
        return mitigation

    async def disable(mitigation: Mitigation) -> Mitigation | None:
        data = mitigation.get_data()
        # Reverse whatever was done in enable()
        mitigation.set_disabled()
        return mitigation

    async def refresh(mitigation: Mitigation) -> Mitigation | None:
        # Called when Brain extends an existing mitigation's expiry.
        # The SDK auto-updates the expiry in SQLite — usually no action needed.
        pass

    while True:
        await mitigator.handle(enable, disable, refresh)

if __name__ == "__main__":
    asyncio.run(main())
```

### Handler Rules

- **Return the `Mitigation` object** to persist it to the local SQLite database. Return `None` to skip persistence.
- Call `mitigation.set_enabled()` after successfully enacting a block, and `mitigation.set_disabled()` after removing one.
- The SDK automatically calls your `disable` handler when a mitigation expires.
- Duplicate mitigations are deduplicated automatically — `enable` is only called for new mitigations.

### Storing Custom Data

Use `set_user_data()` / `get_user_data()` to attach implementation-specific state (e.g. a firewall rule ID) that persists across enable/disable:

```python
async def enable(mitigation: Mitigation) -> Mitigation | None:
    rule_id = create_firewall_rule(...)
    mitigation.set_user_data({"rule_id": rule_id})
    mitigation.set_enabled()
    return mitigation

async def disable(mitigation: Mitigation) -> Mitigation | None:
    rule_id = mitigation.get_user_data()["rule_id"]
    delete_firewall_rule(rule_id)
    mitigation.set_disabled()
    return mitigation
```

### Mitigation Target Types

The `targets` dict will contain exactly one of these keys:

| Key | Fields | Use Case |
|-----|--------|----------|
| `GlobalIp` | `ext_ip` | Block all traffic to/from an external IP |
| `IntExtIp` | `int_ip`, `int_ports`, `ext_ip`, `ext_ports` | Block traffic between a specific internal/external pair |
| `Isolation` | `ip`, `mac` | Completely isolate an internal device |
| `Domain` | `fqdn` | Block a domain |

## Feeder

Feeders push security events into the Cyberbrain from external sources (log feeds, threat intel, etc.). Use `EventBuilder` to construct events.

```python
import asyncio
from nodal_sdk import Feeder
from nodal_sdk.feeder import EventBuilder

async def main():
    feeder = Feeder("my-feed", 4002)
    await feeder.register("127.0.0.1", "http://localhost:8080/api/components/handshake", "token")

    # Build an event targeting an internal device by MAC
    event = EventBuilder(internal_mac="aa:bb:cc:dd:ee:ff", desc="Suspicious outbound traffic")

    # Or target an external IP instead:
    # event = EventBuilder(external_ip="203.0.113.50", desc="Known C2 server activity")

    # Optional fields
    event.set_internal_peer_ip("192.168.1.244")    # peer IP involved
    event.set_external_peer_ip("203.0.113.50")     # or set an external peer
    event.set_internal_peer_mac("11:22:33:44:55:66")  # or a peer by MAC
    event.set_metadata({"source": "ids", "severity": "high"})
    event.set_identity("user@corp.com", "active-directory")  # (name, source)

    feeder.send("event", event.get_data())

if __name__ == "__main__":
    asyncio.run(main())
```

### EventBuilder

| Method | Description |
|--------|-------------|
| `EventBuilder(internal_mac=..., desc=...)` | Create event targeting an internal device by MAC |
| `EventBuilder(external_ip=..., desc=...)` | Create event targeting an external IP |
| `set_metadata(dict)` | Attach key-value metadata |
| `set_identity(name, source)` | Tag the device's identity (e.g. username, hostname) |
| `set_internal_peer_ip(ip)` | Set the peer's internal IP |
| `set_internal_peer_mac(mac)` | Set the peer by internal MAC |
| `set_external_peer_ip(ip)` | Set the peer as an external IP |
| `get_data()` | Returns the constructed `Event` dict |

## Reporter

Reporters subscribe to cases and/or events from the Cyberbrain for downstream processing (SIEM integration, webhook delivery, alerting, etc.).

```python
import asyncio
from nodal_sdk import Reporter
from nodal_sdk.types import Case, Event

async def main():
    reporter = Reporter("my-reporter", 4001)
    await reporter.register("127.0.0.1", "http://localhost:8080/api/components/handshake", "token")

    # Subscribe to what you need:
    reporter.subscribe_all()       # cases and events
    # reporter.subscribe_cases()   # cases only
    # reporter.subscribe_events()  # events only

    async def handle_case(case: Case):
        print(f"Case {case['case_id']}: {case['description']}")
        # case['events'] — list of associated events
        # case['inferences'] — ML-generated threat inferences
        # case['mac'] — target device MAC
        # case['ns_ip'] — suspected C2 / north-south IP
        # case['ips'] — dict of IPs to confidence scores

    async def handle_event(event: Event):
        print(f"Event {event['event_id']}: {event['description']}")

    while True:
        await reporter.handle(handle_case=handle_case, handle_event=handle_event)

if __name__ == "__main__":
    asyncio.run(main())
```

## Types Reference

All types are defined in `nodal_sdk.types` as `TypedDict` classes.

### Case

| Field | Type | Description |
|-------|------|-------------|
| `case_id` | `str` | Unique case identifier |
| `variant` | `str` | `"Activity"` or `"Analyst"` |
| `description` | `str` | Human-readable case description |
| `mac` | `str` | Target device MAC address |
| `ips` | `Dict[str, float]` | Associated IPs with confidence scores |
| `ns_ip` | `str` | Suspected north-south (C2) IP |
| `events` | `List[Event]` | Events that contributed to this case |
| `inferences` | `List[Inference]` | ML threat inferences |
| `fabric` | `NDArray` | Visualization matrix (remove before serializing) |
| `expiry` | `float` | Unix timestamp |
| `ts` | `float` | Unix timestamp |
| `closed` | `bool` | Whether the case is closed |

### Event

| Field | Type | Description |
|-------|------|-------------|
| `event_id` | `str` | Unique event identifier |
| `device` | `DeviceKey` | Target device (`Internal` MAC or `External` IP) |
| `peer` | `DeviceKey` | (optional) Peer device |
| `description` | `str` | Event description |
| `device_ip` | `str` | (optional) Device IP |
| `peer_ip` | `str` | (optional) Peer IP |
| `trigger_packet` | `Dict` | (optional) Packet that triggered the event |
| `identity` | `IdentityData` | (optional) Device identity (`name`, `source`) |
| `metadata` | `Dict[str, str]` | Key-value metadata |
| `ts` | `float` | Unix timestamp |

### Mitigation

| Field | Type | Description |
|-------|------|-------------|
| `mitigation_id` | `str` | Unique identifier |
| `mitigator` | `str \| None` | Name of the mitigator that handled it |
| `targets` | `MitigationType` | Contains one of: `GlobalIp`, `IntExtIp`, `Isolation`, `Domain` |
| `status` | `str` | `"Requested"`, `"Unrequested"`, `"Enabled"`, or `"Disabled"` |
| `tag` | `str` | Descriptive tag |
| `case_id` | `str \| None` | Associated case |
| `ts` | `float` | Unix timestamp |
| `expiry` | `float` | Unix timestamp |

## Examples

The `examples/` directory contains production-ready component implementations:

| Example | Type | Description |
|---------|------|-------------|
| `aws_acl.py` | Mitigator | AWS Network ACL deny rules via boto3 |
| `meraki_mitigator.py` | Mitigator | Cisco Meraki L3 firewall rules |
| `local_ufw.py` | Mitigator | Linux UFW route deny rules |
| `case_printer.py` | Reporter | Print cases to stdout |
| `webhook_case_reporter.py` | Reporter | POST cases to a webhook URL |
| `syslog.py` | Reporter | Syslog output in JSON or CEF format |
| `webhooks/CaseInvestigator.py` | Reporter | AI-powered case investigation with Claude |
| `office365/` | Feeder | Microsoft Graph change notifications: OneDrive and SharePoint file changes |

## Project Structure

```
nodal-sdk/
├── nodal_sdk/           # SDK package
│   ├── __init__.py      # Exports: Mitigator, Feeder, Reporter, Component
│   ├── types.py         # TypedDict definitions
│   ├── component.py     # Base Component class (connection to brain + handshake)
│   ├── mitigator.py     # Mitigator + Mitigation wrapper
│   ├── feeder.py        # Feeder + EventBuilder
│   ├── reporter.py      # Reporter (subscribe + handle)
│   ├── tls.py           # Key, CSR and certificate enrollment with Ghost
│   ├── convert.py       # dict <-> protobuf conversion
│   └── pb/              # Generated protobuf/gRPC code (do not edit)
├── proto/               # Protobuf definitions (cb.common.v1, cb.components.v1)
├── scripts/gen_proto.sh # Regenerates nodal_sdk/pb from proto/
├── tests/               # python -m unittest discover tests
├── base/                # Minimal implementation skeletons
├── examples/            # Production-ready examples
└── pyproject.toml
```
