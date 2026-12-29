"""
Nodal SDK Syslog Reporter

This module provides SIEM-friendly syslog output for Nodal security cases.
Supports two output formats:

1. JSON Format:
   - Modern, structured JSON output
   - Best for: Microsoft Sentinel, Devo, Splunk with proper configuration
   - Each case generates 3 types of entries: metadata, events, C2 chains

2. CEF Format (default):
   - Common Event Format standard
   - Best for: Traditional SIEMs (QRadar, ArcSight), legacy systems
   - Native SIEM parsing without configuration

Usage:
    python syslog.py          # first run writes syslog.yaml; edit it and run again

    # The format is OUTPUT_FORMAT in syslog.yaml; the environment overrides it:
    NODAL_SYSLOG_FORMAT=json python syslog.py

Example outputs:
    JSON: NODAL_CASE_META: {"case_id":"123","event_ids":["e1","e2"],...}
    CEF: NODAL_CEF_CASE_META: CEF:0|Nodal|SDK|1.0|1001|Security Case Metadata|5|cs1=123...
"""

import asyncio
import json
import os
import syslog
import time
import traceback
from typing import Any, Dict

import yaml

from nodal_sdk import Reporter
from nodal_sdk.types import Case, DeviceKey


def device_value(key: DeviceKey | Dict | None) -> str:
    """The address in a DeviceKey ({"Internal": mac}, {"External": ip}, ...), or ""."""
    if not key:
        return ""
    return next(iter(key.values()), "")


def device_mac(key: DeviceKey | Dict | None) -> str:
    """The MAC of an internal device, or "" for any other kind of key."""
    return (key or {}).get("Internal", "")


def chain_parts(chain: Dict[str, Any]) -> Dict[str, Any]:
    """Actor, gateway and endpoint of a C2 chain, plus a readable key for the whole chain."""
    hops = [device_value(k) for k in chain.get("chain", [])]
    instances = chain.get("instances", [])
    return {
        "actor": hops[0] if hops else "",
        "gw": hops[-2] if len(hops) >= 2 else "",
        "ns": hops[-1] if hops else "",
        "chain_key": ", ".join(hops),
        "average": chain.get("average"),
        "instance_count": len(instances),
        "max_score": max((i.get("score", 0.0) for i in instances), default=None),
        "ts": chain.get("ts", ""),
    }


def write_syslog(priority: int, message: str):
    syslog.openlog("nodal-sdk", syslog.LOG_PID, syslog.LOG_LOCAL0)
    syslog.syslog(priority, message)
    syslog.closelog()


def write_case_to_syslog_flattened(case: Case):
    """
    Write case data to syslog as separate entries for better SIEM ingestion.
    Creates separate log entries for case metadata, events and C2 chains.
    All nested structures are flattened for optimal SIEM field extraction.
    """
    try:
        base_timestamp = time.time()
        events = case.get("events", [])
        chains = case.get("chains", [])
        device = case.get("device_id")
        identity = case.get("identity") or {}

        # 1. First, send case metadata with references to events and chains
        case_metadata = {
            "timestamp": base_timestamp,
            "source": "nodal_sdk",
            "component": "case_reporter",
            "event_type": "security_case_metadata",
            "case_id": case.get("case_id", ""),
            "group_id": case.get("group_id", ""),
            "variant": case.get("variant", ""),
            "description": case.get("description", ""),
            "summary": case.get("summary", ""),
            "device": device_value(device),
            "mac": device_mac(device),
            "identity_name": identity.get("name", ""),
            "identity_source": identity.get("source", ""),
            "actor_ip": case.get("actor_ip", ""),
            "ips": case.get("ips", {}),
            "ns_ip": case.get("ns_ip", ""),
            "fqdn": case.get("fqdn", ""),
            "surprise": case.get("surprise", ""),
            "confidence": case.get("confidence", ""),
            "ts": case.get("ts", ""),
            "closed": case.get("closed", ""),
            # Reference arrays for correlation
            "event_ids": [event["event_id"] for event in events],
            "event_count": len(events),
            "chain_count": len(chains),
        }
        write_syslog(
            syslog.LOG_INFO,
            f"NODAL_CASE_META: {json.dumps(case_metadata, separators=(',', ':'))}",
        )

        # 2. Send each event as a separate syslog entry with flattened structure
        for event in events:
            trigger_packet = event.get("trigger_packet") or {}
            transport = trigger_packet.get("transport") or {}
            event_identity = event.get("identity") or {}

            event_entry = {
                "timestamp": base_timestamp,
                "source": "nodal_sdk",
                "component": "case_reporter",
                "event_type": "security_case_event",
                "case_id": case.get("case_id", ""),  # For correlation
                "event_id": event["event_id"],
                "event_ts": event["ts"],
                "event_description": event["description"],
                "event_device": device_value(event.get("device")),
                "event_device_ip": event.get("device_ip", ""),
                "event_peer": device_value(event.get("peer")),
                "event_peer_ip": event.get("peer_ip", ""),
                "event_identity_name": event_identity.get("name", ""),
                "event_identity_source": event_identity.get("source", ""),
                "event_weight": event.get("weight", ""),
                "event_surprise": event.get("surprise", ""),
                "event_metadata": event.get("metadata", {}),
                # Flattened trigger packet fields
                "trigger_packet_src_ip": trigger_packet.get("src_ip", ""),
                "trigger_packet_dest_ip": trigger_packet.get("dest_ip", ""),
                "trigger_packet_src_mac": trigger_packet.get("src_mac", ""),
                "trigger_packet_dest_mac": trigger_packet.get("dest_mac", ""),
                "trigger_packet_src_dev_type": trigger_packet.get("src_dev_type", ""),
                "trigger_packet_dest_dev_type": trigger_packet.get("dest_dev_type", ""),
                "trigger_packet_size": trigger_packet.get("size", ""),
                "trigger_packet_ts": trigger_packet.get("ts", ""),
                "trigger_packet_probe_name": trigger_packet.get("probe_name", ""),
                # Flattened transport fields
                "trigger_packet_transport_protocol": transport.get("protocol", ""),
                "trigger_packet_transport_p_type": transport.get("p_type", ""),
                "trigger_packet_transport_p_subtype": transport.get("p_subtype", ""),
                "trigger_packet_transport_flags": transport.get("flags", ""),
                "trigger_packet_transport_src_port": transport.get("src_port", ""),
                "trigger_packet_transport_dest_port": transport.get("dest_port", ""),
            }
            write_syslog(
                syslog.LOG_INFO,
                f"NODAL_CASE_EVENT: {json.dumps(event_entry, separators=(',', ':'))}",
            )

        # 3. Send each C2 chain as a separate syslog entry
        for index, chain in enumerate(chains):
            parts = chain_parts(chain)
            chain_entry = {
                "timestamp": base_timestamp,
                "source": "nodal_sdk",
                "component": "case_reporter",
                "event_type": "security_case_chain",
                "case_id": case.get("case_id", ""),  # For correlation
                "chain_index": index,
                "chain_ts": parts["ts"],
                "chain_actor": parts["actor"],
                "chain_gw": parts["gw"],
                "chain_ns": parts["ns"],
                "chain_key": parts["chain_key"],
                "chain_average": parts["average"],
                "chain_instance_count": parts["instance_count"],
                "chain_max_score": parts["max_score"],
            }
            write_syslog(
                syslog.LOG_INFO,
                f"NODAL_CASE_CHAIN: {json.dumps(chain_entry, separators=(',', ':'))}",
            )

        print(
            f"Case {case.get('case_id', '')} written to syslog as {len(events)} events and {len(chains)} chains at {base_timestamp}"
        )

    except Exception as e:
        print(f"Error writing case to syslog: {e}")
        raise


def escape_cef_header(value):
    """
    Escape special characters in CEF header fields.
    """
    if value is None:
        return ""
    return str(value).replace("\\", "\\\\").replace("|", "\\|")


def escape_cef_extension(value):
    """
    Escape special characters in CEF extension values.
    """
    if value is None:
        return ""
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )


def format_cef_extensions(data_dict):
    """
    Format a dictionary as CEF extension key=value pairs.
    """
    extensions = []
    for key, value in data_dict.items():
        # a label is only written alongside its value
        if key.endswith("Label") and data_dict.get(key[: -len("Label")]) is None:
            continue
        if value is not None:
            # Convert lists/arrays to comma-separated strings
            if isinstance(value, list):
                value = ",".join(str(v) for v in value)
            escaped_value = escape_cef_extension(value)
            extensions.append(f"{key}={escaped_value}")
    return " ".join(extensions)


def write_case_to_syslog_cef(case: Case):
    """
    Write case data to syslog in CEF format for SIEM ingestion.
    Creates separate CEF entries for case metadata, events and C2 chains.
    All nested structures are flattened into CEF extension fields for optimal SIEM parsing.

    Required for QRadar and ArcSight
    """
    try:
        base_timestamp = time.time()

        # CEF Header constants
        cef_version = "0"
        device_vendor = escape_cef_header("Nodal")
        device_product = escape_cef_header("SDK")
        device_version = escape_cef_header("1.0")
        header = f"CEF:{cef_version}|{device_vendor}|{device_product}|{device_version}"

        # 1. Send case metadata as CEF
        case_ips = case.get("ips", {})
        case_events = case.get("events", [])
        case_chains = case.get("chains", [])
        device = case.get("device_id")
        identity = case.get("identity") or {}

        case_metadata_extensions = {
            "cs1": case.get("case_id", ""),  # Custom String 1 = Case ID
            "cs1Label": "CaseID",
            "cs2": case.get("variant", ""),  # Custom String 2 = Variant
            "cs2Label": "Variant",
            "msg": case.get("description", ""),
            "smac": device_mac(device),  # Source MAC (internal devices only)
            "src": case.get("actor_ip")
            or (list(case_ips.keys())[0] if case_ips else ""),  # Source IP
            "dhost": case.get("fqdn", ""),  # Destination host
            "suser": identity.get("name", ""),  # Identity, if brain attributed one
            "cn1": len(case_events),  # Custom Number 1 = Event Count
            "cn1Label": "EventCount",
            "cn2": len(case_chains),  # Custom Number 2 = Chain Count
            "cn2Label": "ChainCount",
            "rt": int(
                case.get("ts", base_timestamp) * 1000
            ),  # Receipt time in milliseconds
            "cs3": ",".join(
                [event.get("event_id", "") for event in case_events]
            ),  # Event IDs
            "cs3Label": "EventIDs",
            "cs4": case.get("summary", ""),
            "cs4Label": "Summary",
            "cs5": "true" if case.get("closed", False) else "false",
            "cs5Label": "Closed",
            "cs6": case.get("ns_ip", ""),
            "cs6Label": "NamespaceIP",
            "cfp1": case.get("confidence"),
            "cfp1Label": "Confidence",
            "cfp2": case.get("surprise"),
            "cfp2Label": "Surprise",
            "flexString2": case.get("group_id"),
            "flexString2Label": "GroupID",
        }

        # Add additional IPs if present
        if len(case_ips) > 1:
            additional_ips = list(case_ips.keys())[1:]
            case_metadata_extensions["flexString1"] = ",".join(additional_ips)
            case_metadata_extensions["flexString1Label"] = "AdditionalIPs"

        extensions_str = format_cef_extensions(case_metadata_extensions)
        write_syslog(
            syslog.LOG_INFO,
            f"NODAL_CEF_CASE_META: {header}|1001|Security Case Metadata|5|{extensions_str}",
        )

        # 2. Send each event as a separate CEF entry with flattened structure
        for event in case_events:
            trigger_packet = event.get("trigger_packet") or {}
            transport = trigger_packet.get("transport") or {}
            event_identity = event.get("identity") or {}

            event_extensions = {
                "cs1": case.get("case_id", ""),  # Case ID for correlation
                "cs1Label": "CaseID",
                "cs2": event.get("event_id", ""),  # Event ID
                "cs2Label": "EventID",
                "smac": device_mac(event.get("device")),  # Source MAC
                "dmac": device_mac(event.get("peer")),  # Destination MAC
                "src": event.get("device_ip", ""),  # Source IP
                "dst": event.get("peer_ip", ""),  # Destination IP
                "suser": event_identity.get("name", ""),
                "msg": event.get("description"),
                "rt": int(event.get("ts", base_timestamp) * 1000),  # Receipt time
                # Flattened trigger packet fields
                "cs3": trigger_packet.get("src_ip", ""),
                "cs3Label": "TriggerPacketSrcIP",
                "cs4": trigger_packet.get("dest_ip", ""),
                "cs4Label": "TriggerPacketDestIP",
                "cs5": trigger_packet.get("src_mac", ""),
                "cs5Label": "TriggerPacketSrcMAC",
                "cs6": trigger_packet.get("dest_mac", ""),
                "cs6Label": "TriggerPacketDestMAC",
                "cn3": trigger_packet.get("size", ""),
                "cn3Label": "TriggerPacketSize",
                "cn4": trigger_packet.get("ts", ""),
                "cn4Label": "TriggerPacketTimestamp",
                "cfp1": event.get("weight"),
                "cfp1Label": "Weight",
                "cfp2": event.get("surprise"),
                "cfp2Label": "Surprise",
                # Flattened transport fields
                "flexString1": transport.get("protocol", ""),
                "flexString1Label": "TriggerTransportProtocol",
                "flexString2": str(transport.get("p_type", "")),
                "flexString2Label": "TriggerTransportType",
                "flexString3": str(transport.get("p_subtype", "")),
                "flexString3Label": "TriggerTransportSubtype",
                "flexNumber1": transport.get("flags", ""),
                "flexNumber1Label": "TriggerTransportFlags",
                "flexNumber2": transport.get("src_port", ""),
                "flexNumber2Label": "TriggerTransportSrcPort",
                "flexNumber3": transport.get("dest_port", ""),
                "flexNumber3Label": "TriggerTransportDestPort",
                # Additional fields
                "deviceCustomString1": trigger_packet.get("src_dev_type", ""),
                "deviceCustomString1Label": "TriggerSrcDevType",
                "deviceCustomString2": trigger_packet.get("dest_dev_type", ""),
                "deviceCustomString2Label": "TriggerDestDevType",
                "deviceCustomString3": trigger_packet.get("probe_name", ""),
                "deviceCustomString3Label": "TriggerProbeName",
            }

            # Devices that aren't internal (external IPs etc.) have no MAC to put in smac/dmac
            if not device_mac(event.get("device")):
                event_extensions["deviceCustomString4"] = device_value(event.get("device"))
                event_extensions["deviceCustomString4Label"] = "Device"
            if event.get("peer") and not device_mac(event.get("peer")):
                event_extensions["deviceCustomString5"] = device_value(event.get("peer"))
                event_extensions["deviceCustomString5Label"] = "Peer"

            # Add event metadata if present
            metadata = event.get("metadata") or {}
            if metadata:
                event_extensions["deviceCustomString6"] = json.dumps(metadata)
                event_extensions["deviceCustomString6Label"] = "EventMetadata"

            extensions_str = format_cef_extensions(event_extensions)
            write_syslog(
                syslog.LOG_INFO,
                f"NODAL_CEF_CASE_EVENT: {header}|1002|Security Case Event|6|{extensions_str}",
            )

        # 3. Send each C2 chain as a separate CEF entry
        for index, chain in enumerate(case_chains):
            parts = chain_parts(chain)
            chain_extensions = {
                "cs1": case.get("case_id", ""),  # Case ID for correlation
                "cs1Label": "CaseID",
                "cn1": index,
                "cn1Label": "ChainIndex",
                "cs2": parts["actor"],  # Actor (MAC for internal devices)
                "cs2Label": "Actor",
                "src": parts["gw"],  # Gateway as source
                "dst": parts["ns"],  # Endpoint as destination
                "rt": int((parts["ts"] or base_timestamp) * 1000),  # Receipt time
                "cs3": parts["chain_key"],
                "cs3Label": "ChainKey",
                "cfp1": parts["average"],
                "cfp1Label": "AverageScore",
                "cfp2": parts["max_score"],
                "cfp2Label": "MaxScore",
                "cn2": parts["instance_count"],
                "cn2Label": "InstanceCount",
            }
            actor_key = (chain.get("chain") or [None])[0]
            if device_mac(actor_key):
                chain_extensions["smac"] = parts["actor"]

            extensions_str = format_cef_extensions(chain_extensions)
            write_syslog(
                syslog.LOG_INFO,
                f"NODAL_CEF_CASE_CHAIN: {header}|1003|Security Case C2 Chain|7|{extensions_str}",
            )

        print(
            f"Case {case.get('case_id', '')} written to syslog in CEF format as {len(case_events)} events and {len(case_chains)} chains at {base_timestamp}"
        )

    except Exception as e:
        print(f"Error writing case to syslog (CEF): {e}")
        write_syslog(
            syslog.LOG_ERR,
            f"NODAL_ERROR: Failed to log case (CEF) {case.get('case_id', 'unknown')}: {str(e)}",
        )
        raise


async def main():
    cf = "syslog.yaml"
    conf = None
    if os.path.isfile(cf):
        print("loading config from " + cf, flush=True)
        with open(cf, "r") as f:
            conf = yaml.safe_load(f)
    else:
        with open(cf, "w") as fout:
            fout.write('COMPONENT_NAME: "" # Component name configured in your ghost\n')
            fout.write(
                'COMPONENT_TOKEN: "" # Component token configured in your ghost\n'
            )
            fout.write(
                'COMPONENT_IP: "127.0.0.1" # Addr where brain can reach this component\n'
            )
            fout.write(
                "LISTEN_PORT: 4001  # Port for brain to connect to this component on\n"
            )
            fout.write(
                'GHOST_URL: "http://localhost:8080/api/components/handshake" # usually https://<ghost fqdn>/api/components/handshake\n'
            )
            fout.write(
                '# CONNECT_BRAIN_URI: "https://brain.example.com:3334" # connect to brain, for when it cannot reach us\n'
                '# CA_CERT: "ca.crt" # trust only this CA; by default it is the one from ghost\n'
            )
            fout.write(
                'OUTPUT_FORMAT: "cef" # "cef" (QRadar, ArcSight) or "json" (Sentinel, Devo, Splunk)\n'
            )
        print("wrote config file " + cf + " in local dir, please edit it")
        exit(1)

    # NODAL_SYSLOG_FORMAT in the environment overrides OUTPUT_FORMAT
    output_format = (
        os.getenv("NODAL_SYSLOG_FORMAT") or conf.get("OUTPUT_FORMAT") or "cef"
    ).lower()
    if output_format not in ["json", "cef"]:
        print(f"Warning: Unknown format '{output_format}', defaulting to JSON")
        output_format = "json"

    write_syslog(
        syslog.LOG_INFO,
        f"NODAL_STARTUP: Syslog reporter starting with {output_format.upper()} format",
    )
    print("Starting Nodal SDK Syslog Reporter...")
    print(
        f"Cases will be written to syslog in {output_format.upper()} format for SIEM ingestion"
    )

    reporter = Reporter(conf["COMPONENT_NAME"], conf.get("LISTEN_PORT"))
    await reporter.register(
        conf.get("COMPONENT_IP"),
        conf["GHOST_URL"],
        conf["COMPONENT_TOKEN"],
        ca_cert=conf.get("CA_CERT"),
        connect_brain_uri=conf.get("CONNECT_BRAIN_URI"),
    )
    reporter.subscribe_cases()

    async def handle_case(case: Case | Any):
        if output_format == "cef":
            write_case_to_syslog_cef(case)
        else:
            write_case_to_syslog_flattened(case)

    try:
        while True:
            try:
                await reporter.handle(handle_case=handle_case)
            except Exception as e:
                # one bad case shouldn't stop the reporter
                traceback.print_exception(e)
    finally:
        write_syslog(syslog.LOG_INFO, "NODAL_SHUTDOWN: Syslog reporter stopping")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nShutdown signal received")
