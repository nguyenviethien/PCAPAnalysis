from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
import math
from pathlib import Path
import struct
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from scapy.all import ICMP, IP, Raw, TCP, UDP, PcapReader, rdpcap


MAX_REASONABLE_RTP_GAP = 128
PDF_FONT_NAME = "PcapReportFont"


MAVLINK_MESSAGE_DEFINITIONS: dict[int, tuple[str, int | None]] = {
    0: ("HEARTBEAT", 50),
    1: ("SYS_STATUS", 124),
    24: ("GPS_RAW_INT", 24),
    30: ("ATTITUDE", 39),
    33: ("GLOBAL_POSITION_INT", 104),
    66: ("REQUEST_DATA_STREAM", 148),
    76: ("COMMAND_LONG", 152),
    77: ("COMMAND_ACK", 143),
    242: ("HOME_POSITION", 104),
    250: ("DEBUG_VECT", 49),
    260: ("CAMERA_SETTINGS", 146),
    265: ("MOUNT_ORIENTATION", 26),
    285: ("GIMBAL_DEVICE_ATTITUDE_STATUS", 137),
}

MAVLINK_PORTS = {14550, 14551}
MAX_MAVLINK_PACKETS_FOR_DISPLAY = 5000
MAV_TYPE_NAMES = {6: "GCS", 26: "GIMBAL", 30: "CAMERA"}
MAV_AUTOPILOT_NAMES = {0: "GENERIC", 8: "INVALID"}
MAV_COMPONENT_ROLES = {1: "AUTOPILOT", 100: "CAMERA", 154: "GIMBAL", 190: "GCS / MISSIONPLANNER"}


@dataclass
class RtpObservation:
    timestamp: float
    sequence: int
    ssrc: int
    checksum_state: str


@dataclass
class FlowStats:
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    frames: int = 0
    bytes_total: int = 0
    first_seen: float | None = None
    last_seen: float | None = None
    udp_checksum_good: int = 0
    udp_checksum_bad: int = 0
    udp_checksum_other: int = 0
    rtp_packets: int = 0
    rtp_estimated_lost: int = 0
    rtp_loss_events: int = 0
    rtp_max_delta_ms: float = 0.0
    rtp_ssrcs: Counter = field(default_factory=Counter)
    rtp_observations: list[RtpObservation] = field(default_factory=list)
    rtp_dominant_ssrc: int | None = None
    rtp_packets_analyzed: int = 0
    rtp_excluded_bad_checksum: int = 0
    rtp_excluded_non_dominant_ssrc: int = 0
    rtp_suspicious_seq_jumps: int = 0
    rtp_duplicate_sequences: int = 0

    def register_packet(self, size_bytes: int, ts: float) -> None:
        self.frames += 1
        self.bytes_total += size_bytes
        if self.first_seen is None:
            self.first_seen = ts
        self.last_seen = ts


@dataclass
class MavlinkMessageStats:
    message_id: int
    name: str
    count: int = 0
    first_seen: float | None = None
    last_seen: float | None = None
    systems: Counter = field(default_factory=Counter)
    components: Counter = field(default_factory=Counter)
    directions: Counter = field(default_factory=Counter)
    crc: Counter = field(default_factory=Counter)
    last_fields: dict[str, Any] = field(default_factory=dict)

    def register(self, frame: dict[str, Any], timestamp: float, direction: str) -> None:
        self.count += 1
        if self.first_seen is None:
            self.first_seen = timestamp
        self.last_seen = timestamp
        self.systems[frame["system_id"]] += 1
        self.components[frame["component_id"]] += 1
        self.directions[direction] += 1
        self.crc[frame["crc_status"]] += 1
        if frame["fields"]:
            self.last_fields = frame["fields"]


FINDING_TEXT = {
    "UDP main flows": {"vi": "Các luồng UDP chính", "en": "Main UDP flows"},
    "UDP checksum status": {"vi": "Tình trạng UDP checksum", "en": "UDP checksum status"},
    "Suspicious destination IP variants": {"vi": "Các destination IP bất thường", "en": "Suspicious destination IP variants"},
    "Suspicious UDP destination ports": {"vi": "Các UDP destination port bất thường", "en": "Suspicious UDP destination ports"},
    "RTP sequence discontinuity / clean loss": {"vi": "RTP clean loss sau khi lọc packet nghi ngờ corrupt", "en": "RTP clean loss after excluding suspicious packets"},
    "Suspicious RTP sequence jumps": {"vi": "RTP sequence jumps bất thường", "en": "Suspicious RTP sequence jumps"},
    "Abnormal SSRC variants": {"vi": "Các SSRC bất thường", "en": "Abnormal SSRC variants"},
}


def analyze_pcap(path: str | Path, original_name: str | None = None) -> dict[str, Any]:
    packets = rdpcap(str(path))

    flow_map: dict[tuple[str, int, str, int], FlowStats] = {}
    src_ip_to_dsts: dict[str, Counter] = defaultdict(Counter)
    src_endpoint_to_dst_ports: dict[tuple[str, int], Counter] = defaultdict(Counter)
    suspicious_dest_ips: Counter = Counter()
    suspicious_dst_ports: Counter = Counter()
    checksum_counters: Counter = Counter()
    mavlink_messages: dict[int, MavlinkMessageStats] = {}
    mavlink_versions: Counter = Counter()
    mavlink_crc: Counter = Counter()
    mavlink_components: Counter = Counter()
    mavlink_directions: Counter = Counter()
    mavlink_packet_details: list[dict[str, Any]] = []
    mavlink_packet_count = 0
    mavlink_frames = 0
    total_packets = len(packets)
    udp_packets = 0

    capture_start = float(packets[0].time) if packets else 0.0

    for packet_number, pkt in enumerate(packets, start=1):
        if IP not in pkt or UDP not in pkt:
            continue

        udp_packets += 1
        ip = pkt[IP]
        udp = pkt[UDP]
        ts = float(pkt.time)
        key = (ip.src, int(udp.sport), ip.dst, int(udp.dport))
        flow = flow_map.get(key)
        if flow is None:
            flow = FlowStats(ip.src, int(udp.sport), ip.dst, int(udp.dport))
            flow_map[key] = flow

        flow.register_packet(len(bytes(udp.payload)), ts)
        src_ip_to_dsts[ip.src][ip.dst] += 1
        src_endpoint_to_dst_ports[(ip.src, int(udp.sport))][int(udp.dport)] += 1

        checksum_state = classify_udp_checksum(ip, udp)
        checksum_counters[checksum_state] += 1
        if checksum_state == "good":
            flow.udp_checksum_good += 1
        elif checksum_state == "bad":
            flow.udp_checksum_bad += 1
        else:
            flow.udp_checksum_other += 1

        rtp = try_parse_rtp(udp)
        if rtp is not None:
            flow.rtp_packets += 1
            flow.rtp_ssrcs[rtp["ssrc"]] += 1
            flow.rtp_observations.append(
                RtpObservation(
                    timestamp=ts,
                    sequence=rtp["sequence"],
                    ssrc=rtp["ssrc"],
                    checksum_state=checksum_state,
                )
            )

        if int(udp.sport) in MAVLINK_PORTS or int(udp.dport) in MAVLINK_PORTS:
            direction = f"{ip.src}:{int(udp.sport)} -> {ip.dst}:{int(udp.dport)}"
            parsed_frames = parse_mavlink_frames(bytes(udp.payload))
            if parsed_frames:
                mavlink_packet_count += 1
            if parsed_frames and len(mavlink_packet_details) < MAX_MAVLINK_PACKETS_FOR_DISPLAY:
                mavlink_packet_details.append({
                    "packet_number": packet_number,
                    "timestamp": round(ts, 6),
                    "time_offset_ms": round((ts - capture_start) * 1000.0, 3),
                    "src_ip": ip.src,
                    "src_port": int(udp.sport),
                    "dst_ip": ip.dst,
                    "dst_port": int(udp.dport),
                    "udp_payload_length": len(bytes(udp.payload)),
                    "udp_checksum": checksum_state,
                    "frames": parsed_frames,
                })
            for frame in parsed_frames:
                mavlink_frames += 1
                mavlink_versions[frame["version"]] += 1
                mavlink_crc[frame["crc_status"]] += 1
                mavlink_components[(frame["system_id"], frame["component_id"])] += 1
                mavlink_directions[direction] += 1
                stats = mavlink_messages.get(frame["message_id"])
                if stats is None:
                    stats = MavlinkMessageStats(frame["message_id"], frame["name"])
                    mavlink_messages[frame["message_id"]] = stats
                stats.register(frame, ts, direction)

    dominant_dests = infer_dominant_destinations(src_ip_to_dsts)
    dominant_ports = infer_dominant_ports(src_endpoint_to_dst_ports)

    for flow in flow_map.values():
        finalize_rtp_metrics(flow)

        expected_dst = dominant_dests.get(flow.src_ip)
        if expected_dst and flow.dst_ip != expected_dst:
            suspicious_dest_ips[(flow.src_ip, flow.dst_ip)] += flow.frames

        expected_port = dominant_ports.get((flow.src_ip, flow.src_port))
        if expected_port and flow.dst_port != expected_port:
            suspicious_dst_ports[(flow.src_ip, flow.src_port, flow.dst_port)] += flow.frames

    flows = sorted(flow_map.values(), key=lambda item: (item.frames, item.bytes_total), reverse=True)
    main_flows = [flow_to_dict(flow) for flow in flows[:10]]
    findings = build_findings(flows, dominant_dests, dominant_ports, suspicious_dest_ips, suspicious_dst_ports, checksum_counters)
    mavlink_report = build_mavlink_report(
        mavlink_frames,
        mavlink_messages,
        mavlink_versions,
        mavlink_crc,
        mavlink_components,
        mavlink_directions,
        mavlink_packet_details,
        mavlink_packet_count,
    )

    report = {
        "file_name": original_name or Path(path).name,
        "packet_count": total_packets,
        "udp_packet_count": udp_packets,
        "checksum": {
            "good": checksum_counters["good"],
            "bad": checksum_counters["bad"],
            "other": checksum_counters["other"],
            "bad_percent": round((checksum_counters["bad"] / udp_packets) * 100.0, 2) if udp_packets else 0.0,
        },
        "main_flows": main_flows,
        "expected_destinations": dominant_dests,
        "expected_ports": {f"{src_ip}:{src_port}": dst_port for (src_ip, src_port), dst_port in dominant_ports.items()},
        "findings": findings,
        "mavlink": mavlink_report,
        "short_conclusion_vi": build_conclusion_vi(findings, checksum_counters, udp_packets),
        "short_conclusion_en": build_conclusion_en(findings, checksum_counters, udp_packets),
    }
    report["charts"] = build_chart_data(report)
    return report


def parse_mavlink_frames(payload: bytes) -> list[dict[str, Any]]:
    """Extract MAVLink 1 and 2 frames from one UDP datagram.

    A datagram may contain several frames or leading noise. Truncated frames are
    ignored; the scanner resumes at the next possible magic byte.
    """
    frames: list[dict[str, Any]] = []
    offset = 0
    while offset < len(payload):
        magic = payload[offset]
        if magic == 0xFE:  # MAVLink 1
            if offset + 8 > len(payload):
                break
            payload_length = payload[offset + 1]
            frame_length = payload_length + 8
            if offset + frame_length > len(payload):
                offset += 1
                continue
            message_id = payload[offset + 5]
            message_payload = payload[offset + 6 : offset + 6 + payload_length]
            checksum_offset = offset + 6 + payload_length
            checksum = int.from_bytes(payload[checksum_offset : checksum_offset + 2], "little")
            crc_status = mavlink_crc_status(
                payload[offset + 1 : offset + 6 + payload_length], message_id, checksum
            )
            name, _ = MAVLINK_MESSAGE_DEFINITIONS.get(message_id, (f"MSG_{message_id}", None))
            frames.append(
                {
                    "version": 1,
                    "sequence": payload[offset + 2],
                    "system_id": payload[offset + 3],
                    "component_id": payload[offset + 4],
                    "message_id": message_id,
                    "name": name,
                    "crc_status": crc_status,
                    "payload_length": payload_length,
                    "payload_hex": message_payload.hex(" "),
                    "raw_hex": payload[offset : offset + frame_length].hex(" "),
                    "fields": decode_mavlink_payload_or_preview(message_id, message_payload),
                }
            )
            offset += frame_length
            continue

        if magic == 0xFD:  # MAVLink 2
            if offset + 12 > len(payload):
                break
            payload_length = payload[offset + 1]
            incompat_flags = payload[offset + 2]
            signature_length = 13 if incompat_flags & 0x01 else 0
            frame_length = payload_length + 12 + signature_length
            if offset + frame_length > len(payload):
                offset += 1
                continue
            message_id = int.from_bytes(payload[offset + 7 : offset + 10], "little")
            message_payload = payload[offset + 10 : offset + 10 + payload_length]
            checksum_offset = offset + 10 + payload_length
            checksum = int.from_bytes(payload[checksum_offset : checksum_offset + 2], "little")
            crc_status = mavlink_crc_status(
                payload[offset + 1 : offset + 10 + payload_length], message_id, checksum
            )
            name, _ = MAVLINK_MESSAGE_DEFINITIONS.get(message_id, (f"MSG_{message_id}", None))
            frames.append(
                {
                    "version": 2,
                    "sequence": payload[offset + 4],
                    "system_id": payload[offset + 5],
                    "component_id": payload[offset + 6],
                    "message_id": message_id,
                    "name": name,
                    "crc_status": crc_status,
                    "payload_length": payload_length,
                    "signed": bool(signature_length),
                    "payload_hex": message_payload.hex(" "),
                    "raw_hex": payload[offset : offset + frame_length].hex(" "),
                    "fields": decode_mavlink_payload_or_preview(message_id, message_payload),
                }
            )
            offset += frame_length
            continue
        offset += 1
    return frames


def mavlink_crc_status(data: bytes, message_id: int, received_crc: int) -> str:
    definition = MAVLINK_MESSAGE_DEFINITIONS.get(message_id)
    if definition is None or definition[1] is None:
        return "unknown"
    crc = 0xFFFF
    for value in data:
        crc = mavlink_crc_accumulate(value, crc)
    crc = mavlink_crc_accumulate(definition[1], crc)
    return "valid" if crc == received_crc else "invalid"


def mavlink_crc_accumulate(value: int, crc: int) -> int:
    tmp = value ^ (crc & 0xFF)
    tmp ^= (tmp << 4) & 0xFF
    return (
        ((crc >> 8) ^ (tmp << 8) ^ (tmp << 3) ^ (tmp >> 4)) & 0xFFFF
    )


def decode_mavlink_payload(message_id: int, payload: bytes) -> dict[str, Any]:
    try:
        if message_id == 0 and len(payload) >= 9:
            custom_mode, vehicle_type, autopilot, base_mode, status, version = struct.unpack_from("<IBBBBB", payload)
            return {
                "custom_mode": custom_mode,
                "type": MAV_TYPE_NAMES.get(vehicle_type, vehicle_type),
                "autopilot": MAV_AUTOPILOT_NAMES.get(autopilot, autopilot),
                "base_mode": base_mode,
                "system_status": status,
                "mavlink_version": version,
            }
        if message_id == 1 and len(payload) >= 31:
            values = struct.unpack_from("<IIIHHhHHHHHHb", payload)
            return {
                "sensors_present": f"0x{values[0]:08X}",
                "sensors_enabled": f"0x{values[1]:08X}",
                "sensors_health": f"0x{values[2]:08X}",
                "load_percent": round(values[3] / 10, 1),
                "battery_voltage_v": round(values[4] / 1000, 3),
                "battery_current_a": None if values[5] == -1 else round(values[5] / 100, 2),
                "battery_remaining_percent": values[12],
            }
        if message_id == 24 and len(payload) >= 30:
            values = struct.unpack_from("<QiiiHHHHBB", payload)
            return {
                "time_usec": values[0], "latitude_deg": scaled(values[1], 1e7),
                "longitude_deg": scaled(values[2], 1e7), "altitude_m": scaled(values[3], 1000),
                "eph": nullable_scaled(values[4], 100), "epv": nullable_scaled(values[5], 100),
                "velocity_m_s": nullable_scaled(values[6], 100), "course_deg": nullable_scaled(values[7], 100),
                "fix_type": values[8], "satellites_visible": values[9],
            }
        if message_id == 30 and len(payload) >= 28:
            values = struct.unpack_from("<Iffffff", payload)
            return {
                "time_boot_ms": values[0], "roll_deg": radians_to_degrees(values[1]),
                "pitch_deg": radians_to_degrees(values[2]), "yaw_deg": radians_to_degrees(values[3]),
                "roll_speed_rad_s": rounded(values[4]), "pitch_speed_rad_s": rounded(values[5]),
                "yaw_speed_rad_s": rounded(values[6]),
            }
        if message_id == 33 and len(payload) >= 28:
            values = struct.unpack_from("<IiiiihhhH", payload)
            return {
                "time_boot_ms": values[0], "latitude_deg": scaled(values[1], 1e7),
                "longitude_deg": scaled(values[2], 1e7), "altitude_msl_m": scaled(values[3], 1000),
                "relative_altitude_m": scaled(values[4], 1000), "velocity_north_m_s": scaled(values[5], 100),
                "velocity_east_m_s": scaled(values[6], 100), "velocity_down_m_s": scaled(values[7], 100),
                "heading_deg": nullable_scaled(values[8], 100),
            }
        if message_id == 66 and len(payload) >= 6:
            rate, target_system, target_component, stream_id, start_stop = struct.unpack_from("<HBBBB", payload)
            return {"target_system": target_system, "target_component": target_component, "stream_id": stream_id, "rate_hz": rate, "enabled": bool(start_stop)}
        if message_id == 76 and len(payload) >= 33:
            values = struct.unpack_from("<7fHBBB", payload)
            return {"command": values[7], "target_system": values[8], "target_component": values[9], "confirmation": values[10], **{f"param{i + 1}": rounded(values[i]) for i in range(7)}}
        if message_id == 77 and len(payload) >= 3:
            command, result = struct.unpack_from("<HB", payload)
            return {"command": command, "result": result}
        if message_id == 242 and len(payload) >= 52:
            values = struct.unpack_from("<iiifff4f3f", payload)
            return {"latitude_deg": scaled(values[0], 1e7), "longitude_deg": scaled(values[1], 1e7), "altitude_m": scaled(values[2], 1000), "x_m": rounded(values[3]), "y_m": rounded(values[4]), "z_m": rounded(values[5])}
        if message_id == 250 and len(payload) >= 30:
            time_usec, x, y, z, name = struct.unpack_from("<Qfff10s", payload)
            return {"name": decode_text(name), "time_usec": time_usec, "x": rounded(x), "y": rounded(y), "z": rounded(z)}
        if message_id == 260 and len(payload) >= 5:
            time_boot_ms, mode_id = struct.unpack_from("<IB", payload)
            fields = {"time_boot_ms": time_boot_ms, "mode_id": mode_id}
            if len(payload) >= 13:
                zoom, focus = struct.unpack_from("<ff", payload, 5)
                fields.update({"zoom_level": rounded(zoom), "focus_level": rounded(focus)})
            if len(payload) >= 14:
                fields["camera_device_id"] = payload[13]
            return fields
        if message_id == 265 and len(payload) >= 16:
            time_boot_ms, roll, pitch, yaw = struct.unpack_from("<Ifff", payload)
            fields = {"time_boot_ms": time_boot_ms, "roll_deg": rounded(roll), "pitch_deg": rounded(pitch), "yaw_deg": rounded(yaw)}
            if len(payload) >= 20:
                fields["yaw_absolute_deg"] = rounded(struct.unpack_from("<f", payload, 16)[0])
            return fields
        if message_id == 285 and len(payload) >= 40:
            values = struct.unpack_from("<I4f3fIHBB", payload)
            fields = {"time_boot_ms": values[0], "quaternion": [rounded(v) for v in values[1:5]], "angular_velocity_x": rounded(values[5]), "angular_velocity_y": rounded(values[6]), "angular_velocity_z": rounded(values[7]), "failure_flags": values[8], "flags": values[9], "target_system": values[10], "target_component": values[11]}
            if len(payload) >= 48:
                delta_yaw, delta_velocity = struct.unpack_from("<ff", payload, 40)
                fields.update({"delta_yaw_rad": rounded(delta_yaw), "delta_yaw_velocity_rad_s": rounded(delta_velocity)})
            if len(payload) >= 49:
                fields["gimbal_device_id"] = payload[48]
            return fields
    except (struct.error, ValueError):
        return {}
    return {}


def decode_mavlink_payload_or_preview(message_id: int, payload: bytes) -> dict[str, Any]:
    fields = decode_mavlink_payload(message_id, payload)
    if fields:
        return fields
    return {
        "payload_length": len(payload),
        "payload_hex": payload[:64].hex(" ") + (" ..." if len(payload) > 64 else ""),
    }


def build_mavlink_report(
    frame_count: int,
    messages: dict[int, MavlinkMessageStats],
    versions: Counter,
    crc: Counter,
    components: Counter,
    directions: Counter,
    packet_details: list[dict[str, Any]],
    packet_count: int,
) -> dict[str, Any]:
    message_rows = []
    for item in sorted(messages.values(), key=lambda value: value.count, reverse=True):
        duration = (item.last_seen or 0) - (item.first_seen or 0)
        rate = item.count / duration if duration > 0 else 0.0
        message_rows.append({
            "id": item.message_id,
            "name": item.name,
            "count": item.count,
            "rate_hz": round(rate, 2),
            "systems": counter_labels(item.systems),
            "components": counter_labels(item.components),
            "directions": [{"label": key, "count": count} for key, count in item.directions.most_common()],
            "crc": {"valid": item.crc["valid"], "invalid": item.crc["invalid"], "unknown": item.crc["unknown"]},
            "last_fields": item.last_fields,
        })
    return {
        "detected": frame_count > 0,
        "frame_count": frame_count,
        "packet_count": packet_count,
        "versions": {str(key): value for key, value in sorted(versions.items())},
        "crc": {"valid": crc["valid"], "invalid": crc["invalid"], "unknown": crc["unknown"]},
        "components": [{"system_id": key[0], "component_id": key[1], "role": MAV_COMPONENT_ROLES.get(key[1], "OTHER"), "count": count} for key, count in components.most_common()],
        "directions": [{"label": key, "count": count} for key, count in directions.most_common()],
        "messages": message_rows,
        "packets": packet_details,
        "available_ports": sorted({port for packet in packet_details for port in (packet["src_port"], packet["dst_port"])}),
        "packets_truncated": packet_count > len(packet_details),
        "packet_display_limit": MAX_MAVLINK_PACKETS_FOR_DISPLAY,
    }


def counter_labels(values: Counter) -> list[dict[str, int]]:
    return [{"value": key, "count": count} for key, count in values.most_common()]


def rounded(value: float, digits: int = 6) -> float | None:
    return round(value, digits) if math.isfinite(value) else None


def scaled(value: int, divisor: float) -> float:
    return round(value / divisor, 7)


def nullable_scaled(value: int, divisor: float) -> float | None:
    return None if value in (0xFFFF, 0xFFFFFFFF) else round(value / divisor, 3)


def radians_to_degrees(value: float) -> float | None:
    return rounded(math.degrees(value))


def decode_text(value: bytes) -> str:
    return value.split(b"\0", 1)[0].decode("ascii", errors="replace")


def finalize_rtp_metrics(flow: FlowStats) -> None:
    if not flow.rtp_observations:
        return

    flow.rtp_dominant_ssrc = flow.rtp_ssrcs.most_common(1)[0][0]
    filtered: list[RtpObservation] = []
    for obs in flow.rtp_observations:
        if obs.ssrc != flow.rtp_dominant_ssrc:
            flow.rtp_excluded_non_dominant_ssrc += 1
            continue
        if obs.checksum_state == "bad":
            flow.rtp_excluded_bad_checksum += 1
            continue
        filtered.append(obs)

    flow.rtp_packets_analyzed = len(filtered)
    if len(filtered) < 2:
        return

    prev = filtered[0]
    for current in filtered[1:]:
        delta_ms = (current.timestamp - prev.timestamp) * 1000.0
        if delta_ms > flow.rtp_max_delta_ms:
            flow.rtp_max_delta_ms = delta_ms

        gap = seq_distance(prev.sequence, current.sequence)
        if gap == 0:
            flow.rtp_duplicate_sequences += 1
        elif gap == 1:
            pass
        elif 1 < gap <= MAX_REASONABLE_RTP_GAP:
            flow.rtp_estimated_lost += gap - 1
            flow.rtp_loss_events += 1
        else:
            flow.rtp_suspicious_seq_jumps += 1
        prev = current


def classify_udp_checksum(ip_layer: IP, udp_layer: UDP) -> str:
    original = udp_layer.chksum
    if original is None or int(original) == 0:
        return "other"
    try:
        rebuilt = ip_layer.copy()
        del rebuilt.chksum
        del rebuilt[UDP].chksum
        reparsed = IP(bytes(rebuilt))
        return "good" if int(reparsed[UDP].chksum) == int(original) else "bad"
    except Exception:
        return "other"


def try_parse_rtp(udp_layer: UDP) -> dict[str, int] | None:
    payload = bytes(udp_layer.payload)
    if len(payload) < 12 or payload[0] >> 6 != 2:
        return None
    return {
        "sequence": int.from_bytes(payload[2:4], "big"),
        "ssrc": int.from_bytes(payload[8:12], "big"),
    }


def seq_distance(previous: int, current: int) -> int:
    return (current - previous) % 65536


def infer_dominant_destinations(src_ip_to_dsts: dict[str, Counter]) -> dict[str, str]:
    return {src_ip: counts.most_common(1)[0][0] for src_ip, counts in src_ip_to_dsts.items() if counts}


def infer_dominant_ports(src_endpoint_to_dst_ports: dict[tuple[str, int], Counter]) -> dict[tuple[str, int], int]:
    return {src_endpoint: counts.most_common(1)[0][0] for src_endpoint, counts in src_endpoint_to_dst_ports.items() if counts}


def flow_to_dict(flow: FlowStats) -> dict[str, Any]:
    total_checksum = flow.udp_checksum_good + flow.udp_checksum_bad + flow.udp_checksum_other
    loss_denominator = flow.rtp_packets_analyzed + flow.rtp_estimated_lost
    loss_percent = round((flow.rtp_estimated_lost / loss_denominator) * 100.0, 2) if loss_denominator else 0.0
    ssrc_items = [{"value": f"0x{ssrc:08X}", "count": count} for ssrc, count in flow.rtp_ssrcs.most_common()]
    return {
        "label": f"{flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port}",
        "src_ip": flow.src_ip,
        "src_port": flow.src_port,
        "dst_ip": flow.dst_ip,
        "dst_port": flow.dst_port,
        "frames": flow.frames,
        "bytes_total": flow.bytes_total,
        "bytes_mb": round(flow.bytes_total / (1024 * 1024), 2),
        "udp_checksum_good": flow.udp_checksum_good,
        "udp_checksum_bad": flow.udp_checksum_bad,
        "udp_checksum_other": flow.udp_checksum_other,
        "udp_checksum_bad_percent": round((flow.udp_checksum_bad / total_checksum) * 100.0, 2) if total_checksum else 0.0,
        "rtp_packets": flow.rtp_packets,
        "rtp_packets_analyzed": flow.rtp_packets_analyzed,
        "rtp_estimated_lost": flow.rtp_estimated_lost,
        "rtp_loss_percent": loss_percent,
        "rtp_loss_events": flow.rtp_loss_events,
        "rtp_suspicious_seq_jumps": flow.rtp_suspicious_seq_jumps,
        "rtp_duplicate_sequences": flow.rtp_duplicate_sequences,
        "rtp_excluded_bad_checksum": flow.rtp_excluded_bad_checksum,
        "rtp_excluded_non_dominant_ssrc": flow.rtp_excluded_non_dominant_ssrc,
        "rtp_max_delta_ms": round(flow.rtp_max_delta_ms, 2),
        "rtp_dominant_ssrc": f"0x{flow.rtp_dominant_ssrc:08X}" if flow.rtp_dominant_ssrc is not None else None,
        "rtp_ssrcs": ssrc_items,
    }


def build_chart_data(report: dict[str, Any]) -> dict[str, Any]:
    flows = report["main_flows"][:6]
    return {
        "checksum": {"labels": ["Good", "Bad", "Other"], "values": [report["checksum"]["good"], report["checksum"]["bad"], report["checksum"]["other"]]},
        "top_flows": {"labels": [truncate_label(flow["label"], 34) for flow in flows], "values": [flow["frames"] for flow in flows]},
        "rtp_loss": {"labels": [truncate_label(flow["label"], 28) for flow in flows], "values": [flow["rtp_loss_percent"] for flow in flows]},
        "rtp_jumps": {"labels": [truncate_label(flow["label"], 28) for flow in flows], "values": [flow["rtp_suspicious_seq_jumps"] for flow in flows]},
        "ssrc_variants": {"labels": [truncate_label(flow["label"], 28) for flow in flows], "values": [max(len(flow["rtp_ssrcs"]) - 1, 0) for flow in flows]},
    }


def truncate_label(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def build_findings(
    flows: list[FlowStats],
    dominant_dests: dict[str, str],
    dominant_ports: dict[tuple[str, int], int],
    suspicious_dest_ips: Counter,
    suspicious_dst_ports: Counter,
    checksum_counters: Counter,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    if flows:
        findings.append(
            {
                "title": "UDP main flows",
                "severity": "info",
                "items": [f"{flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port} | {flow.frames} frames | {flow.bytes_total / (1024 * 1024):.2f} MB" for flow in flows[:5]],
            }
        )

    findings.append(
        {
            "title": "UDP checksum status",
            "severity": "warning" if checksum_counters["bad"] else "info",
            "items": [
                f"UDP checksum Good: {checksum_counters['good']}",
                f"UDP checksum Bad: {checksum_counters['bad']}",
                f"Other: {checksum_counters['other']}",
            ],
        }
    )

    if suspicious_dest_ips:
        items = []
        for (src_ip, bad_dst), frames in suspicious_dest_ips.most_common(10):
            expected = dominant_dests.get(src_ip, "unknown")
            items.append(f"{src_ip} -> {bad_dst} ({frames} frames, expected dst {expected})")
        findings.append({"title": "Suspicious destination IP variants", "severity": "critical", "items": items})

    if suspicious_dst_ports:
        items = []
        for (src_ip, src_port, bad_port), frames in suspicious_dst_ports.most_common(10):
            expected = dominant_ports.get((src_ip, src_port), "unknown")
            items.append(f"{src_ip}:{src_port} -> dst port {bad_port} ({frames} frames, expected {expected})")
        findings.append({"title": "Suspicious UDP destination ports", "severity": "critical", "items": items})

    clean_loss_items = []
    suspicious_jump_items = []
    ssrc_variant_items = []

    for flow in flows:
        if flow.rtp_packets_analyzed and (flow.rtp_estimated_lost > 0 or flow.rtp_max_delta_ms > 50.0):
            loss_denominator = flow.rtp_packets_analyzed + flow.rtp_estimated_lost
            loss_percent = (flow.rtp_estimated_lost / loss_denominator) * 100.0 if loss_denominator else 0.0
            clean_loss_items.append(
                f"{flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port} | Dominant SSRC 0x{flow.rtp_dominant_ssrc:08X} | "
                f"Analyzed {flow.rtp_packets_analyzed} | Lost {flow.rtp_estimated_lost} | Loss {loss_percent:.2f}% | Max Delta {flow.rtp_max_delta_ms:.2f} ms"
            )

        if flow.rtp_suspicious_seq_jumps or flow.rtp_excluded_bad_checksum or flow.rtp_excluded_non_dominant_ssrc:
            suspicious_jump_items.append(
                f"{flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port} | Dominant SSRC 0x{flow.rtp_dominant_ssrc:08X} | "
                f"Suspicious jumps {flow.rtp_suspicious_seq_jumps} | Excluded bad checksum {flow.rtp_excluded_bad_checksum} | "
                f"Excluded non-dominant SSRC {flow.rtp_excluded_non_dominant_ssrc}"
            )

        if len(flow.rtp_ssrcs) > 1:
            variants = ", ".join(f"0x{ssrc:08X}" for ssrc, _ in flow.rtp_ssrcs.most_common(8))
            ssrc_variant_items.append(f"{flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port} | SSRC variants: {variants}")

    if clean_loss_items:
        findings.append({"title": "RTP sequence discontinuity / clean loss", "severity": "critical", "items": clean_loss_items[:10]})
    if suspicious_jump_items:
        findings.append({"title": "Suspicious RTP sequence jumps", "severity": "warning", "items": suspicious_jump_items[:10]})
    if ssrc_variant_items:
        findings.append({"title": "Abnormal SSRC variants", "severity": "warning", "items": ssrc_variant_items[:10]})

    return findings


def build_conclusion_vi(findings: list[dict[str, Any]], checksum_counters: Counter, udp_packets: int) -> str:
    corruption_signals = collect_corruption_signals(findings, checksum_counters, udp_packets)
    if not corruption_signals:
        return "Khong thay dau hieu corruption noi bat theo cac rule hien tai. Can kiem tra them codec payload, jitter, bitrate va moi truong capture."
    joined = ", ".join(corruption_signals["vi"])
    return (
        f"Capture cho thay dau hieu packet integrity corruption: {joined}. "
        "Bad checksum co the chi la trieu chung; neu dong thoi co sai IP/port, suspicious RTP jumps hoac SSRC variants thi bypass checksum don thuan thuong khong giai quyet duoc video artifacts."
    )


def build_conclusion_en(findings: list[dict[str, Any]], checksum_counters: Counter, udp_packets: int) -> str:
    corruption_signals = collect_corruption_signals(findings, checksum_counters, udp_packets)
    if not corruption_signals:
        return "No strong corruption indicator was detected by the current rules. Additional checks on payload codec, jitter, bitrate, and capture environment are still recommended."
    joined = ", ".join(corruption_signals["en"])
    return (
        f"The capture shows packet integrity corruption: {joined}. "
        "Bad checksum can be only a symptom; if incorrect IP/port fields, suspicious RTP jumps, or SSRC variants also exist, bypassing checksum validation alone will usually not fix video artifacts."
    )


def collect_corruption_signals(findings: list[dict[str, Any]], checksum_counters: Counter, udp_packets: int) -> dict[str, list[str]] | None:
    titles = {item["title"] for item in findings}
    checksum_bad = checksum_counters["bad"]
    checksum_percent = (checksum_bad / udp_packets) * 100.0 if udp_packets else 0.0
    vi: list[str] = []
    en: list[str] = []

    if checksum_bad:
        vi.append(f"UDP bad checksum ({checksum_percent:.2f}%)")
        en.append(f"UDP bad checksums ({checksum_percent:.2f}%)")
    if "Suspicious destination IP variants" in titles:
        vi.append("destination IP bi corrupt")
        en.append("corrupted destination IP addresses")
    if "Suspicious UDP destination ports" in titles:
        vi.append("UDP destination port bi corrupt")
        en.append("corrupted UDP destination ports")
    if "RTP sequence discontinuity / clean loss" in titles:
        vi.append("RTP gap/loss")
        en.append("RTP gaps/loss")
    if "Suspicious RTP sequence jumps" in titles:
        vi.append("RTP sequence jumps bat thuong")
        en.append("suspicious RTP sequence jumps")
    if "Abnormal SSRC variants" in titles:
        vi.append("RTP SSRC variants bat thuong")
        en.append("abnormal RTP SSRC variants")
    if not vi:
        return None
    return {"vi": vi, "en": en}


def build_text_report(report: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("PCAP INTEGRITY ANALYSIS REPORT")
    lines.append("=" * 100)
    lines.append(f"File: {report['file_name']}")
    lines.append("")

    lines.append("VIETNAMESE")
    lines.append("-" * 100)
    lines.append("Ket luan ngan:")
    lines.append(report["short_conclusion_vi"])
    lines.append("")
    lines.extend(render_text_table("Tom tat", ["Metric", "Value"], build_summary_rows_vi(report)))
    lines.append("")
    lines.extend(render_text_table("Cac hien tuong", ["#","Category","Severity","Details"], build_finding_rows(report, "vi")))
    lines.append("")
    lines.extend(render_text_table("Main flows", flow_table_headers(), build_flow_rows(report)))
    lines.append("")

    lines.extend(build_mavlink_text_section(report["mavlink"]))
    lines.append("")

    lines.append("ENGLISH")
    lines.append("-" * 100)
    lines.append("Short conclusion:")
    lines.append(report["short_conclusion_en"])
    lines.append("")
    lines.extend(render_text_table("Summary", ["Metric", "Value"], build_summary_rows_en(report)))
    lines.append("")
    lines.extend(render_text_table("Observed issues", ["#","Category","Severity","Details"], build_finding_rows(report, "en")))
    lines.append("")
    lines.extend(render_text_table("Main flows", flow_table_headers(), build_flow_rows(report)))
    lines.append("")
    lines.append("Notes:")
    lines.append("- RTP loss is calculated only on the dominant SSRC and after excluding bad-checksum packets.")
    lines.append(f"- Sequence jumps larger than {MAX_REASONABLE_RTP_GAP} are marked as suspicious jumps, not counted as network loss.")
    return "\n".join(lines)


def build_mavlink_text_section(mavlink: dict[str, Any]) -> list[str]:
    lines = ["MAVLINK (UDP 14550/14551)", "-" * 100]
    if not mavlink["detected"]:
        lines.append("No MAVLink frame detected on UDP 14550/14551.")
        return lines
    lines.append(
        f"Frames: {mavlink['frame_count']} | Versions: {mavlink['versions']} | "
        f"CRC valid/invalid/unknown: {mavlink['crc']['valid']}/{mavlink['crc']['invalid']}/{mavlink['crc']['unknown']}"
    )
    rows = []
    for message in mavlink["messages"]:
        systems = ", ".join(str(item["value"]) for item in message["systems"])
        components = ", ".join(str(item["value"]) for item in message["components"])
        fields = "; ".join(f"{key}={value}" for key, value in message["last_fields"].items()) or "not decoded"
        crc = message["crc"]
        rows.append([f"{message['id']} / {message['name']}", str(message["count"]), f"{crc['valid']}/{crc['invalid']}/{crc['unknown']}", f"{message['rate_hz']} Hz", systems, components, fields])
    lines.extend(render_text_table("Messages", ["Message", "Frames", "CRC V/I/?", "Rate", "Sys", "Comp", "Latest decoded fields"], rows))
    return lines


def render_text_table(title: str, headers: list[str], rows: list[list[str]]) -> list[str]:
    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))

    def sep(char: str = "-") -> str:
        return "+" + "+".join(char * (width + 2) for width in widths) + "+"

    def fmt(row: list[str]) -> str:
        return "| " + " | ".join(cell.ljust(widths[index]) for index, cell in enumerate(row)) + " |"

    lines = [title, sep("="), fmt(headers), sep()]
    for row in rows:
        lines.append(fmt(row))
    lines.append(sep("="))
    return lines


def build_summary_rows_vi(report: dict[str, Any]) -> list[list[str]]:
    checksum = report["checksum"]
    return [
        ["File", report["file_name"]],
        ["Total packets", str(report["packet_count"])],
        ["UDP packets", str(report["udp_packet_count"])],
        ["UDP checksum Good", str(checksum["good"])],
        ["UDP checksum Bad", str(checksum["bad"])],
        ["UDP checksum Other", str(checksum["other"])],
        ["Ty le checksum bad", f"{checksum['bad_percent']}%"],
        ["RTP loss rule", "Dominant SSRC only, exclude bad-checksum packets"],
    ]


def build_summary_rows_en(report: dict[str, Any]) -> list[list[str]]:
    checksum = report["checksum"]
    return [
        ["File", report["file_name"]],
        ["Total packets", str(report["packet_count"])],
        ["UDP packets", str(report["udp_packet_count"])],
        ["UDP checksum Good", str(checksum["good"])],
        ["UDP checksum Bad", str(checksum["bad"])],
        ["UDP checksum Other", str(checksum["other"])],
        ["Bad checksum ratio", f"{checksum['bad_percent']}%"],
        ["RTP loss rule", "Dominant SSRC only, exclude bad-checksum packets"],
    ]


def build_finding_rows(report: dict[str, Any], language: str) -> list[list[str]]:
    rows: list[list[str]] = []
    for index, finding in enumerate(report["findings"], start=1):
        title = FINDING_TEXT.get(finding["title"], {}).get(language, finding["title"])
        detail = " ; ".join(finding["items"][:3])
        if len(finding["items"]) > 3:
            detail += f" ; ... (+{len(finding['items']) - 3} more)"
        rows.append([str(index), title, finding["severity"], detail])
    return rows


def flow_table_headers() -> list[str]:
    return [
        "Flow",
        "Frames",
        "MB",
        "Checksum bad",
        "RTP analyzed",
        "Clean loss",
        "Susp. jumps",
        "Max delta ms",
        "Dominant SSRC",
    ]


def build_flow_rows(report: dict[str, Any]) -> list[list[str]]:
    rows: list[list[str]] = []
    for flow in report["main_flows"]:
        rows.append([
            flow["label"],
            str(flow["frames"]),
            f"{flow['bytes_mb']:.2f}",
            f"{flow['udp_checksum_bad']} ({flow['udp_checksum_bad_percent']}%)",
            str(flow["rtp_packets_analyzed"]),
            f"{flow['rtp_estimated_lost']} ({flow['rtp_loss_percent']}%)",
            str(flow["rtp_suspicious_seq_jumps"]),
            f"{flow['rtp_max_delta_ms']}",
            flow["rtp_dominant_ssrc"] or "-",
        ])
    return rows


def build_pdf_report(report: dict[str, Any], output_path: str | Path, language: str) -> None:
    font_name = ensure_pdf_font()
    styles = build_pdf_styles(font_name)
    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        leftMargin=14 * mm,
        rightMargin=14 * mm,
        topMargin=14 * mm,
        bottomMargin=14 * mm,
        title=f"PCAP Analysis Report - {report['file_name']}",
    )
    story = build_pdf_story(report, styles, language)
    doc.build(story)


def build_pdf_story(report: dict[str, Any], styles: dict[str, ParagraphStyle], language: str) -> list:
    is_vi = language == "vi"
    summary_rows = build_summary_rows_vi(report) if is_vi else build_summary_rows_en(report)
    title = "PCAP Integrity Analysis Report (Vietnamese)" if is_vi else "PCAP Integrity Analysis Report (English)"
    section_summary = "Tóm tắt" if is_vi else "Summary"
    section_findings = "Các hiện tượng" if is_vi else "Observed issues"
    section_flows = "Main flows"
    conclusion_label = "Kết luận ngắn" if is_vi else "Short conclusion"
    conclusion = report["short_conclusion_vi"] if is_vi else report["short_conclusion_en"]

    story = [
        Paragraph(title, styles["title"]),
        Spacer(1, 6),
        Paragraph(f"File: {escape_html(report['file_name'])}", styles["body"]),
        Spacer(1, 8),
        Paragraph(conclusion_label, styles["section"]),
        Paragraph(escape_html(conclusion), styles["body"]),
        Spacer(1, 8),
        Paragraph(section_summary, styles["section"]),
        build_pdf_table([["Metric", "Value"], *summary_rows], styles, [58 * mm, 110 * mm]),
        Spacer(1, 10),
        Paragraph(section_findings, styles["section"]),
        build_pdf_table([["#", "Category", "Severity", "Details"], *build_finding_rows(report, language)], styles, [10 * mm, 45 * mm, 22 * mm, 95 * mm]),
        Spacer(1, 10),
        Paragraph(section_flows, styles["section"]),
        build_pdf_table([flow_table_headers(), *build_flow_rows(report)], styles, [48 * mm, 14 * mm, 12 * mm, 24 * mm, 20 * mm, 20 * mm, 18 * mm, 20 * mm, 26 * mm]),
    ]
    story.extend(build_mavlink_pdf_story(report["mavlink"], styles))
    return story


def build_mavlink_pdf_story(mavlink: dict[str, Any], styles: dict[str, ParagraphStyle]) -> list:
    story = [Spacer(1, 10), Paragraph("MAVLink (UDP 14550/14551)", styles["section"])]
    if not mavlink["detected"]:
        story.append(Paragraph("No MAVLink frame detected.", styles["body"]))
        return story
    story.append(Paragraph(
        escape_html(
            f"Frames: {mavlink['frame_count']} | Versions: {mavlink['versions']} | "
            f"CRC valid/invalid/unknown: {mavlink['crc']['valid']}/{mavlink['crc']['invalid']}/{mavlink['crc']['unknown']}"
        ),
        styles["body"],
    ))
    rows = [["ID / Message", "Frames", "CRC V/I/?", "Rate", "Sys / Comp", "Latest decoded fields"]]
    for message in mavlink["messages"]:
        systems = ", ".join(str(item["value"]) for item in message["systems"])
        components = ", ".join(str(item["value"]) for item in message["components"])
        fields = "; ".join(f"{key}={value}" for key, value in message["last_fields"].items()) or "not decoded"
        crc = message["crc"]
        rows.append([f"{message['id']} / {message['name']}", str(message["count"]), f"{crc['valid']}/{crc['invalid']}/{crc['unknown']}", f"{message['rate_hz']} Hz", f"{systems} / {components}", fields])
    story.append(build_pdf_table(rows, styles, [34 * mm, 12 * mm, 18 * mm, 16 * mm, 24 * mm, 68 * mm]))
    return story


def build_pdf_table(rows: list[list[str]], styles: dict[str, ParagraphStyle], column_widths: list[float]) -> Table:
    paragraph_rows = []
    for row_index, row in enumerate(rows):
        style = styles["table_header"] if row_index == 0 else styles["table_body"]
        paragraph_rows.append([Paragraph(escape_html(str(cell)), style) for cell in row])

    table = Table(paragraph_rows, colWidths=column_widths, repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e7ddd0")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#162126")),
                ("GRID", (0, 0), (-1, -1), 0.6, colors.HexColor("#d9d1c4")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#fbf7f0")]),
                ("LEFTPADDING", (0, 0), (-1, -1), 5),
                ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return table


def ensure_pdf_font() -> str:
    if PDF_FONT_NAME in pdfmetrics.getRegisteredFontNames():
        return PDF_FONT_NAME
    for font_path in [
        Path("C:/Windows/Fonts/arial.ttf"),
        Path("C:/Windows/Fonts/tahoma.ttf"),
        Path("C:/Windows/Fonts/calibri.ttf"),
        Path("C:/Windows/Fonts/segoeui.ttf"),
    ]:
        if font_path.exists():
            pdfmetrics.registerFont(TTFont(PDF_FONT_NAME, str(font_path)))
            return PDF_FONT_NAME
    return "Helvetica"


def build_pdf_styles(font_name: str) -> dict[str, ParagraphStyle]:
    sample = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("ReportTitle", parent=sample["Title"], fontName=font_name, fontSize=18, leading=22, spaceAfter=8),
        "section": ParagraphStyle("ReportSection", parent=sample["Heading2"], fontName=font_name, fontSize=13, leading=16, spaceBefore=4, spaceAfter=4),
        "body": ParagraphStyle("ReportBody", parent=sample["BodyText"], fontName=font_name, fontSize=9, leading=12, spaceAfter=2),
        "table_header": ParagraphStyle("TableHeader", parent=sample["BodyText"], fontName=font_name, fontSize=8.5, leading=10, textColor=colors.HexColor("#162126")),
        "table_body": ParagraphStyle("TableBody", parent=sample["BodyText"], fontName=font_name, fontSize=7.5, leading=9),
    }


def escape_html(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def build_packet_page(path: str | Path, offset: int = 0, limit: int = 30) -> dict[str, Any]:
    """Return one lazily-read page of packets for the interactive viewer."""
    if limit < 1 or limit > 30:
        raise ValueError("limit must be between 1 and 30")
    if offset < 0:
        raise ValueError("offset must be zero or greater")

    packets: list[dict[str, Any]] = []
    has_more = False
    capture_start: float | None = None
    stop_at = offset + limit

    with PcapReader(str(path)) as reader:
        for index, packet in enumerate(reader):
            if capture_start is None:
                capture_start = float(packet.time)
            if index < offset:
                continue
            if index >= stop_at:
                has_more = True
                break
            packets.append(packet_to_viewer_row(packet, index + 1, capture_start))

    return {
        "offset": offset,
        "limit": limit,
        "next_offset": offset + len(packets),
        "has_more": has_more,
        "packets": packets,
    }


def packet_to_viewer_row(packet: Any, number: int, capture_start: float | None) -> dict[str, Any]:
    timestamp = float(packet.time)
    endpoint = packet_endpoint(packet)
    protocols = [layer.__name__ for layer in packet.layers()]
    summary = packet.summary()
    detail = {
        "number": number,
        "timestamp": round(timestamp, 6),
        "time_offset_ms": round((timestamp - capture_start) * 1000.0, 3) if capture_start is not None else 0.0,
        "summary": summary,
        "length_bytes": len(bytes(packet)),
        "protocols": protocols,
        "endpoint": endpoint,
        "layers": packet_layers_for_viewer(packet),
        "raw_hex": bytes(packet).hex(" "),
    }

    add_udp_content(packet, detail)
    add_tcp_content(packet, detail)
    add_icmp_content(packet, detail)

    return {
        "number": number,
        "timestamp": detail["timestamp"],
        "time_offset_ms": detail["time_offset_ms"],
        "protocol": " / ".join(protocols) if protocols else "Unknown",
        "source": endpoint.get("source", "-"),
        "destination": endpoint.get("destination", "-"),
        "length_bytes": detail["length_bytes"],
        "summary": summary,
        "detail": detail,
    }


def packet_endpoint(packet: Any) -> dict[str, str]:
    if IP in packet:
        ip = packet[IP]
        if UDP in packet:
            udp = packet[UDP]
            return {
                "source": f"{ip.src}:{int(udp.sport)}",
                "destination": f"{ip.dst}:{int(udp.dport)}",
                "network": f"{ip.src} -> {ip.dst}",
                "transport": "UDP",
            }
        if TCP in packet:
            tcp = packet[TCP]
            return {
                "source": f"{ip.src}:{int(tcp.sport)}",
                "destination": f"{ip.dst}:{int(tcp.dport)}",
                "network": f"{ip.src} -> {ip.dst}",
                "transport": "TCP",
            }
        return {"source": ip.src, "destination": ip.dst, "network": f"{ip.src} -> {ip.dst}", "transport": str(ip.proto)}
    return {"source": "-", "destination": "-", "network": "-", "transport": "-"}


def packet_layers_for_viewer(packet: Any) -> list[dict[str, Any]]:
    rows = []
    for layer in packet.layers():
        instance = packet[layer]
        rows.append(
            {
                "name": getattr(instance, "name", layer.__name__),
                "fields": {key: jsonify_value(value) for key, value in instance.fields.items()},
            }
        )
    return rows


def add_udp_content(packet: Any, detail: dict[str, Any]) -> None:
    if IP not in packet or UDP not in packet:
        return
    ip = packet[IP]
    udp = packet[UDP]
    payload = bytes(udp.payload)
    detail["udp"] = {
        "src_port": int(udp.sport),
        "dst_port": int(udp.dport),
        "length": int(udp.len or 0),
        "checksum": classify_udp_checksum(ip, udp),
        "payload_length": len(payload),
        "payload_ascii": ascii_preview(payload),
        "payload_hex": payload.hex(" "),
    }
    rtp = try_parse_rtp(udp)
    if rtp is not None:
        detail["rtp"] = {
            "version": payload[0] >> 6,
            "payload_type": payload[1] & 0x7F,
            "marker": bool(payload[1] & 0x80),
            "sequence": rtp["sequence"],
            "timestamp": int.from_bytes(payload[4:8], "big"),
            "ssrc": f"0x{rtp['ssrc']:08X}",
        }
    mavlink_frames = parse_mavlink_frames(payload)
    if mavlink_frames:
        detail["mavlink"] = mavlink_frames


def add_tcp_content(packet: Any, detail: dict[str, Any]) -> None:
    if TCP not in packet:
        return
    tcp = packet[TCP]
    payload = bytes(tcp.payload)
    detail["tcp"] = {
        "src_port": int(tcp.sport),
        "dst_port": int(tcp.dport),
        "seq": int(tcp.seq),
        "ack": int(tcp.ack),
        "flags": str(tcp.flags),
        "payload_length": len(payload),
        "payload_ascii": ascii_preview(payload),
        "payload_hex": payload.hex(" "),
    }


def add_icmp_content(packet: Any, detail: dict[str, Any]) -> None:
    if ICMP not in packet:
        return
    icmp = packet[ICMP]
    detail["icmp"] = {
        "type": int(icmp.type),
        "code": int(icmp.code),
        "checksum": f"0x{int(icmp.chksum or 0):04X}",
    }


def ascii_preview(payload: bytes, limit: int = 256) -> str:
    preview = payload[:limit]
    text = "".join(chr(value) if 32 <= value <= 126 else "." for value in preview)
    return text + (" ..." if len(payload) > limit else "")


def jsonify_value(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.hex(" ")
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, list):
        return [jsonify_value(item) for item in value]
    if isinstance(value, tuple):
        return [jsonify_value(item) for item in value]
    if isinstance(value, dict):
        return {str(key): jsonify_value(item) for key, item in value.items()}
    return str(value)
