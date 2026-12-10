"""Red-Eye real-data digital forensics ingestion, correlation, MITRE ATT&CK, IOC, and reporting engine.

Supports multi-file artifact ingestion (LOG, JSON/JSONL, CSV, Windows .REG,
XML/EVTX, classic .PCAP, and .PCAPNG), SHA-256/MD5 chain-of-custody hashing,
21 MITRE ATT&CK rules, live public threat-intel lookups (Shodan InternetDB,
MalwareBazaar, optional AbuseIPDB), multi-stage attack chain correlation,
behavioral outlier detection, RAG log retrieval, and forensic reporting.
"""

from __future__ import annotations

import asyncio
import base64
import csv
import hashlib
import io
import ipaddress
import json
import math
import os
import re
import struct
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any

import httpx
from anthropic import AsyncAnthropic

MITRE_RULES: tuple[tuple[re.Pattern[str], str, str, str], ...] = (
    (re.compile(r"failed\s+password|authentication\s+failure|login\s+failed|invalid\s+user|logon\s+failure|incorrect\s+password|event[_\s-]*id\s*[:=]?\s*4625|brute\s*force|credential\s+stuffing", re.I), "T1110", "Brute Force", "Credential Access"),
    (re.compile(r"accepted\s+password|session\s+opened|successful\s+logon|login\s+successful|event[_\s-]*id\s*[:=]?\s*4624", re.I), "T1078", "Valid Accounts", "Initial Access"),
    (re.compile(r"/bin/bash|/bin/sh|powershell\.exe|cmd\.exe|command.*interpreter|script.*execution", re.I), "T1059", "Command and Scripting Interpreter", "Execution"),
    (re.compile(r"started\s+.*\.service|systemctl\s+start|service\s+.*started|unknown\s+service|systemd.*started", re.I), "T1569", "System Services", "Execution"),
    (re.compile(r"cron\s*job|crontab|scheduled\s+task|/5\s+\*\s+\*|persistence.*cron|beacon", re.I), "T1053", "Scheduled Task/Job", "Persistence"),
    (re.compile(r"rc\.local|autorun|boot\s+persistence|startup\s+script|init\.d|systemd.*enable|CurrentVersion\\Run", re.I), "T1547", "Boot or Logon Autostart Execution", "Persistence"),
    (re.compile(r"useradd|adduser|backdoor.*admin|hidden.*account|new\s+user.*created", re.I), "T1136", "Create Account", "Persistence"),
    (re.compile(r"\bsudo\b|su\s+-\s+|privilege\s+escalation|root\s+login|run\s+as\s+admin|elevated\s+privileges|/etc/shadow", re.I), "T1548", "Abuse Elevation Control Mechanism", "Privilege Escalation"),
    (re.compile(r"log\s*(clear|truncat|delet|wipe|tamper)|anti[- ]forensic|bash_history\s+(clear|delet)|indicator\s+removal", re.I), "T1070", "Indicator Removal", "Defense Evasion"),
    (re.compile(r"timestomp|modified\s+timestamp\s+changed|time\s+manipulation|touch\s+-t", re.I), "T1070.006", "Timestomp", "Defense Evasion"),
    (re.compile(r"trojan|masquerad|disguise|modified.*binary|checksum\s+mismatch.*baseline", re.I), "T1036", "Masquerading", "Defense Evasion"),
    (re.compile(r"\bwhoami\b|cat\s+/etc/passwd|uname\s+-a|sysinfo|\bhostname\b", re.I), "T1033", "System Owner/User Discovery", "Discovery"),
    (re.compile(r"nmap|port\s*scan|masscan|netstat|ifconfig|ipconfig|DPT=|SMB.*scan|RDP.*scan|WinRM.*scan|network.*reconnaissance", re.I), "T1046", "Network Service Discovery", "Discovery"),
    (re.compile(r"lateral\s+movement|remote\s+desktop|rdp\s+session|psexec|ssh.*secondary|ssh.*lateral", re.I), "T1021", "Remote Services", "Lateral Movement"),
    (re.compile(r"file\s+access.*database|unauthorized.*database|credit_card|users_pii|data\s+from\s+local|sensitive.*file\s+access", re.I), "T1005", "Data from Local System", "Collection"),
    (re.compile(r"wget\s+|curl\s+|scp\s+|sftp\s+|download\s+file|curl\s+-O|ingress.*tool|payload.*download", re.I), "T1105", "Ingress Tool Transfer", "Command and Control"),
    (re.compile(r"c2\s+beacon|command.*control|callback|beacon.*connection|reverse\s+shell|netcat|/bin/nc", re.I), "T1071", "Application Layer Protocol", "Command and Control"),
    (re.compile(r"dns\s+tunnel|suspicious\s+domain|dns.*exfil|c2-relay", re.I), "T1071.004", "DNS Tunneling", "Command and Control"),
    (re.compile(r"exfiltrat|large\s+data\s+transfer|upload.*MB|upload.*GB|data\s+transfer.*TLS", re.I), "T1041", "Exfiltration Over C2 Channel", "Exfiltration"),
    (re.compile(r"ransomware|\.locked|encrypt.*files|ransom\s+note|DECRYPT_FILES|mass\s+file\s+rename", re.I), "T1486", "Data Encrypted for Impact", "Impact"),
    (re.compile(r"filesystem\s+corruption|\bwipe\b|disk.*encrypt|boot\s+volume.*encrypt", re.I), "T1561", "Disk Wipe", "Impact"),
)


def compute_hashes(raw_bytes: bytes) -> dict[str, str]:
    return {
        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "md5": hashlib.md5(raw_bytes).hexdigest(),
    }


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    txt = str(value).strip()
    if not txt:
        return None
    if txt.endswith("Z"):
        txt = txt[:-1] + "+00:00"
    for fmt in (None, "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f", "%m/%d/%Y %H:%M:%S", "%d/%b/%Y:%H:%M:%S %z"):
        try:
            dt = datetime.fromisoformat(txt) if fmt is None else datetime.strptime(txt, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            continue
    m = re.match(r"^([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})$", txt)
    if m:
        try:
            now_yr = datetime.now(timezone.utc).year
            return datetime.strptime(f"{now_yr} {m.group(1)}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    return None


def is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return not (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
        )
    except ValueError:
        return False


def map_mitre(text: str) -> dict[str, str]:
    for pat, tid, tname, tactic in MITRE_RULES:
        if pat.search(text):
            return {"techniqueId": tid, "techniqueName": tname, "tactic": tactic}
    return {"techniqueId": "", "techniqueName": "", "tactic": ""}


# ---------- Real Live Threat Intelligence Lookups ----------


async def _lookup_ip_real(
    client: httpx.AsyncClient,
    ip: str,
    abuseipdb_key: str | None,
) -> dict[str, Any]:
    if not is_public_ip(ip):
        return {"score": 0, "isMalicious": False, "details": "Private/non-routable IP"}

    notes: list[str] = []
    score = 0
    is_malicious = False

    # 1. Real Shodan InternetDB lookup (no API key required)
    try:
        r = await client.get(f"https://internetdb.shodan.io/{ip}", timeout=5.0)
        if r.status_code == 200:
            data = r.json()
            ports = data.get("ports") or []
            vulns = data.get("vulns") or []
            hostnames = data.get("hostnames") or []
            tags = data.get("tags") or []
            parts: list[str] = []
            if hostnames:
                parts.append(f"hosts={','.join(hostnames[:2])}")
            if ports:
                parts.append(f"ports={','.join(str(p) for p in ports[:8])}")
            if vulns:
                parts.append(f"CVEs={','.join(vulns[:4])}")
                score = max(score, min(80, 35 + len(vulns) * 10))
            if tags:
                parts.append(f"tags={','.join(tags[:4])}")
                if any(t in ("compromised", "malware", "tor") for t in tags):
                    score = max(score, 85)
                    is_malicious = True
            if parts:
                notes.append("Shodan InternetDB: " + " · ".join(parts))
        elif r.status_code == 404:
            notes.append("Shodan InternetDB: no open ports indexed")
    except Exception:
        pass

    # 2. Optional real AbuseIPDB lookup
    key = (abuseipdb_key or os.environ.get("ABUSEIPDB_API_KEY") or "").strip()
    if key:
        try:
            ar = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": "90"},
                headers={"Key": key, "Accept": "application/json"},
                timeout=6.0,
            )
            if ar.status_code == 200:
                ad = ar.json().get("data") or {}
                ab_score = int(ad.get("abuseConfidenceScore") or 0)
                score = max(score, ab_score)
                if ab_score >= 50:
                    is_malicious = True
                notes.append(f"AbuseIPDB: {ab_score}% confidence ({ad.get('totalReports', 0)} reports, {ad.get('countryCode', '??')})")
        except Exception:
            pass

    return {
        "score": score,
        "isMalicious": is_malicious,
        "details": " | ".join(notes) if notes else "Public IP observed (no public feed flags)",
    }


async def _lookup_hash_real(client: httpx.AsyncClient, file_hash: str) -> dict[str, Any]:
    clean = file_hash.strip().lower()
    if not re.fullmatch(r"[a-f0-9]{32}|[a-f0-9]{64}", clean):
        return {"score": 0, "isMalicious": False, "details": ""}

    # Real Abuse.ch MalwareBazaar query
    try:
        resp = await client.post(
            "https://mb-api.abuse.ch/api/v1/",
            data={"query": "get_info", "hash": clean},
            timeout=6.0,
        )
        if resp.status_code == 200:
            payload = resp.json()
            if payload.get("query_status") == "ok" and payload.get("data"):
                entry = payload["data"][0]
                sig = entry.get("signature") or entry.get("file_type") or "malware"
                tags = ", ".join((entry.get("tags") or [])[:4])
                return {
                    "score": 95,
                    "isMalicious": True,
                    "details": f"MalwareBazaar MATCH: {sig}" + (f" ({tags})" if tags else ""),
                }
            return {
                "score": 0,
                "isMalicious": False,
                "details": "MalwareBazaar: hash not listed in public malware database",
            }
    except Exception:
        pass

    return {"score": 0, "isMalicious": False, "details": "Observed hash (MalwareBazaar lookup unavailable)"}


# ---------- Multi-Format Parsers (incl. PCAP + PCAPNG) ----------


def _parse_system_logs(content: str) -> tuple[str, list[dict[str, Any]]]:
    if re.search(r"^\s*Event\s*ID\s*:", content, re.I | re.M) or re.search(r"^\s*Timestamp\s*:", content, re.I | re.M):
        blocks = [b.strip() for b in re.split(r"\r?\n\s*\r?\n", content) if b.strip()]
        records: list[dict[str, Any]] = []
        for block in blocks:
            kv: dict[str, str] = {}
            for ln in block.splitlines():
                m = re.match(r"^([^:]+):\s*(.*)$", ln)
                if m:
                    kv[m.group(1).strip().lower().replace(" ", "_")] = m.group(2).strip()
            ts = kv.get("timestamp") or kv.get("time_created") or kv.get("timecreated") or ""
            if not ts:
                continue
            records.append(
                {
                    "timestamp": ts,
                    "source": kv.get("provider") or kv.get("module") or kv.get("source") or "windows-event",
                    "host": kv.get("computer") or kv.get("host") or kv.get("hostname") or "",
                    "user": kv.get("account_name") or kv.get("user") or kv.get("subject_user_name") or "",
                    "sourceIp": kv.get("source_address") or kv.get("source_network_address") or "",
                    "detail": kv.get("description") or kv.get("message") or block.replace("\n", " | "),
                    "raw": block.replace("\n", " | "),
                }
            )
        if records:
            return "system-log-keyvalue-parser", records

    patterns: list[tuple[re.Pattern[str], Any]] = [
        (re.compile(r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(INFO|WARN|WARNING|ERROR|DEBUG|CRITICAL|FATAL)\s+(.*)", re.I), lambda m: {"timestamp": m.group(1), "source": m.group(2).upper(), "detail": m.group(3)}),
        (re.compile(r"^([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\[:]+)(?:\[\d+\])?:\s+(.*)"), lambda m: {"timestamp": m.group(1), "host": m.group(2), "source": m.group(3), "detail": m.group(4)}),
        (re.compile(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)\s+(.*)"), lambda m: {"timestamp": m.group(1), "source": "log", "detail": m.group(2)}),
        (re.compile(r"\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}\s*[+-]\d{4})\]\s*(.*)"), lambda m: {"timestamp": m.group(1), "source": "http", "detail": m.group(2)}),
        (re.compile(r"^(\d{2}/\d{2}/\d{4}\s+\d{2}:\d{2}:\d{2})\s+(.*)"), lambda m: {"timestamp": m.group(1), "source": "windows", "detail": m.group(2)}),
    ]

    records = []
    for line in content.splitlines():
        s = line.strip()
        if not s:
            continue
        matched: dict[str, Any] | None = None
        for pat, extractor in patterns:
            m = pat.match(s)
            if m:
                matched = extractor(m)
                break
        if matched is None:
            matched = {"timestamp": "", "source": "raw-line", "detail": s}
        matched["raw"] = s
        records.append(matched)
    return "system-log-parser", records


def _parse_json_evidence(content: str) -> tuple[str, list[dict[str, Any]]]:
    stripped = content.strip()
    items: list[dict[str, Any]] = []
    if stripped.startswith("["):
        data = json.loads(stripped)
        if isinstance(data, list):
            items = [x for x in data if isinstance(x, dict)]
    elif stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                if isinstance(obj.get("events"), list):
                    items = [x for x in obj["events"] if isinstance(x, dict)]
                elif isinstance(obj.get("records"), list):
                    items = [x for x in obj["records"] if isinstance(x, dict)]
                else:
                    items = [obj]
        except json.JSONDecodeError:
            for ln in stripped.splitlines():
                if ln.strip():
                    obj = json.loads(ln)
                    if isinstance(obj, dict):
                        items.append(obj)
    else:
        for ln in stripped.splitlines():
            if ln.strip():
                obj = json.loads(ln)
                if isinstance(obj, dict):
                    items.append(obj)

    records: list[dict[str, Any]] = []
    for it in items:
        records.append(
            {
                "timestamp": str(it.get("timestamp") or it.get("ts") or it.get("time") or it.get("@timestamp") or ""),
                "source": str(it.get("source") or it.get("provider") or it.get("service") or "json"),
                "host": str(it.get("host") or it.get("hostname") or it.get("computer") or ""),
                "user": str(it.get("user") or it.get("username") or it.get("actor") or ""),
                "sourceIp": str(it.get("sourceIp") or it.get("src_ip") or it.get("ip") or ""),
                "destinationIp": str(it.get("destinationIp") or it.get("dst_ip") or ""),
                "eventType": str(it.get("eventType") or it.get("event_type") or ""),
                "detail": str(it.get("detail") or it.get("message") or it.get("description") or json.dumps(it)),
                "raw": json.dumps(it),
            }
        )
    return "json-evidence-parser", records


def _parse_csv_evidence(content: str) -> tuple[str, list[dict[str, Any]]]:
    reader = csv.DictReader(io.StringIO(content))
    records: list[dict[str, Any]] = []
    for row in reader:
        lowered = {str(k).lower(): str(v) for k, v in row.items() if k is not None}
        records.append(
            {
                "timestamp": lowered.get("timestamp") or lowered.get("time") or lowered.get("date") or "",
                "source": lowered.get("source") or lowered.get("provider") or "csv",
                "host": lowered.get("host") or lowered.get("computer") or "",
                "user": lowered.get("user") or lowered.get("username") or "",
                "sourceIp": lowered.get("sourceip") or lowered.get("src_ip") or lowered.get("ip") or "",
                "destinationIp": lowered.get("destinationip") or lowered.get("dst_ip") or "",
                "eventType": lowered.get("eventtype") or lowered.get("event_type") or "",
                "detail": lowered.get("detail") or lowered.get("message") or lowered.get("description") or " | ".join(f"{k}={v}" for k, v in lowered.items()),
                "raw": json.dumps(row),
            }
        )
    return "csv-evidence-parser", records


def _parse_registry_evidence(content: str) -> tuple[str, list[dict[str, Any]]]:
    records: list[dict[str, Any]] = []
    current_key = ""
    for line in content.splitlines():
        t = line.strip()
        if not t or t.startswith(";") or t.startswith("Windows Registry Editor"):
            continue
        km = re.match(r"^\[(.+)\]$", t)
        if km:
            current_key = km.group(1)
            continue
        vm = re.match(r'^(?:"([^"]+)"|@)=(.*)$', t)
        if vm and current_key:
            vname = vm.group(1) or "(Default)"
            vdata = vm.group(2).strip().strip('"')
            records.append(
                {
                    "timestamp": "",
                    "source": "windows-registry",
                    "eventType": "registry",
                    "detail": f"Registry {current_key} -> {vname} = {vdata}",
                    "raw": t,
                }
            )
    return "registry-parser", records


def _parse_xml_evidence(content: str) -> tuple[str, list[dict[str, Any]]]:
    records: list[dict[str, Any]] = []
    wrapped = content.strip()
    if not wrapped.startswith("<Events"):
        wrapped = f"<Events>{re.sub(r'<\\?xml[^>]*\\?>', '', wrapped)}</Events>"
    root = ET.fromstring(wrapped)
    for node in list(root):
        txt = " ".join(x.strip() for x in node.itertext() if x.strip())
        ts = ""
        for sub in node.iter():
            if sub.tag.endswith("TimeCreated") and "SystemTime" in sub.attrib:
                ts = sub.attrib["SystemTime"]
                break
        records.append(
            {
                "timestamp": ts,
                "source": "xml-evtx",
                "detail": txt[:500],
                "raw": ET.tostring(node, encoding="unicode")[:1000],
            }
        )
    return "xml-evtx-parser", records


def _decode_packet_frame(link_type: int, pkt_data: bytes, ts_iso: str, cap_len: int) -> dict[str, Any]:
    proto_names = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 58: "ICMPv6"}
    src_ip = dst_ip = proto_str = ""
    sport = dport = None
    ip_slice = pkt_data[14:] if link_type == 1 and len(pkt_data) >= 14 else pkt_data
    if len(ip_slice) >= 20 and (ip_slice[0] >> 4) == 4:
        ihl = (ip_slice[0] & 0x0F) * 4
        proto = ip_slice[9]
        proto_str = proto_names.get(proto, f"IP/{proto}")
        src_ip = ".".join(str(b) for b in ip_slice[12:16])
        dst_ip = ".".join(str(b) for b in ip_slice[16:20])
        if proto in (6, 17) and len(ip_slice) >= ihl + 4:
            sport, dport = struct.unpack("!HH", ip_slice[ihl : ihl + 4])
    detail = f"{proto_str or 'PACKET'} {src_ip}:{sport or ''} -> {dst_ip}:{dport or ''} ({cap_len} bytes)".strip()
    return {
        "timestamp": ts_iso,
        "source": "pcap",
        "eventType": "network",
        "sourceIp": src_ip,
        "destinationIp": dst_ip,
        "detail": detail,
        "raw": detail,
    }


def _parse_pcap_or_pcapng(raw_bytes: bytes, limit: int = 1000) -> tuple[str, list[dict[str, Any]]]:
    if len(raw_bytes) < 24:
        raise ValueError("Packet capture file is too short.")

    # Classic PCAP
    pcap_magics = {
        b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
        b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
        b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
        b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
    }
    magic = raw_bytes[:4]
    if magic in pcap_magics:
        endian, divisor = pcap_magics[magic]
        _, _, _, _, _, link_type = struct.unpack(endian + "HHIIII", raw_bytes[4:24])
        offset = 24
        records: list[dict[str, Any]] = []
        while offset + 16 <= len(raw_bytes) and len(records) < limit:
            ts_sec, ts_frac, cap_len, _ = struct.unpack(endian + "IIII", raw_bytes[offset : offset + 16])
            offset += 16
            pkt_data = raw_bytes[offset : offset + cap_len]
            offset += cap_len
            ts_iso = datetime.fromtimestamp(ts_sec + ts_frac / divisor, timezone.utc).isoformat().replace("+00:00", "Z")
            records.append(_decode_packet_frame(link_type, pkt_data, ts_iso, cap_len))
        return "python-pcap-parser", records

    # PCAPNG (Section Header Block magic 0x0A0D0D0A)
    if magic == b"\x0a\x0d\x0d\x0a":
        offset = 0
        link_types: list[int] = []
        records = []
        while offset + 12 <= len(raw_bytes) and len(records) < limit:
            block_type, block_len = struct.unpack("<II", raw_bytes[offset : offset + 8])
            if block_len < 12 or offset + block_len > len(raw_bytes):
                break
            body = raw_bytes[offset + 8 : offset + block_len - 4]
            if block_type == 0x00000001 and len(body) >= 4:  # Interface Description Block
                link_types.append(struct.unpack("<H", body[:2])[0])
            elif block_type == 0x00000006 and len(body) >= 20:  # Enhanced Packet Block
                iface_id, ts_hi, ts_lo, cap_len, _ = struct.unpack("<IIIII", body[:20])
                pkt_data = body[20 : 20 + cap_len]
                ts_val = ((ts_hi << 32) | ts_lo) / 1_000_000.0
                ts_iso = datetime.fromtimestamp(ts_val, timezone.utc).isoformat().replace("+00:00", "Z")
                lt = link_types[iface_id] if iface_id < len(link_types) else 1
                records.append(_decode_packet_frame(lt, pkt_data, ts_iso, cap_len))
            offset += block_len
        return "python-pcapng-parser", records

    raise ValueError("File does not have a valid PCAP or PCAPNG header.")


# ---------- Enrichment, Scoring & Analysis ----------


def _infer_event_type(rec: dict[str, Any], text: str) -> str:
    explicit = str(rec.get("eventType") or "").strip().lower()
    if explicit:
        return explicit
    low = text.lower()
    if re.search(r"failed password|accepted password|logon|login|4624|4625|ssh", low):
        return "authentication"
    if re.search(r"sudo|privilege|root login|run as admin", low):
        return "privilege_escalation"
    if re.search(r"bash|powershell|cmd\.exe|python|curl|wget", low):
        return "process_execution"
    if re.search(r"exfiltrat|upload|scp|sftp|ftp|tar\s+-czf", low):
        return "data_transfer"
    if re.search(r"registry|hkey|runonce", low):
        return "registry"
    if re.search(r"ransomware|trojan|malware|beacon", low):
        return "malware"
    if rec.get("sourceIp") or rec.get("destinationIp") or re.search(r"tcp|udp|dns|nmap|port", low):
        return "network"
    return "system"


def _score_event(ev: dict[str, Any]) -> tuple[int, str, list[str]]:
    score = 0
    reasons: list[str] = []
    text = f"{ev['detail']} {ev['raw']}".lower()

    intel_score = int((ev.get("threatIntel") or {}).get("score") or 0)
    if intel_score > 0:
        score += min(40, math.ceil(intel_score / 3))
        reasons.append(f"Threat-intel score {intel_score}")

    if ev.get("user") and re.search(r"admin|root|administrator", ev["user"], re.I):
        score += 15
        reasons.append("Privileged account involved")

    if re.search(r"failed password|authentication failure|logon failure|invalid user|4625", text):
        score += 20
        reasons.append("Authentication failure pattern")

    if re.search(r"accepted password|successful logon|4624", text):
        score += 10
        reasons.append("Successful authentication event")

    if re.search(r"powershell|cmd\.exe|/bin/bash|/bin/sh|wget|curl|invoke-webrequest", text):
        score += 25
        reasons.append("Suspicious command/script execution")

    if re.search(r"\bsudo\b|privilege escalation|run as admin|root login|currentversion\\run", text):
        score += 20
        reasons.append("Privilege or persistence signal")

    if re.search(r"exfiltrat|upload|scp|sftp|archive|tar\s+-czf|dns\s+tunnel", text):
        score += 15
        reasons.append("Data movement / exfiltration signal")

    if re.search(r"ransomware|\.locked|beacon", text):
        score += 25
        reasons.append("Malware / ransomware indicator")

    score = min(100, score)
    level = "critical" if score >= 86 else "high" if score >= 61 else "medium" if score >= 31 else "low"
    return score, level, reasons


async def enrich_and_normalize(
    raw_records: list[dict[str, Any]],
    abuseipdb_key: str | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    # Collect unique public IPs & hashes first so we query live threat intel concurrently
    all_ips: list[str] = []
    all_hashes: list[str] = []
    ip_occ: dict[str, int] = {}
    hash_occ: dict[str, int] = {}

    for rec in raw_records:
        text = f"{rec.get('detail') or ''} {rec.get('raw') or ''}"
        for ip in set(re.findall(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", text)):
            if is_public_ip(ip):
                ip_occ[ip] = ip_occ.get(ip, 0) + 1
                if ip not in all_ips:
                    all_ips.append(ip)
        for h in set(re.findall(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{64}\b", text)):
            hl = h.lower()
            hash_occ[hl] = hash_occ.get(hl, 0) + 1
            if hl not in all_hashes:
                all_hashes.append(hl)

    ip_cache: dict[str, dict[str, Any]] = {}
    hash_cache: dict[str, dict[str, Any]] = {}

    async with httpx.AsyncClient() as client:
        ip_tasks = [_lookup_ip_real(client, ip, abuseipdb_key) for ip in all_ips[:25]]
        hash_tasks = [_lookup_hash_real(client, h) for h in all_hashes[:15]]
        ip_results = await asyncio.gather(*ip_tasks) if ip_tasks else []
        hash_results = await asyncio.gather(*hash_tasks) if hash_tasks else []

    for ip, rep in zip(all_ips[:25], ip_results):
        ip_cache[ip] = rep
    for h, rep in zip(all_hashes[:15], hash_results):
        hash_cache[h] = rep

    iocs_map: dict[str, dict[str, Any]] = {}
    for ip, occ in ip_occ.items():
        rep = ip_cache.get(ip, {"score": 0, "isMalicious": False, "details": "Public IP observed"})
        iocs_map[ip] = {"type": "ip", "value": ip, "score": rep["score"], "isMalicious": rep["isMalicious"], "details": rep["details"], "occurrences": occ}
    for hl, occ in hash_occ.items():
        rep = hash_cache.get(hl, {"score": 0, "isMalicious": False, "details": "Observed hash"})
        iocs_map[hl] = {"type": "hash", "value": hl, "score": rep["score"], "isMalicious": rep["isMalicious"], "details": rep["details"], "occurrences": occ}

    events: list[dict[str, Any]] = []
    for idx, rec in enumerate(raw_records):
        detail = str(rec.get("detail") or "")
        raw = str(rec.get("raw") or detail)
        text = f"{detail} {raw}"
        mitre = map_mitre(text)

        ips = re.findall(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", text)
        hashes = re.findall(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{64}\b", text)
        best_intel = {"score": 0, "isMalicious": False, "details": ""}
        src_ip = str(rec.get("sourceIp") or "") or (ips[0] if ips else "")

        for ip in ips:
            rep = ip_cache.get(ip)
            if rep and rep["score"] >= best_intel["score"] and rep["details"]:
                best_intel = rep
        for h in hashes:
            rep = hash_cache.get(h.lower())
            if rep and rep["score"] >= best_intel["score"] and rep["details"]:
                best_intel = rep

        user = str(rec.get("user") or "")
        if not user:
            um = re.search(r"(?:user(?:name)?=|for\s+(?:invalid\s+user\s+)?|sudo:\s*)([A-Za-z0-9_.\-]+)", text, re.I)
            if um:
                user = um.group(1)

        ev: dict[str, Any] = {
            "id": f"ev-{idx + 1}",
            "timestamp": str(rec.get("timestamp") or ""),
            "eventType": _infer_event_type(rec, text),
            "source": str(rec.get("source") or "log"),
            "host": str(rec.get("host") or ""),
            "user": user,
            "sourceIp": src_ip,
            "destinationIp": str(rec.get("destinationIp") or ""),
            "detail": detail,
            "raw": raw,
            "mitreAttack": mitre,
            "threatIntel": best_intel,
        }
        score, level, reasons = _score_event(ev)
        ev["riskScore"] = score
        ev["riskLevel"] = level
        ev["riskReasons"] = reasons
        ev["severity"] = "critical" if score >= 85 else "danger" if score >= 60 else "warning" if score >= 30 else "info"
        events.append(ev)

    def sort_key(ev: dict[str, Any]) -> tuple[int, float]:
        dt = _parse_iso_dt(ev.get("timestamp"))
        return (1, 0.0) if dt is None else (0, dt.timestamp())

    events.sort(key=sort_key)
    iocs = sorted(iocs_map.values(), key=lambda x: (-x["score"], -x["occurrences"]))
    return events, iocs


def detect_attack_chains(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    timed = [(_parse_iso_dt(ev.get("timestamp")), ev) for ev in events]

    def _m(pat: str, ev: dict[str, Any]) -> bool:
        return bool(re.search(pat, f"{ev['detail']} {ev['raw']}", re.I))

    failures = [e for _, e in timed if _m(r"failed password|authentication failure|logon failure|invalid user|4625", e)]
    successes = [e for _, e in timed if _m(r"accepted password|session opened|successful logon|4624", e)]
    shells = [e for _, e in timed if _m(r"/bin/bash|/bin/sh|powershell|cmd\.exe|wget|curl", e)]
    privescs = [e for _, e in timed if _m(r"\bsudo\b|privilege escalation|root login|currentversion\\run", e)]
    transfers = [e for _, e in timed if _m(r"exfiltrat|upload|scp|sftp|tar\s+-czf|dns\s+tunnel", e)]

    if len(failures) >= 3:
        alerts.append({"ruleId": "CORR-BRUTE-BURST", "title": "Repeated Authentication Failure Burst", "severity": "critical" if len(failures) >= 6 else "danger", "riskScore": min(100, 62 + len(failures) * 4), "category": "Credential Access", "techniqueId": "T1110", "techniqueName": "Brute Force", "description": f"{len(failures)} failed authentication attempt(s) detected in sequence.", "evidenceCount": len(failures), "sampleTimestamps": [e["timestamp"] for e in failures[:3]]})
    if len(failures) >= 2 and successes:
        alerts.append({"ruleId": "CORR-BRUTE-SUCCESS", "title": "Brute Force Followed By Successful Login", "severity": "critical", "riskScore": min(100, 84 + len(failures) * 2), "category": "Credential Access", "techniqueId": "T1110", "techniqueName": "Brute Force", "description": f"{len(failures)} failed login(s) preceded a successful authentication.", "evidenceCount": len(failures) + len(successes), "sampleTimestamps": [successes[0]["timestamp"]]})
    if successes and shells:
        alerts.append({"ruleId": "CORR-SHELL-AFTER-LOGIN", "title": "Suspicious Shell / Script Execution After Login", "severity": "critical", "riskScore": 86, "category": "Execution", "techniqueId": "T1059", "techniqueName": "Command and Scripting Interpreter", "description": "Successful session open was followed by shell or downloader activity.", "evidenceCount": len(shells), "sampleTimestamps": [shells[0]["timestamp"]]})
    if (successes or shells) and privescs:
        alerts.append({"ruleId": "CORR-PRIVESC-AFTER-LOGIN", "title": "Privilege Escalation / Persistence Activity", "severity": "danger", "riskScore": 80, "category": "Privilege Escalation", "techniqueId": "T1548", "techniqueName": "Abuse Elevation Control Mechanism", "description": "Authentication/execution was followed by sudo, root, or Run-key persistence.", "evidenceCount": len(privescs), "sampleTimestamps": [privescs[0]["timestamp"]]})
    if shells and transfers:
        alerts.append({"ruleId": "CORR-TRANSFER-AFTER-EXEC", "title": "Outbound Transfer / Exfiltration After Execution", "severity": "critical", "riskScore": 92, "category": "Exfiltration", "techniqueId": "T1041", "techniqueName": "Exfiltration Over C2 Channel", "description": "Command execution was followed by data staging, archive, or outbound transfer.", "evidenceCount": len(transfers), "sampleTimestamps": [transfers[0]["timestamp"]]})

    alerts.sort(key=lambda a: -a["riskScore"])
    return alerts


def detect_anomalies(events: list[dict[str, Any]]) -> dict[str, Any]:
    if not events:
        return {"summary": {"model": "BehavioralOutlier", "totalEvents": 0, "anomaliesDetected": 0, "scoreBuckets": {"critical": 0, "high": 0, "medium": 0, "low": 0}}, "anomalies": []}

    type_counts: dict[str, int] = {}
    for ev in events:
        type_counts[ev["eventType"]] = type_counts.get(ev["eventType"], 0) + 1

    n = len(events)
    anomalies: list[dict[str, Any]] = []
    buckets = {"critical": 0, "high": 0, "medium": 0, "low": 0}

    for ev in events:
        rarity = 1.0 - (type_counts[ev["eventType"]] / n)
        intel = ev["threatIntel"]["score"]
        rule = ev["riskScore"]
        mitre_bonus = 15 if ev["mitreAttack"]["techniqueId"] else 0
        off_hours = 0
        dt = _parse_iso_dt(ev.get("timestamp"))
        if dt and (dt.hour < 6 or dt.hour >= 22):
            off_hours = 12
        ml_score = round(min(100.0, 0.55 * rule + 0.25 * intel + 18.0 * rarity + mitre_bonus + off_hours), 1)
        is_anomaly = ml_score >= 45

        if ml_score >= 85:
            buckets["critical"] += 1
        elif ml_score >= 65:
            buckets["high"] += 1
        elif ml_score >= 45:
            buckets["medium"] += 1
        else:
            buckets["low"] += 1

        if is_anomaly:
            reasons = list(ev["riskReasons"])
            if off_hours:
                reasons.append("Off-hours UTC timestamp activity")
            if rarity >= 0.65:
                reasons.append(f"Rare event class ({ev['eventType']})")
            if ev["mitreAttack"]["techniqueId"]:
                reasons.append(f"MITRE {ev['mitreAttack']['techniqueId']}")
            anomalies.append(
                {
                    "id": ev["id"],
                    "timestamp": ev["timestamp"],
                    "eventType": ev["eventType"],
                    "source": ev["source"],
                    "user": ev["user"],
                    "sourceIp": ev["sourceIp"],
                    "detail": ev["detail"],
                    "mlScore": ml_score,
                    "confidence": round(min(99.0, ml_score * 0.95), 1),
                    "reasons": reasons[:4] or ["Statistical outlier across event telemetry"],
                    "mitreAttack": ev["mitreAttack"],
                }
            )

    anomalies.sort(key=lambda a: -a["mlScore"])
    return {"summary": {"model": "BehavioralOutlier-v1", "totalEvents": len(events), "anomaliesDetected": len(anomalies), "scoreBuckets": buckets}, "anomalies": anomalies}


async def analyze_evidence(
    *,
    filename: str = "evidence.log",
    content: str | None = None,
    content_base64: str | None = None,
    files: list[dict[str, Any]] | None = None,
    abuseipdb_key: str | None = None,
) -> dict[str, Any]:
    artifacts = files if files else [{"filename": filename, "content": content, "content_base64": content_base64}]
    all_raw_records: list[dict[str, Any]] = []
    combined_bytes = bytearray()
    parsers_used: list[str] = []
    formats_used: list[str] = []

    for art in artifacts:
        fname = str(art.get("filename") or "evidence.log")
        c_b64 = art.get("content_base64")
        c_txt = art.get("content")
        if c_b64:
            raw_bytes = base64.b64decode(c_b64)
            text = raw_bytes.decode("utf-8", errors="replace")
        elif c_txt is not None:
            text = str(c_txt)
            raw_bytes = text.encode("utf-8")
        else:
            continue
        if not raw_bytes:
            continue

        combined_bytes.extend(raw_bytes)
        ext = ("." + fname.rsplit(".", 1)[-1].lower()) if "." in fname else ""

        if ext in {".pcap", ".pcapng"}:
            p_name, recs = _parse_pcap_or_pcapng(raw_bytes)
            fmt = "PCAPNG" if ext == ".pcapng" else "PCAP"
        elif ext in {".json", ".jsonl"} or text.lstrip().startswith(("{", "[")):
            p_name, recs = _parse_json_evidence(text)
            fmt = "JSON"
        elif ext == ".reg" or "Windows Registry Editor" in text:
            p_name, recs = _parse_registry_evidence(text)
            fmt = "REGISTRY"
        elif ext == ".xml" or text.lstrip().startswith("<"):
            p_name, recs = _parse_xml_evidence(text)
            fmt = "XML/EVTX"
        elif ext == ".csv":
            p_name, recs = _parse_csv_evidence(text)
            fmt = "CSV"
        else:
            p_name, recs = _parse_system_logs(text)
            fmt = "LOG"

        parsers_used.append(p_name)
        formats_used.append(fmt)
        all_raw_records.extend(recs)

    if not combined_bytes:
        raise ValueError("Provide at least one non-empty forensic file or text artifact.")

    hashes = compute_hashes(bytes(combined_bytes))
    events, iocs = await enrich_and_normalize(all_raw_records, abuseipdb_key=abuseipdb_key)
    alerts = detect_attack_chains(events)
    anomaly_report = detect_anomalies(events)

    mitre_map: dict[str, dict[str, Any]] = {}
    for ev in events:
        m = ev["mitreAttack"]
        tid = m["techniqueId"]
        if not tid:
            continue
        if tid not in mitre_map:
            mitre_map[tid] = {"techniqueId": tid, "techniqueName": m["techniqueName"], "tactic": m["tactic"], "count": 0, "maxRisk": 0}
        mitre_map[tid]["count"] += 1
        mitre_map[tid]["maxRisk"] = max(mitre_map[tid]["maxRisk"], ev["riskScore"])

    mitre_techniques = sorted(mitre_map.values(), key=lambda x: (-x["count"], -x["maxRisk"]))
    date_groups: dict[str, int] = {}
    for ev in events:
        dt = _parse_iso_dt(ev.get("timestamp") or "")
        key = dt.strftime("%Y-%m-%d") if dt else "Unparsed / Static"
        date_groups[key] = date_groups.get(key, 0) + 1

    label_name = str(artifacts[0].get("filename") or "evidence.log") if len(artifacts) == 1 else f"{len(artifacts)} artifacts"
    return {
        "case": {
            "filename": label_name,
            "format": " + ".join(dict.fromkeys(formats_used)),
            "parser": ", ".join(dict.fromkeys(parsers_used)),
            "bytes": len(combined_bytes),
            "sha256": hashes["sha256"],
            "md5": hashes["md5"],
            "eventCount": len(events),
            "maxRiskScore": max((ev["riskScore"] for ev in events), default=0),
        },
        "events": events,
        "timelineGroups": [{"date": k, "count": v} for k, v in date_groups.items()],
        "attackChains": alerts,
        "mitre": mitre_techniques,
        "anomalies": anomaly_report,
        "iocs": iocs,
    }


def _deterministic_report(analysis: dict[str, Any]) -> str:
    case = analysis["case"]
    chains = analysis["attackChains"]
    mitre = analysis["mitre"]
    iocs = analysis["iocs"]
    anom = analysis["anomalies"]["summary"]
    top_events = sorted(analysis["events"], key=lambda e: -e["riskScore"])[:5]

    lines = [
        f"# Forensic Investigation Report — `{case['filename']}`",
        "",
        "> **Human-in-the-Loop Notice:** Draft synthesized from parsed evidence artifacts. Verify all findings before sign-off.",
        "",
        "## 1. Chain of Custody & Artifact Metadata",
        f"- **Artifact:** `{case['filename']}` ({case['format']}, {case['bytes']} bytes)",
        f"- **SHA-256:** `{case['sha256']}`",
        f"- **MD5:** `{case['md5']}`",
        f"- **Parser:** `{case['parser']}` · **Normalized Events:** {case['eventCount']}",
        f"- **Peak Risk Score:** {case['maxRiskScore']} / 100 · **Behavioral Outliers:** {anom['anomaliesDetected']}",
        "",
        "## 2. Executive Observations",
    ]
    if chains:
        lines.append(f"Correlation analysis identified **{len(chains)} multi-stage attack chain(s)**, led by **{chains[0]['title']}** (`{chains[0]['techniqueId']}`, risk {chains[0]['riskScore']}/100).")
    else:
        lines.append("No multi-stage correlation chain exceeded alert thresholds; individual events and IOCs are documented below.")

    lines.extend(["", "## 3. Key Evidence Findings"])
    for idx, ev in enumerate(top_events, start=1):
        lines.append(f"{idx}. **[{ev['riskLevel'].upper()} · {ev['riskScore']}]** `{ev['timestamp'] or 'static'}` — {ev['detail'][:160]}")

    lines.extend(["", "## 4. MITRE ATT&CK Correlation"])
    if mitre:
        for m in mitre[:8]:
            lines.append(f"- **{m['tactic']}** — `{m['techniqueId']}` ({m['techniqueName']}): {m['count']} event(s)")
    else:
        lines.append("- No MITRE ATT&CK techniques matched.")

    lines.extend(["", "## 5. Threat Indicators (IOCs)"])
    if iocs:
        for ioc in iocs[:8]:
            lines.append(f"- `{ioc['value']}` ({ioc['type']}, score {ioc['score']}) — {ioc['details']}")
    else:
        lines.append("- No public IPv4 addresses or MD5/SHA-256 hashes observed.")

    lines.extend(["", "## 6. Recommended Containment & Remediation", "1. Rotate credentials and revoke sessions associated with anomalous logon events.", "2. Review flagged public IPs and open CVE ports reported by Shodan InternetDB / AbuseIPDB.", "3. Preserve original evidence alongside the verified SHA-256 digest."])
    return "\n".join(lines)


async def generate_forensic_report(analysis: dict[str, Any]) -> dict[str, Any]:
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        return {"report": _deterministic_report(analysis), "source": "deterministic-engine"}
    compact = {
        "case": analysis["case"],
        "attackChains": analysis["attackChains"][:6],
        "mitre": analysis["mitre"][:10],
        "iocs": analysis["iocs"][:10],
        "topEvents": [
            {"timestamp": e["timestamp"], "eventType": e["eventType"], "user": e["user"], "sourceIp": e["sourceIp"], "riskScore": e["riskScore"], "detail": e["detail"][:200]}
            for e in sorted(analysis["events"], key=lambda x: -x["riskScore"])[:15]
        ],
    }
    try:
        client = AsyncAnthropic(api_key=api_key)
        model = os.environ.get("EXPLAINER_MODEL", "claude-haiku-4-5")
        resp = await client.messages.create(
            model=model,
            max_tokens=1200,
            system="You are Red-Eye's forensic report drafting assistant. Write an objective, neutral digital forensics investigation report in Markdown grounded strictly in the provided evidence JSON.",
            messages=[{"role": "user", "content": json.dumps(compact, indent=2)}],
        )
        text = "".join(getattr(b, "text", "") for b in resp.content if getattr(b, "type", "") == "text")
        if text.strip():
            return {"report": text.strip(), "source": model}
    except Exception:
        pass
    return {"report": _deterministic_report(analysis), "source": "deterministic-engine"}


def _retrieve_relevant_events(question: str, events: list[dict[str, Any]], top_k: int = 8) -> list[dict[str, Any]]:
    terms = [t for t in re.findall(r"[a-z0-9_.\-:]+", question.lower()) if len(t) >= 2]
    scored: list[tuple[float, dict[str, Any]]] = []
    for ev in events:
        hay = f"{ev['timestamp']} {ev['eventType']} {ev['user']} {ev['sourceIp']} {ev['detail']} {ev['mitreAttack'].get('techniqueId', '')}".lower()
        hits = sum(2.5 for t in terms if t in hay)
        scored.append((hits + (ev["riskScore"] / 40.0), ev))
    scored.sort(key=lambda x: -x[0])
    return [ev for _, ev in scored[:top_k]]


async def answer_forensic_question(question: str, analysis: dict[str, Any]) -> dict[str, Any]:
    relevant = _retrieve_relevant_events(question, analysis.get("events", []))
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if api_key:
        try:
            client = AsyncAnthropic(api_key=api_key)
            model = os.environ.get("EXPLAINER_MODEL", "claude-haiku-4-5")
            ctx = {"case": analysis.get("case"), "attackChains": analysis.get("attackChains", [])[:5], "iocs": analysis.get("iocs", [])[:8], "retrievedEvents": [{"id": e["id"], "timestamp": e["timestamp"], "riskScore": e["riskScore"], "mitre": e["mitreAttack"].get("techniqueId"), "detail": e["detail"][:250]} for e in relevant]}
            resp = await client.messages.create(
                model=model,
                max_tokens=500,
                system="You are Red-Eye's RAG Forensic Copilot. Answer concisely using ONLY the retrieved evidence logs, attack chains, and IOCs provided.",
                messages=[{"role": "user", "content": f"Question: {question}\n\nEvidence Context:\n{json.dumps(ctx, indent=2)}"}],
            )
            text = "".join(getattr(b, "text", "") for b in resp.content if getattr(b, "type", "") == "text")
            if text.strip():
                return {"answer": text.strip(), "citations": relevant[:4], "source": model}
        except Exception:
            pass

    if not relevant:
        return {"answer": "No matching events found in the current evidence set.", "citations": [], "source": "rag-retriever"}
    lines = [f"Based on the top {len(relevant)} retrieved evidence record(s) for `{analysis['case']['filename']}`:"]
    for ev in relevant[:4]:
        mitre = f" [{ev['mitreAttack']['techniqueId']}]" if ev["mitreAttack"].get("techniqueId") else ""
        lines.append(f"- **{ev['id']}** (`{ev['timestamp'] or 'static'}`, risk {ev['riskScore']}{mitre}): {ev['detail'][:150]}")
    if analysis.get("attackChains"):
        lines.append(f"Correlated chain: **{analysis['attackChains'][0]['title']}** ({analysis['attackChains'][0]['techniqueId']}).")
    return {"answer": "\n".join(lines), "citations": relevant[:4], "source": "rag-retriever"}
