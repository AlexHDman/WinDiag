"""Compare a WinDiag engineering Markdown snapshot against the original ZIP.

The default output contains evidence numbers and counts, with no input text or
customer paths. Use --receipt to verify the whole file in addition to its sources.
"""
import argparse
import collections
from decimal import Decimal
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import sys
from zipfile import ZipFile, BadZipFile


END = b"<!-- EXPC_WINDIAG_REPORT_END -->"
MAP = b"<!-- EXPC_WINDIAG_SOURCE_MAP -->"
FENCE = bytes([96]) * 3
PAYLOAD = re.compile(rb"<!-- EXPC_WINDIAG_PAYLOAD ([1-9][0-9]*) ([0-9]+) ([A-F0-9]{64}) -->")
MASK = re.compile(r"\[REDACTED_SECRET\]|\[ID_\d{4,}\]|UNIT-[A-F0-9]{12}")
PRIVATE_KEY = re.compile(
    r"password|passwd|pwd|token|secret|apikey|accesskey|authorization|cookie|"
    r"privatekey|productkey|licensekey|activationkey|recoverykey|connectionstring|"
    r"serial|username|userprincipalname|owner|computername|hostname|clientname|"
    r"machinename|email|macaddress|ipaddress|subjectusersid|uuid|instanceid|"
    r"deviceid|pnpid|productid|physicalidentity|diskkey|пароль|серийный|клиент|"
    r"^(?:sid|user|client|computer|identity)$"
)
PRIVATE_SPAN = re.compile(
    r"(?is)^(?:[-]{5}BEGIN [A-Z ]*PRIVATE KEY[-]{5}.*|"
    r".*(?:Bearer\s|sk-(?:proj-)?[A-Za-z0-9_-]{12,}|"
    r"gh[pousr]_[A-Za-z0-9_]+|github_pat_)[A-Za-z0-9_/-]*|"
    r"(?:[A-Z0-9]{5}-){4}[A-Z0-9]{5}|"
    r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}|(?:[0-9A-F]{2}[:-]){5}[0-9A-F]{2}|"
    r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}|S-1-\d+(?:-\d+)+|"
    r"[A-Z]:\\+Users\\+[^\\\s<>]+|://[^/:\s]+:[^@\s]+@|"
    r"<(?:Data\s+Name=|Password|UserName|SerialNumber|Token|Secret)[^>]*>.*</[^>]+>|"
    r"(?:[^:\r\n=]{0,30})?(?:password|passwd|pwd|token|key|secret|authorization|"
    r"serial(?: number)?|computer(?:name)?|user(?:name)?|client|cookie|"
    r"имя компьютера|клиент|владелец|серийный номер|пароль)\s*[:=][^\r\n]+)$"
)
INSTANCE = re.compile(
    r"(?i)^(?:(?:PCI|USB|USBSTOR|SCSI|BTH|BTHENUM|BTHLEDEVICE|HID|ACPI|"
    r"HTREE|SWD|STORAGE|HDAUDIO|DISPLAY|VMBUS|ROOT|IDE|LPTENUM|WPD|MMDEVAPI|XUSB)"
    r"\\(?:[^\\\r\n]+\\)?)[A-Z0-9_&.{}#%+:-]+$"
)
SHARED = {
    "computer_passport.json", "bios_identity.json", "bios_update.txt", "session_journal.txt",
    "manifest.json", "startup_graphics.log", "storagehistory_export.json",
    "winstatediagstoragehistory.json", "ssd_benchmark_history.log",
}
HEADER = re.compile(rb"^## (\d\d)\. ")
ENCODINGS = {
    "UTF-8": "utf-8", "UTF-8 BOM": "utf-8-sig", "UTF-16LE BOM": "utf-16",
    "UTF-16BE BOM": "utf-16", "UTF-16LE (detected)": "utf-16-le", "UTF-16BE (detected)": "utf-16-be",
    "OEM-866": "cp866", "Windows-1251": "cp1251", "empty": "utf-8",
}


class InvalidReport(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise InvalidReport(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest().upper()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON object key")
        result[key] = value
    return result


def typed_json(data):
    return json.loads(data, object_pairs_hook=unique_object, parse_float=Decimal)


def file_digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest().upper()


def parse_legacy(path):
    count = None
    rows = 0
    active = False
    table = False
    for text in path.read_text(encoding="utf-8").splitlines():
        if re.match(r"^## 30\. ", text):
            active = True
        if active and text.startswith("Export Integrity: "):
            found = re.search(r"Источников: (\d+)", text)
            count = int(found[1]) if found else None
        if active and text.startswith("| Source |"):
            table = True
            continue
        if table and text.startswith("| ") and not text.startswith("| --- "):
            require(text.endswith(" |") and len(re.split(r"(?<!\\)\|", text)) >= 9,
                    "legacy §30 terminates inside a source row")
            rows += 1
    require(count is not None and rows == count, "legacy §30 source row count mismatch")
    return {"schema": "windiag.ai.md/2", "status": "STRUCTURE_ONLY", "rows": rows}


def parse_report(path):
    payloads = {}
    mapping = None
    status = None
    headings = []
    rows = []
    anchor = None
    table = False
    complete = False
    length = path.stat().st_size
    with path.open("rb") as stream:
        while header := stream.readline():
            header.decode("utf-8", errors="strict")
            line = header.rstrip(b"\n")
            if line.startswith(b"<a id=\"wd-evidence-"):
                match = re.fullmatch(rb'<a id="wd-evidence-([1-9][0-9]*)"></a>', line)
                require(match is not None, "malformed source anchor")
                anchor = int(match[1])
            if match := HEADER.match(line):
                headings.append(int(match[1]))
            if match := PAYLOAD.fullmatch(line):
                identity, size = int(match[1]), int(match[2])
                require(headings[-1:] == [29] and identity == anchor and identity not in payloads,
                        "invalid payload position or identity")
                while fence := stream.readline():
                    fence.decode("utf-8", errors="strict")
                    if fence.startswith(FENCE):
                        break
                    require(fence.startswith((b"\n", b"#### ", b"SHA256: ")), "invalid payload heading")
                boundary = re.fullmatch(rb"(\x60{3,})(json|text)\n", fence)
                require(boundary is not None and size <= length - stream.tell(), "unreadable payload fence or length")
                payload = stream.read(size)
                require(len(payload) == size and digest(payload).encode() == match[3], "payload SHA256 mismatch")
                payload.decode("utf-8", errors="strict")
                if not payload.endswith(b"\n"):
                    require(stream.read(1) == b"\n", "missing payload final LF")
                require(stream.readline() == boundary[1] + b"\n", "unclosed payload")
                payloads[identity] = (payload, boundary[2].decode())
            elif line.startswith(b"Export Integrity: **"):
                require(headings[-1:] == [30] and status is None, "wrong integrity status position")
                match = re.match(rb"Export Integrity: \*\*(PARTIAL|FULL)\*\*\.", line)
                require(match is not None, "unapproved integrity status")
                status = match[1].decode()
            elif line == b"Export: **COMPLETE**.":
                complete = True
            elif line.startswith(b"| Source | Original size |"):
                require(headings[-1:] == [30] and not table and not rows, "duplicated or misplaced source table")
                require(stream.readline().startswith(b"| --- | ---:"), "missing table separator")
                table = True
            elif table and line.startswith(b"| "):
                require(line.endswith(b" |"), "truncated §30 row")
                columns = re.split(rb"(?<!\\)\|", line)
                require(len(columns) == 11 and re.fullmatch(rb"[A-F0-9]{64}", columns[3].strip()),
                        "incorrect §30 columns")
                rows.append((columns[3].strip().decode(), columns[8].strip().decode(),
                             columns[9].strip().decode()))
            elif line == MAP:
                table = False
                require(mapping is None and rows is not None and headings[-1:] == [30], "invalid source map position")
                require(stream.readline() == FENCE + b"json\n", "missing source map fence")
                mapping = json.loads(stream.readline(), object_pairs_hook=unique_object)
                require(stream.readline() == FENCE + b"\n", "unclosed source map")
            elif line == END:
                require(stream.read(1) == b"", "bytes after completion marker")
                break
        else:
            raise InvalidReport("missing final completion marker")
    require(headings == list(range(31)) and mapping is not None and status is not None,
            "missing or misordered sections")
    require(mapping.get("schema") == "windiag.ai.md/3" and bool(mapping.get("snapshot_id")),
            "invalid export identity")
    require(complete == (status == "FULL"), "COMPLETE and integrity status disagree")
    refs = mapping["sources"]
    require(len(refs) == len(rows), "source table and manifest counts differ")
    operations = {entry["id"] for entry in mapping["operations"]}
    require(len(operations) == len(mapping["operations"]), "duplicate operations")
    descriptors = {item["id"]: item for item in mapping["payloads"]}
    require(len(descriptors) == len(mapping["payloads"]) and set(payloads) == set(descriptors),
            "invalid payload manifest")
    destinations = set()
    for n, (item, (sha256, scope, link)) in enumerate(zip(refs, rows), 1):
        require(item["id"] == n and item["original_sha256"] == sha256, "source identity mismatch")
        require(item["operation"] == scope and scope in (operations | {"SESSION", "UNASSIGNED", "CURRENT_OPERATION", "HISTORICAL_REPAIR"}),
                "source operation mismatch")
        target = item["payload"]
        if target is None:
            require(link == "—", "dangling payload link")
        else:
            require(target in payloads and link == f"[§29:{target}](#wd-evidence-{target})",
                    "missing payload link")
            destinations.add(target)
        require(item["omitted"] in (None, 0) or status == "PARTIAL", "unreported omissions")
    require(destinations == set(payloads), "unreferenced payload")
    for identity, (payload, language) in payloads.items():
        record = descriptors[identity]
        require(record["sha256"] == digest(payload) and record["bytes"] == len(payload)
                and record["language"] == language, "payload metadata mismatch")
        if language == "json":
            typed_json(payload)
    return mapping, payloads, status


def verify_receipt(markdown, receipt, mapping, status):
    data = json.loads(receipt.read_bytes())
    current_hash = file_digest(markdown)
    candidates = [data] if "hash" in data else [data.get("candidate"), data.get("previous")]
    require(any(item and item["hash"] == current_hash and item["bytes"] == markdown.stat().st_size
                and item["snapshot_id"] == mapping["snapshot_id"] and item["status"] == status
                and item["sources"] == len(mapping["sources"]) for item in candidates),
            "published bytes do not match receipt")


def decode(raw, label):
    encoding = ENCODINGS.get(label.split(" (heuristic", 1)[0])
    require(encoding is not None, "unsupported encoding in source map")
    return raw.decode(encoding, errors="strict")


def is_private_key(key):
    return bool(PRIVATE_KEY.search("".join(char for char in key.lower() if char.isalnum())))


def known_identifiers(value, names):
    if isinstance(value, dict):
        for key, item in value.items():
            if (is_private_key(key) or key.lower() in ("company", "station")) and isinstance(item, str) and len(item) >= 2:
                names.add(item)
            if isinstance(item, (dict, list)):
                known_identifiers(item, names)
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, (dict, list)):
                known_identifiers(item, names)


def permitted_mask(original, exported, allowed, key=""):
    if original == exported:
        return True
    markers = list(MASK.finditer(exported))
    if not markers:
        return False
    if len(markers) == 1 and markers[0].span() == (0, len(exported)):
        if is_private_key(key) or original in allowed or INSTANCE.fullmatch(original):
            return True
    cursor = 0
    previous_end = 0
    for index, marker in enumerate(markers):
        literal = exported[previous_end:marker.start()]
        if not original.startswith(literal, cursor):
            return False
        cursor += len(literal)
        next_start = markers[index + 1].start() if index + 1 < len(markers) else len(exported)
        following = exported[marker.end():next_start]
        if not following and index + 1 < len(markers):
            return False
        if index + 1 == len(markers):
            if not original.endswith(following):
                return False
            end = len(original) - len(following)
        else:
            end = original.find(following, cursor)
        if end < cursor:
            return False
        removed = original[cursor:end]
        if marker[0].startswith("UNIT-"):
            if not re.fullmatch(r"[A-Z0-9_&.{}#%+:-]+", removed, re.I):
                return False
        elif removed not in allowed and not PRIVATE_SPAN.fullmatch(removed):
            return False
        previous_end = marker.end()
        cursor = end
    return original[cursor:] == exported[previous_end:]


def compare_values(original, exported, identities, *, key=""):
    """Count exact and redacted leaves separately from changed or missing facts."""
    if isinstance(original, dict) and isinstance(exported, dict):
        counts = collections.Counter()
        for field in original.keys() | exported.keys():
            if field not in exported:
                counts["missing"] += 1
            elif field not in original:
                counts["extra"] += 1
            else:
                counts.update(compare_values(original[field], exported[field], identities, key=field))
        return counts or collections.Counter(exact=1)
    if isinstance(original, list) and isinstance(exported, list):
        counts = collections.Counter(missing=max(0, len(original) - len(exported)),
                                     extra=max(0, len(exported) - len(original)))
        for previous, current in zip(original, exported):
            counts.update(compare_values(previous, current, identities, key=key))
        return counts or collections.Counter(exact=1)
    if type(original) is type(exported) and original == exported:
        return collections.Counter(exact=1)
    if isinstance(exported, str) and isinstance(original, str) and permitted_mask(original, exported, identities, key):
        return collections.Counter(masked=1)
    if isinstance(exported, str) and MASK.fullmatch(exported) and is_private_key(key) and original is not None:
        return collections.Counter(masked=1)
    return collections.Counter(changed=1)


def operation_windows(archive, entries):
    known = {}
    for entry in entries:
        if not entry.filename.startswith("EXPC_") or not entry.filename.endswith(".json"):
            continue
        try:
            facts = typed_json(archive.read(entry))
            start = facts.get("StartedAt")
            if start:
                stamp = datetime.fromisoformat(start)
                identifier = "archive:" + start
                known[identifier] = (stamp.strftime("%d.%m.%y_%H-%M"), stamp.strftime("%d-%m-%y_%H-%M"))
        except (InvalidReport, ValueError, TypeError, AttributeError):
            continue
    return known


def expected_operation(name, windows):
    if name.lower() in SHARED:
        return "SESSION"
    if name.lower().startswith("hardware_sensors"):
        return "UNASSIGNED"
    candidates = [operation for operation, stamps in windows.items() if any(stamp in name for stamp in stamps)]
    return candidates[0] if len(candidates) == 1 else "UNASSIGNED"


def compare_archive(zip_path, mapping, payloads, *, replay=False):
    rows = mapping["sources"]
    used = set()
    output = []
    failures = 0
    with ZipFile(zip_path) as archive:
        entries = [entry for entry in archive.infolist() if not entry.is_dir()]
        windows = operation_windows(archive, entries)
        archive_replay = bool(windows) and bool(mapping["operations"]) and all(
            row["provenance"] == "ARCHIVE_EXPC_TIMESTAMP" for row in mapping["operations"]
        )
        require(not replay or archive_replay, "missing archive replay provenance")
        operation_scope = "ARCHIVE_TIMESTAMPS" if archive_replay else "UNVERIFIED_ABSENT_ARCHIVE_DISPATCH_IDS"
        archive_manifest = typed_json(archive.read("manifest.json")) if "manifest.json" in archive.namelist() else {}
        revision = archive_manifest.get("diagnostic_revision")
        if revision is not None and not replay:
            snapshot = mapping.get("diagnostic_snapshot")
            require(snapshot and snapshot["revision"] == revision
                    and snapshot["operation_id"] == archive_manifest.get("operation_id")
                    and mapping["session"] == archive_manifest.get("session", {}).get("session_id"),
                    "ZIP and Markdown are from different diagnostic snapshots")
            operation_scope = "MATCHED_DIAGNOSTIC_SNAPSHOT"
        if archive_replay:
            require(windows.keys() == {row["id"] for row in mapping["operations"]},
                    "archive operation inventory mismatch")
        op_names = {row["id"]: f"operation-{number}" for number, row in enumerate(mapping["operations"], 1)}
        known = set()
        for entry in entries:
            if entry.filename in ("manifest.json", "BIOS_Identity.json") or entry.filename.startswith("EXPC_"):
                try:
                    known_identifiers(typed_json(archive.read(entry)), known)
                except (InvalidReport, ValueError, TypeError):
                    continue
        for number, entry in enumerate(entries, 1):
            raw = archive.read(entry)
            sha = digest(raw)
            candidates = [row for row in rows if row["original_sha256"] == sha and row["bytes"] == len(raw)]
            exact = [row for row in candidates if row["name"].replace("\\|", "|") == entry.filename]
            choices = exact or [row for row in candidates if row["id"] not in used]
            selected = max(choices, key=lambda row: row["observation"], default=None)
            summary = {"archive_ordinal": number, "sha256": sha, "original_bytes": len(raw)}
            if not selected:
                summary["result"] = "SOURCE_MISSING"
                failures += 1
                output.append(summary)
                continue
            used.add(selected["id"])
            operation = selected["operation"]
            summary.update(module=selected["adapter"], operation=op_names.get(operation, operation),
                           source_status=selected["status"])
            if archive_replay and operation != expected_operation(entry.filename, windows):
                summary["result"] = "WRONG_OPERATION"
                failures += 1
            elif selected["payload"] is None:
                accepted = selected["status"] in ("BINARY_REFERENCE", "PRIOR_EXPORT")
                summary["result"] = selected["status"] if accepted else "TEXT_UNAVAILABLE"
                failures += not accepted
            else:
                exported, language = payloads[selected["payload"]]
                source = decode(raw, selected["encoding"])
                if language == "json":
                    a = typed_json(source)
                    b = typed_json(exported)
                    identifiers = set(known)
                    known_identifiers(a, identifiers)
                    counts = compare_values(a, b, identifiers)
                elif source.encode("utf-8") == exported:
                    counts = collections.Counter(exact=len(source.splitlines()))
                elif permitted_mask(source, exported.decode("utf-8"), known):
                    counts = collections.Counter(masked=selected["masked_fields"])
                else:
                    counts = collections.Counter(changed=1)
                summary["facts"] = dict(counts)
                disjoint = sum(counts[key] for key in ("changed", "missing", "extra"))
                summary["result"] = "DIFFERENCE" if disjoint else ("MASKED" if counts["masked"] else "EXACT")
                failures += bool(disjoint)
            output.append(summary)
    extra = [row["id"] for row in rows if row["id"] not in used]
    return {
        "zip_entries": len(entries),
        "markdown_sources": len(rows),
        "unexplained_sources": failures,
        "md_only_observations": extra,
        "operation_scope": operation_scope,
        "matrix": output,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("markdown", type=Path)
    parser.add_argument("--receipt", type=Path)
    parser.add_argument("--legacy", action="store_true")
    parser.add_argument("--archive-replay", action="store_true",
                        help="verify reconstructed operation history against archive timestamps")
    args = parser.parse_args()
    try:
        if args.legacy:
            result = parse_legacy(args.markdown)
        else:
            mapping, payloads, status = parse_report(args.markdown)
            if args.receipt:
                verify_receipt(args.markdown, args.receipt, mapping, status)
            result = compare_archive(args.archive, mapping, payloads, replay=args.archive_replay)
            result["integrity"] = status
            result["receipt_checked"] = bool(args.receipt)
        print(json.dumps(result, ensure_ascii=True, indent=2))
        # A retained MD-only observation is reported separately. The ZIP cannot
        # corroborate it or supply its data.
        return 2 if result.get("unexplained_sources", 0) else 0
    except InvalidReport as error:
        print(json.dumps({"result": "INVALID", "reason": str(error)}))
    except (BadZipFile, OSError, ValueError, TypeError, KeyError, RecursionError) as error:
        # Keep exception input, paths, and source content out of the result.
        print(json.dumps({"result": "INVALID", "error_type": type(error).__name__}))
    return 2


if __name__ == "__main__":
    sys.exit(main())
