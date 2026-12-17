"""Independently compare a frozen WinDiag ZIP with a single-ZIP replay."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

from verify_ai_markdown import parse_report


def digest(data):
    return sha256(data).hexdigest().upper()


def logical_entries(archive):
    names = [item.filename for item in archive.infolist() if not item.is_dir()]
    if len(names) != len(set(names)) or archive.testzip() is not None:
        raise ValueError("duplicate physical paths or failed CRC")
    physical = {name: archive.read(name) for name in names}
    if "Evidence.json" in physical:
        if set(names) != {"AI.md", "Evidence.json"} or any(i.compress_type != 8 for i in archive.infolist()):
            raise ValueError("two DEFLATE members required")
        doc = json.loads(physical["Evidence.json"])
        md = physical["AI.md"].decode("utf-8")
        if (doc["schema"] != "windiag.evidence/1" or digest(physical["AI.md"]) != doc["ai_md_sha256"]
                or doc["coverage"] not in ("PARTIAL", "FULL") or "| Export State | " + doc["coverage"] + " |" not in md):
            raise ValueError("invalid report schema, export state or AI digest")
        logical = {"AI.md": physical["AI.md"]}
        registry = set()
        used = set()
        for row in doc["sources"]:
            path = row["path"]
            blob = doc["contents"][row["sha256"]]
            if blob["encoding"] not in ("utf-8", "hex"):
                raise ValueError("invalid encoding")
            payload = blob["data"].encode() if blob["encoding"] == "utf-8" else bytes.fromhex(blob["data"])
            ident = "E-" + digest(path.encode())[:16]
            if (row["id"] != ident or ident in registry or path in logical or not path or PurePosixPath(path).is_absolute()
                    or ".." in PurePosixPath(path).parts or "\\" in path or digest(payload) != row["sha256"]
                    or len(payload) != row["bytes"] or f'id="{ident}"' not in md or "29" not in row["sections"]):
                raise ValueError("invalid logical evidence")
            registry.add(ident)
            used.add(row["sha256"])
            logical[path] = payload
        import re
        if set(re.findall(r'E-[0-9A-F]{16}', md)) != registry or used != set(doc["contents"]) or doc["manifest_id"] != "E-" + digest(b"manifest.json")[:16]:
            raise ValueError("dangling references")
        return logical, json.loads(logical["manifest.json"]), 2, len(registry) - len(used)
    manifest = json.loads(physical["manifest.json"])
    aliases = manifest.get("evidence_aliases", {})
    logical = dict(physical)
    for name, entry in aliases.items():
        path = PurePosixPath(name)
        if not name or path.is_absolute() or ".." in path.parts or "\\" in name or name in logical:
            raise ValueError("invalid logical path")
        payload = physical[entry["entry"]]
        if len(payload) != entry["bytes"] or digest(payload) != entry["sha256"]:
            raise ValueError("alias content integrity mismatch")
        logical[name] = payload
    return logical, manifest, len(physical), len(aliases)


def canonical(record):
    return json.dumps(record, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def events_by_identity(files):
    identities = defaultdict(Counter)
    for name, payload in files.items():
        if not name.startswith("Event_Evidence_") or not name.endswith(".json"):
            continue
        for record in json.loads(payload)["raw_evidence"]["events"]:
            fields = {entry["name"].casefold(): entry["value"] for entry in record.get("data", [])}
            text = canonical(record)
            identity = (
                fields.get("computer", "").casefold(),
                record.get("log", ""),
                record.get("provider", ""),
                fields.get("recordid", ""),
                fields.get("utc", record.get("time", "")),
            )
            if not all(identity):
                identity = ("canonical", text)
            identities[identity][text] += 1
    return identities


def event_diff(left, right):
    missing = added = changed = 0
    for key in left.keys() | right.keys():
        old = left.get(key, Counter())
        new = right.get(key, Counter())
        lost = (old - new).total()
        novel = (new - old).total()
        substituted = min(lost, novel)
        changed += substituted
        missing += lost - substituted
        added += novel - substituted
    return {"original": sum(group.total() for group in left.values()),
            "output": sum(group.total() for group in right.values()),
            "missing": missing, "added": added, "changed_payloads": changed}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("replay", type=Path)
    args = parser.parse_args()
    with ZipFile(args.original) as old_zip, ZipFile(args.replay) as new_zip:
        source, _, original_physical, _ = logical_entries(old_zip)
        replay, manifest, physical, aliases = logical_entries(new_zip)
    originals = {"manifest.json": manifest["replay_original_manifest"]}
    # Regenerated views are distinct from preserved evidence. Require exact
    # known paths and compare the bytes, including both original derived views.
    for original, key in (("AI.md", "replay_original_markdown"),
                          ("StorageAnalysis.json", "replay_original_storage")):
        if key in manifest:
            if manifest[key] != "Original_" + original or original not in replay:
                raise ValueError("missing or misdirected regenerated view")
            originals[original] = manifest[key]
    mismatches = [
        name for name, payload in source.items()
        if replay.get(originals.get(name, name)) != payload
    ]
    comparison = event_diff(events_by_identity(source), events_by_identity(replay))
    markdown = replay["AI.md"]
    if physical == 2:
        status = next(line.split("|")[2].strip() for line in markdown.decode().splitlines() if line.startswith("| Export State |"))
    else:
        import tempfile
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "AI.md"
            path.write_bytes(markdown)
            mapping, _, status = parse_report(path)
        # parse_report independently checks the structure, links, payload hashes
        # and source map. The manifest embedded inside AI.md must be this revision.
        manifest_sha = digest(replay["manifest.json"])
        if not any(row["original_sha256"] == manifest_sha for row in mapping["sources"]):
            raise ValueError("AI.md does not reference the archived manifest")
    inventory = next(json.loads(data)["inventory"] for name, data in replay.items()
                     if name.startswith("Storage_") and name.endswith(".json")
                     and isinstance(json.loads(data).get("inventory"), dict))
    disks = inventory["disks"]
    sensor_rows = [len(obj["sensors"]) for name, data in replay.items()
                   if name.startswith("Hardware_Sensors") and name.endswith(".json")
                   and isinstance((obj := json.loads(data)).get("sensors"), list)]
    repairs = sum(name.startswith(("RepairHistory/", "Repair_", "Repair/"))
                  or name == "RepairHistoryIndex.json" for name in source)
    incidents = next(json.loads(data) for name, data in replay.items()
                     if name.startswith("Incidents_") and name.endswith(".json"))
    result = {
        "original_archive_sha256": digest(args.original.read_bytes()),
        "replay_archive_sha256": digest(args.replay.read_bytes()),
        "archive_crc": "PASS",
        "original_physical_files": original_physical,
        "replay_physical_files": physical,
        "aliases": aliases,
        "byte_equal_original_files": len(source) - len(mismatches),
        "missing_or_changed_original_files": len(mismatches),
        "regenerated_metadata": originals,
        "events": comparison,
        "repair_history_paths": repairs,
        "disks": len(disks),
        "toshiba_disks": sum("TOSHIBA" in canonical(disk).upper() for disk in disks),
        "sensor_rows_in_snapshots": sensor_rows,
        "unexpected_shutdowns": incidents["unexpected_shutdowns"],
        "confirmed_bsods": sum(incident["bsod"] == "REGISTERED" for incident in incidents["incidents"]),
        "ai_md_sha256": digest(markdown),
        "ai_md_structure": "PASS",
        "ai_md_integrity": status,
        "ai_md_bytes": len(markdown),
        "original_zip_bytes": args.original.stat().st_size,
        "new_zip_bytes": args.replay.stat().st_size,
    }
    print(json.dumps(result, indent=2))
    return int(bool(mismatches or any(comparison[key] for key in ("missing", "added", "changed_payloads"))))


if __name__ == "__main__":
    raise SystemExit(main())

