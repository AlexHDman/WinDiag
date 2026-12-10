"""Build the one embedded A1 catalog from pinned inputs. No network requests."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
from decimal import Decimal
import hashlib
import json
from math import isclose, isfinite
from pathlib import Path
import re
import statistics
import zipfile

TECH_COMMIT = "de513a9911dd36d3d987600308ad8688426af961"
TECH_TREE = "3afedced9d9f78433f9a4401e2f7eaaa29a00840"
ROSTER_SHA256 = "5a90fad951c556acc8ce4b7b0b571e4fef7a1cb2383db8dedee539c237495c9c"
TECH_ROOT = f"https://github.com/GetTechAPI/TechAPI/tree/{TECH_COMMIT}/data/cpu/"
BLENDER_DATE = "2026-11-19"
BLENDER_ZIP_SHA256 = "3fbe6c0cb481f1adfff70f5286b16488ef131ec4d3509a53294e13ab579fe944"
BLENDER_VERSION = "4.5.0"
BLENDER_BUILD = "8cb6b388974a"
BLENDER_URL = "https://opendata.blender.org/download/"
SCENES = {
    "monster": "8ff812a02f720433de1403dab447be9541eecca71cc919224a7790d017c1b2ce",
    "junkshop": "f5515a21a1337b908212d8d76733530df83014464a24c585ab7b96000da0cdce",
    "classroom": "936f0a528f03eba291c67ea87743a0ebde58938fb87471b262721b89b46b875d",
}
SCRIPT_HASHES = {
    "5a706e14279da13b2bed2dbb9e0a47c2588b9ea4f37cf8f9c7d79c8b7c634c1f",
    "2881a9f160a24ccd4282e43b861bd727e33562a4a230401343b590d10e890272",
}
PATH_PATTERN = re.compile(r"(?:intel|amd)/20(?:2[0-6])/(?:consumer|enterprise)/[^/]+\.json")
MEMORY_TYPE = r"(?:LP)?DDR[345][LX]?|GDDR6"
MEMORY_RATE = rf"\b({MEMORY_TYPE})\s*[-: ]?\s*(\d{{3,5}})\b"
FIELDS = (
    "generation", "socket", "cores", "threads", "p_cores", "e_cores",
    "base_clock", "boost_clock", "l2", "l3", "graphics", "memory_type",
    "memory_speed", "pbp", "mtp", "tdp", "ppt",
)
TECH_FIELDS = {
    "socket": "socket", "cores": "cores", "threads": "threads",
    "p_cores": "p_cores", "e_cores": "e_cores", "base_clock": "base_clock_ghz",
    "boost_clock": "boost_clock_ghz", "l2": "l2_cache_mb", "l3": "l3_cache_mb",
    "graphics": "integrated_graphics", "pbp": "pbp_w", "mtp": "mtp_w",
    "tdp": "tdp_w", "ppt": "ppt_w",
}
TURBO_FIELDS = {
    "intel": ("pbp", "mtp"),
    "amd": ("tdp", "ppt"),
}


def model_key(name):
    # Keep all SKU suffixes. Remove only Windows/benchmark display decorations.
    name = name.split("@", 1)[0].lower().strip()
    for mark in ("(r)", "(tm)", "®", "™"):
        name = name.replace(mark, "")
    name = re.sub(r"^\d{1,2}(?:st|nd|rd|th)\s+gen(?:eration)?\s+", "", name)
    name = name.split(" with radeon", 1)[0].split(" w/ radeon", 1)[0] if name.startswith("amd ") else name
    name = re.sub(r"[0-9]+[ -]core\b(?=\s*(?:processor\b|$))", "", name)
    name = re.sub(r"\b(?:processor|cpu)\b", "", name)
    return re.sub(r"[^a-z0-9]", "", name)


def sha256(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def git_blob_hash(raw):
    return hashlib.sha1(f"blob {len(raw)}\0".encode("ascii") + raw).hexdigest()



def read_json(path):
    return json.loads(path.read_text("utf-8"))


def write_json(path, content):
    path.write_text(json.dumps(content, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8", newline="\n")


def read_roster(path):
    if sha256(path) != ROSTER_SHA256:
        raise ValueError("WinDiag 1.17 roster checksum mismatch")
    rows = dict()
    for raw in csv.reader(path.read_text("utf-8").splitlines(), delimiter="\t"):
        if raw and not raw[0].startswith("#"):
            key = raw[0]
            if key in rows or key != model_key(raw[1]):
                raise ValueError(f"Conflicting original SKU: {key}")
            rows[key] = dict(zip(("key", "name", "vendor", "generation", "socket", "cores",
                                  "threads", "p_cores", "e_cores", "base_clock", "boost_clock",
                                  "l2", "l3", "graphics", "memory", "tdp", "pbp", "mtp", "ppt"),
                                 raw, strict=False))
    return rows


def techapi(args, roster):
    tree = read_json(args.tech_tree)
    if tree["sha"] != TECH_TREE or tree["truncated"]:
        raise ValueError("Incomplete or different TechAPI CPU tree")
    result = {}
    for item in tree["tree"]:
        path = item["path"]
        if item["type"] != "blob" or not PATH_PATTERN.fullmatch(path):
            continue
        raw = (args.tech_cpu / path).read_bytes()
        if len(raw) != item["size"] or git_blob_hash(raw) != item["sha"]:
            raise ValueError(f"TechAPI Git blob mismatch: {path}")
        record = json.loads(raw)
        key = model_key(record["name"])
        if key in roster:
            if key in result:
                raise ValueError(f"Duplicate TechAPI SKU: {key}")
            result[key] = {"url": TECH_ROOT + path, "blob": item["sha"], "record": record}
    return result


def number(value):
    digits = re.search(r"\d+(?:\.\d+)?", value or "")
    return format(Decimal(digits[0]).normalize(), "f") if digits else ""


def megabytes(text):
    match = re.search(r"(\d+(?:\.\d+)?)\s*(KB|MB|KiB|MiB)\b", text or "", flags=re.I)
    if not match:
        return ""
    value = Decimal(match[1])
    if match[2].lower() in {"kb", "kib"}:
        value /= 1024
    return format(value.normalize(), "f")


def status(kind, *, value="", sources=(), note=""):
    cell = {"status": kind}
    if value:
        cell["value"] = value
    if sources:
        cell["sources"] = list(sources)
    if note:
        cell["note"] = note
    return cell


def add(spec, name, value, source, note=""):
    if value:
        spec[name] = status("confirmed", value=value, sources=[source], note=note)


def memory_rates(value):
    # Preserve all officially quoted types, including non-DDR kit memory.
    return [(kind.upper(), rate) for kind, rate in
            dict.fromkeys(re.findall(MEMORY_RATE, value or "", flags=re.I))]


def intel_memory(spec, text, source):
    rates = memory_rates(text)
    types = list(dict.fromkeys(kind for kind, _ in rates))
    if not types:
        if re.search(r"\b\d{3,5}\s*MT/s\b", text, re.I):
            add(spec, "memory_speed", number(text), source)
        return
    add(spec, "memory_type", " / ".join(types), source)
    speed = " / ".join(f"{kind} {rate}" if len(types) > 1 else rate for kind, rate in rates)
    add(spec, "memory_speed", speed, source, "Intel ARK: max by memory type; actual rate can depend on DIMMs/channel.")


def intel_specs(key, fields, source):
    f = lambda name: fields.get(name, "")
    spec = {}
    collection = f("Product Collection")
    architecture = f("Code Name").removeprefix("Products formerly ")
    generation = re.search(r"\b(1[0-4]|4)(?:th Generation|th gen)", collection, re.I)
    series = re.search(r"\bSeries (\d)\b", collection, re.I)
    if generation:
        collection = "Gen " + generation[1]
    elif series:
        collection = "Series " + series[1]
    elif "N-series" in collection:
        collection = "N-series"
    else:
        collection = re.sub(r"^Intel\s+", "", collection)
    add(spec, "generation", " · ".join(dict.fromkeys(filter(None, (collection, architecture)))), source)
    package = f("Sockets Supported")
    add(spec, "socket", package.removeprefix("FC") if package.startswith("FCLGA") else package,
        source, "BGA (soldered)" if "BGA" in package else "")
    for name, label in (("cores", "Total Cores"), ("threads", "Total Threads"),
                        ("p_cores", "# of Performance-cores"), ("e_cores", "# of Efficient-cores")):
        add(spec, name, number(f(label)), source)
    if f("# of Low Power Efficient-cores") and "e_cores" in spec:
        spec["e_cores"]["note"] = f'{f("# of Low Power Efficient-cores")} LP E'
    if not f("# of Performance-cores") and architecture in {"Haswell", "Comet Lake", "Rocket Lake", "Tiger Lake"}:
        for field in ("p_cores", "e_cores"):
            spec[field] = status("not_applicable", note="Homogeneous architecture", sources=[source])
    base = number(f("Processor Base Frequency") or f("Performance-core Base Frequency"))
    if p_base := number(f("Performance-core Base Frequency")):
        if e_base := number(f("Efficient-core Base Frequency")):
            if not f("# of Performance-cores") == "0":
                base = f"P {p_base} / E {e_base}"
    add(spec, "base_clock", base, source)
    turbo = number(f("Max Turbo Frequency") or f("Maximum Turbo Frequency"))
    if not turbo and base and (f("Intel Turbo Boost Technology") == "No" or not f("Maximum Turbo Power")):
        if f("Total Cores") == "2" and (key.startswith(("intelceleron", "intelpentium", "intel300"))):
            add(spec, "boost_clock", base, source, "Fixed CPU clock; ARK does not list a turbo frequency")
            spec["mtp"] = status("not_applicable", note="No turbo mode", sources=[source])
    else:
        add(spec, "boost_clock", turbo, source)
    add(spec, "l2", megabytes(f("Total L2 Cache")), source)
    add(spec, "l3", megabytes(f("Cache")), source)
    graphics = f("GPU Name") or f("Processor Graphics")
    if graphics:
        add(spec, "graphics", graphics, source)
    elif re.search(r"\d+k?f(?:plus)?$", key):
        spec["graphics"] = status("absent", sources=[source, "intel-f-graphics"])
    intel_memory(spec, f("Memory Types"), source)
    pbp = number(f("Processor Base Power"))
    add(spec, "pbp", pbp or number(f("TDP")), source,
        "Intel ARK legacy TDP (base/nominal power)" if not pbp and f("TDP") else "")
    if not pbp and "pbp" in spec:
        spec["pbp"]["sources"].append("intel-nominal-power")
    add(spec, "mtp", number(f("Maximum Turbo Power")), source)
    return spec


def amd_memory(spec, fields, source):
    type_text = fields.get("System Memory Type", "")
    speed_text = fields.get("Max Memory Speed", "")
    generic = fields.get("System Memory Specification", "")
    types = list(dict.fromkeys(t.upper() for t in re.findall(rf"\b{MEMORY_TYPE}\b", type_text, flags=re.I)))
    rates = memory_rates(speed_text or generic)
    add(spec, "memory_type", " / ".join(types or list(dict.fromkeys(k for k, _ in rates))), source)
    configs = re.findall(rf"(\d)\s*[x×]\s*([12])R\s*\|\s*({MEMORY_TYPE})\s*[-: ]?\s*(\d{{3,5}})",
                         speed_text, flags=re.I)
    if configs:
        grouped = {}
        for dimms, rank, kind, rate in configs:
            grouped.setdefault((dimms, kind.upper(), rate), []).append(rank)
        speed = " / ".join(f"{d}×{'/'.join(r)}R: {v}" for (d, _, v), r in grouped.items())
        note = " / ".join(f"{d}×{r}R: {k} {v}" for d, r, k, v in configs)
        add(spec, "memory_speed", speed, source, note)
        return
    if rates:
        add(spec, "memory_speed", " / ".join(f"{k} {r}" if len(types) > 1 else r for k, r in rates), source)
    elif re.search(r"\b\d{3,5}\s*(?:MT/s|MHz)\b", generic, re.I):
        add(spec, "memory_speed", number(generic), source)


def amd_specs(fields, source):
    f = lambda name: fields.get(name, "")
    spec = {}
    architecture = f("Processor Architecture")
    if "x Zen " in architecture:
        architecture = " / ".join(dict.fromkeys(re.findall(r"Zen \d+c?", architecture)))
    generation = " · ".join(dict.fromkeys(filter(None, (f("Series"), architecture or f("Former Codename")))))
    add(spec, "generation", generation, source)
    add(spec, "socket", f("CPU Socket") or f("Package Type"), source)
    for name, label in (("cores", "# of CPU Cores"), ("threads", "# of Threads"),
                        ("base_clock", "Base Clock"), ("boost_clock", "Max. Boost Clock"),
                        ("tdp", "Default TDP")):
        add(spec, name, number(f(label)), source)
    for field in ("l2", "l3"):
        add(spec, field, megabytes(f(field.upper() + " Cache")), source)
    graphics = f("Graphics Model")
    if "discrete graphics" in graphics.lower() or graphics.lower() == "none":
        spec["graphics"] = status("absent", sources=[source])
    else:
        add(spec, "graphics", graphics.replace("™", "").replace("®", ""), source)
    if re.search(r"\bZen [45]c\b", f("Processor Architecture"), re.I):
        # Expose the actual Zen and Zen c core types, without calling either Intel P/E.
        for name, core_type in (("p_cores", r"Zen [45]"), ("e_cores", r"Zen [45]c")):
            declared = re.search(rf"(\d+)\s*[x×]\s*({core_type})\b", f("Processor Architecture"), re.I)
            if declared:
                add(spec, name, f"{declared[1]} {declared[2]}", source)
                continue
            match = next(((k, v) for k, v in fields.items()
                          if "core" in k.lower() and re.search(rf"\b{core_type}\b", k, re.I)), None)
            if match and (count := number(match[1])):
                arch = re.search(core_type, match[0], re.I)[0]
                add(spec, name, f"{count} {arch}", source)
    elif f("Processor Architecture"):
        for field in ("p_cores", "e_cores"):
            spec[field] = status("not_applicable", note="Homogeneous architecture", sources=[source])
    for field in ("Maximum Socket Power", "Socket Power", "PPT Limit"):
        if value := number(f(field)):
            add(spec, "ppt", value, source)
            break
    amd_memory(spec, fields, source)
    return spec


def retained_runs(values):
    kept = values
    if len(values) >= 5:
        center = statistics.median(values)
        mad = statistics.median(abs(v - center) for v in values)
        if mad > 0:
            limit = 3 * 1.482602218505602 * mad
            kept = [v for v in values if abs(v - center) <= limit]
    return kept


def estimate(values):
    kept = retained_runs(values)
    return round(statistics.fmean(kept), 4), len(kept), len(values) - len(kept)


def topology_for(model):
    values = [model["specs"].get(k, {}).get("value", "") for k in ("cores", "threads")]
    return tuple(int(v) if v else None for v in values)


def complete_run(rows, models, aliases):
    if len(rows) != len(SCENES):
        return None
    scenes = {}
    key = None
    for row in rows:
        device = row.get("device_info", {})
        host = row.get("system_info", {})
        blender = row.get("blender_version", {})
        if (
            device.get("device_type") != "CPU"
            or host.get("system") != "Windows"
            or host.get("bitness") != "64bit"
            or host.get("machine", "").casefold() not in {"amd64", "x86_64"}
            or host.get("num_cpu_sockets") != 1
            or blender.get("version") != BLENDER_VERSION
            or blender.get("build_hash") != BLENDER_BUILD
            or row.get("benchmark_script", {}).get("checksum") not in SCRIPT_HASHES
        ):
            return None
        devices = device.get("compute_devices", [])
        if len(devices) != 1 or devices[0].get("type") != "CPU":
            return None
        raw_key = model_key(devices[0].get("name", ""))
        current = aliases.get(raw_key, raw_key)
        if current not in models or (key is not None and current != key):
            return None
        model = models[current]
        if not model["identity_confirmed"]:
            return None
        key = current
        cores, threads = topology_for(model)
        host_threads = host.get("num_cpu_threads")
        if (
            not isinstance(host_threads, int) or host_threads <= 0
            or device.get("num_cpu_threads") != host_threads
            or (threads is not None and threads != host_threads)
            or (cores is not None and cores != host.get("num_cpu_cores"))
        ):
            return None
        scene = row.get("scene", {})
        label = scene.get("label")
        if label not in SCENES or label in scenes or scene.get("checksum") != SCENES[label]:
            return None
        stats = row.get("stats", {})
        value = stats.get("samples_per_minute")
        samples = stats.get("number_of_samples")
        seconds = stats.get("time_for_samples")
        if (
            stats.get("time_limit") != 30
            or not all(type(x) in (int, float) and isfinite(x) and x > 0 for x in (value, samples, seconds))
            or not isclose(value, 60 * samples / seconds, rel_tol=1e-6)
        ):
            return None
        scenes[label] = (samples, seconds)
    fingerprint = (key, *(scenes[label] for label in SCENES))
    return fingerprint


def aggregate(submissions):
    unique = set()
    observations = defaultdict(list)
    duplicates = Counter()
    for fingerprint in submissions:
        key, *scenes = fingerprint
        if fingerprint in unique:
            duplicates[key] += 1
            continue
        unique.add(fingerprint)
        observations[key].append(sum(samples * 60 / seconds for samples, seconds in scenes))
    scores = {}
    for key, scores_ in observations.items():
        kept = retained_runs(scores_)
        scores[key] = {
            "mean": round(statistics.fmean(kept), 4), "min": round(min(kept), 4), "max": round(max(kept), 4),
            "accepted": len(kept), "excluded": len(scores_) - len(kept),
            "duplicates": duplicates[key], "version": BLENDER_VERSION,
        }
    return scores


def benchmark(path, models, aliases, *, date=BLENDER_DATE, expected_sha=BLENDER_ZIP_SHA256):
    if sha256(path) != expected_sha:
        raise ValueError("Blender snapshot checksum mismatch")
    submissions = {}
    duplicate_ids = []
    observed_ids = set()
    conflicts = set()
    with zipfile.ZipFile(path) as snapshot:
        member = snapshot.getinfo(f"opendata-{date}-000000+0000.jsonl")
        if member.file_size > 3_000_000_000:
            raise ValueError("Uncompressed snapshot exceeds limit")
        with snapshot.open(member) as stream:
            for line in stream:
                if b'"CPU"' not in line or b'"4.5.0"' not in line:
                    continue
                item = json.loads(line)
                if item.get("schema_version") != "v4" or not (submission := item.get("id")):
                    continue
                fingerprint = complete_run(item.get("data", []), models, aliases)
                if fingerprint is None:
                    continue
                prior = submissions.setdefault(submission, fingerprint)
                if prior != fingerprint:
                    conflicts.add(submission)
                elif submission in observed_ids:
                    duplicate_ids.append((submission, fingerprint))
                observed_ids.add(submission)
    valid = [f for k, f in submissions.items() if k not in conflicts]
    valid.extend(f for k, f in duplicate_ids if k not in conflicts)
    return aggregate(valid), len(conflicts)


def source_library():
    return {
        "intel-nominal-power": {
            "publisher": "Intel", "url": "https://www.intel.com/content/www/us/en/support/articles/000055611/processors.html",
            "kind": "manufacturer", "scope": "Legacy TDP and Processor Base Power terminology",
        },
        "intel-f-graphics": {
            "publisher": "Intel", "url": "https://www.intel.com/content/www/us/en/support/articles/000058487/processors.html",
            "kind": "manufacturer",
        },
    }


def build_models(roster, intel, amd, extras):
    sources = source_library()
    sources.update(extras["sources"])
    models = {}
    for key, previous in roster.items():
        vendor = previous["vendor"]
        page = (intel if vendor == "intel" else amd).get(key, {})
        facts = page.get("fields") if vendor == "intel" else page.get("facts") if page.get("key") == key else None
        extra = extras["models"].get(key, {})
        src = vendor + "-" + key
        if facts:
            sources[src] = {
                "publisher": "Intel ARK" if vendor == "intel" else "AMD",
                "url": page["url"], "kind": "manufacturer",
                **({"sha256": page["source_sha256"]} if "source_sha256" in page else {}),
            }
            spec = intel_specs(key, facts, src) if vendor == "intel" else amd_specs(facts, src)
        else:
            spec = {}
        spec.update(extra.get("fields", {}))
        if (profile := extra.get("memory_profile")) and "memory_speed" in spec:
            spec["memory_speed"]["sources"].extend(profile["sources"])
            spec["memory_speed"]["note"] = profile["note"]
        url = page["url"] if facts else extra.get("product_url")
        identity = bool(facts or extra.get("identity_confirmed"))
        other_vendor = "amd" if vendor == "intel" else "intel"
        for f in TURBO_FIELDS[other_vendor]:
            spec[f] = status("not_applicable", note="Other vendor's power field")
        for field in FIELDS:
            if field not in spec:
                reason = extra.get("unknown", {}).get(field)
                if not reason and not identity:
                    reason = extra.get("identity_note", "Точный SKU не подтверждён официальной карточкой или двумя независимыми источниками.")
                if not reason and field in ("mtp", "ppt"):
                    reason = "Для точного SKU штатный лимит в этой метрике не подтверждён. Значение TDP и измеренный расход его не заменяют."
                spec[field] = status("unknown", note=reason or "Поле не подтверждено карточкой SKU или двумя независимыми источниками.")
        models[key] = {
            "key": key, "name": previous["name"].replace(" ( )", ""), "vendor": vendor,
            "identity_confirmed": identity, "specs": {field: spec[field] for field in FIELDS},
            **({"product_url": url} if url else {}),
        }
        for field in models[key]["specs"].values():
            if any(s not in sources for s in field.get("sources", [])):
                raise ValueError(f"Unregistered source for {key}")
            if field["status"] in ("confirmed", "absent") and not field.get("sources"):
                raise ValueError(f"Missing source for {key}")
            if field["status"] == "confirmed" and not field.get("value"):
                raise ValueError(f"Empty confirmed value for {key}")
    return models, sources


def tech_disagreements(model, record):
    diff = {}
    for field, raw_key in TECH_FIELDS.items():
        tech = record.get(raw_key)
        primary = model["specs"][field]
        if tech in ("", None):
            continue
        if field == "graphics" and primary["status"] == "absent":
            if str(tech).strip().casefold() not in {"none", "no", "n/a", "no igpu", "no integrated graphics"}:
                diff[field] = {"techapi": tech, "catalog": "absent", "sources": primary["sources"]}
            continue
        if primary["status"] != "confirmed":
            continue
        current = primary["value"]
        if field == "socket":
            equal = re.sub(r"^(?:FC|Socket )", "", str(tech), flags=re.I) == re.sub(r"^FC", "", current)
        elif field == "graphics":
            canonical_gpu = lambda s: re.sub(r"[^a-z0-9]", "", re.sub(r"\bGraphics\b", "", s, flags=re.I).lower())
            equal = canonical_gpu(current) == canonical_gpu(str(tech))
        else:
            equal = number(str(tech)) == number(current)
        if not equal:
            diff[field] = {"techapi": tech, "catalog": current, "sources": primary["sources"]}
    raw_memory = record.get("memory_support")
    rates = memory_rates(raw_memory)
    spec = model["specs"]["memory_speed"]
    if rates and spec["status"] == "confirmed":
        speed_numbers = set(re.findall(r"\b\d{3,5}\b", spec["value"]))
        if any(rate not in speed_numbers for _, rate in rates):
            diff["memory_speed"] = {"techapi": raw_memory, "catalog": spec["value"],
                                    "sources": spec["sources"]}
    return diff


def coverage(roster, models, tech, conflicts, extras):
    counts = Counter()
    matrix = {field: Counter() for field in FIELDS}
    gaps = {}
    crosscheck = {}
    for key, model in models.items():
        old = roster[key]
        old_types = memory_rates(old["memory"])
        for name, spec in model["specs"].items():
            state = spec["status"]
            counts[state] += 1
            matrix[name][state] += 1
            earlier = old.get(name) or (old_types if name in {"memory_type", "memory_speed"} else None)
            if name == "pbp" and model["vendor"] == "intel" and not earlier:
                # Legacy WinDiag showed Intel's nominal TDP in its separate TDP row.
                earlier = old.get("tdp")
            if state != "not_applicable" and earlier:
                counts["previous_filled"] += 1
                matrix[name]["previous_filled"] += 1
            if state == "unknown":
                gaps.setdefault(model["name"], {})[name] = spec["note"]
        tech_model = tech.get(key, {})
        score = model.get("blender")
        crosscheck[model["name"]] = {
            "identity_confirmed": model["identity_confirmed"], "techapi": tech_model.get("url"),
            "techapi_blob": tech_model.get("blob"),
            "techapi_differences": tech_disagreements(model, tech_model.get("record", {})),
            "other_disagreements": extras["models"].get(key, {}).get("disagreements", {}),
            "blender": score,
        }
    scores = [m["blender"] for m in models.values() if m.get("blender")]
    return {
        "models": len(models), "identity_confirmed": sum(m["identity_confirmed"] for m in models.values()),
        "by_vendor": dict(Counter(m["vendor"] for m in models.values())),
        "field_coverage": dict(counts), "field_matrix": matrix,
        "scored": len(scores), "few_measurements": sum(s["accepted"] < 5 for s in scores),
        "accepted_runs": sum(s["accepted"] for s in scores),
        "excluded_outliers": sum(s["excluded"] for s in scores),
        "duplicate_runs": sum(s["duplicates"] for s in scores), "conflicting_submission_ids": conflicts,
        "gaps": gaps, "verification": crosscheck,
        "no_comparable_blender": [m["name"] for m in models.values() if not m.get("blender")],
    }


def run(args):
    roster = read_roster(args.roster)
    tech = techapi(args, roster)
    intel = read_json(args.intel)
    amd = read_json(args.amd)
    extras = read_json(args.extras)
    models, sources = build_models(roster, intel, amd, extras)
    aliases = extras.get("aliases", {})
    if any(source in models or sku not in models for source, sku in aliases.items()):
        raise ValueError("Invalid exact model alias")
    scores, conflicts = benchmark(args.blender_zip, models, aliases)
    for key, model in models.items():
        if key in scores:
            model["blender"] = scores[key]
    write_json(args.output, {
        "schema": 2,
        "attribution": {
            "catalog": "CC BY-SA 4.0", "roster": "Data from TechAPI", "techapi": TECH_ROOT,
            "blender": "Blender Open Data (CC0)",
        },
        "benchmark": {
            "source": BLENDER_URL, "snapshot": BLENDER_DATE, "sha256": BLENDER_ZIP_SHA256,
            "version": BLENDER_VERSION, "build": BLENDER_BUILD, "scenes": SCENES,
            "runner_sha256": sorted(SCRIPT_HASHES), "unit": "samples/minute",
            "cohort": "Windows x64, CPU, one socket, all logical threads, 30 s per scene",
            "aggregation": "Arithmetic mean after 3 * 1.482602218505602 * MAD, min 5 runs; retain all if MAD is zero",
        },
        "aliases": aliases,
        "sources": dict(sorted(sources.items())),
        "models": list(models.values()),
    })
    report = coverage(roster, models, tech, conflicts, extras)
    write_json(args.audit, report)
    print(f'{len(models)} CPUs, {report["identity_confirmed"]} confirmed SKUs, {len(scores)} scored; coverage {report["field_coverage"]}')


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("roster", "tech-tree", "tech-cpu", "blender-zip", "intel", "amd",
                "extras", "output", "audit"):
        parser.add_argument("--" + arg, type=Path, required=True)
    run(parser.parse_args())
