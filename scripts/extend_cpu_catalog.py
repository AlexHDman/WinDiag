"""Build the 1.29 embedded catalog offline from the verified 1.28 data and public vendor snapshots."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import date
from decimal import Decimal
import html
import json
from pathlib import Path
import re
from urllib.parse import urlsplit
import xml.etree.ElementTree as ET
from zipfile import ZipFile

import import_cpu_catalog as common

CUTOFF = date(2026, 12, 1)
START = date(2016, 7, 1)
INPUTS = {
    "intel-mobile.xlsx": "c720cde7155032f0b6d55a992c79d595ef770784e0d93a7ebb0811a147b741d2",
    "intel-desktop.xlsx": "a0ac9741766e453f7a90251a095dac35b506fe8fc3a92a5669b111d64d9720c9",
    "amd-products.html": "50c7472f6d9a9f201c45d048e4e143a536a9dc7ffb7be0396758da1b037ed289",
    "techapi.zip": "8663b9d81a339e0962a2af405053986469d892531f942a279955c23e50c7e6d7",
    "blender.zip": "b05e884ee3e479852598a9f730f3f74a95bb0c4be269e0c82c854517400e8383",
}
BASELINE_SHA = "1de8abee98447291051fc71fbd8476ae061a4f57f2f3c764d32a0401ab4ba91f"
AMD_TABLE = "https://www.amd.com/en/products/specifications/processors.html"
INTEL_TABLES = {
    "mobile": "https://www.intel.com/content/www/us/en/support/articles/000028083/processors.html",
    "desktop": "https://www.intel.com/content/www/us/en/support/articles/000005505/processors.html",
}
NOT_AVAILABLE = {"", "n/a", "-", "—", "none", "not applicable"}
POWER_NOTE = "Для этого SKU источник не указывает мощность в данной метрике."
FIELD_NOTE = "Паспортное значение для точного SKU в полученных официальных данных не найдено."


def clean(text):
    return " ".join(re.sub(r"[\u200b®™]", "", text).split())


def decimal_value(value):
    return format(Decimal(str(value)).quantize(Decimal("0.0001")).normalize(), "f")


def valid_url(url, hosts):
    parts = urlsplit(url)
    return parts.scheme == "https" and parts.netloc.lower() in hosts


def xlsx_rows(path):
    with ZipFile(path) as workbook:
        read = lambda part: ET.fromstring(workbook.read("xl/" + part))
        strings = ["".join(x.itertext()) for x in read("sharedStrings.xml")]
        sheet = read("worksheets/sheet1.xml")
        rels = read("worksheets/_rels/sheet1.xml.rels")
        links = {x.get("Id"): x.get("Target") for x in rels if x.get("Type", "").endswith("/hyperlink")}
        urls = {x.get("ref"): links.get(x.get("{http://schemas.openxmlformats.org/officeDocument/2006/relationships}id"))
                for x in sheet.findall(".//{*}hyperlink")}
        for row in sheet.findall(".//{*}row"):
            n = row.get("r")
            values = {}
            for cell in row:
                value = cell.find("{*}v")
                if value is None or value.text is None:
                    continue
                values[cell.get("r").removesuffix(n)] = strings[int(value.text)] if cell.get("t") == "s" else value.text
            if n == "6" and (values.get("A"), values.get("E")) != ("Processor Number", "Year Launched"):
                raise ValueError("Intel workbook columns changed")
            if re.fullmatch(r"20\d\d", values.get("E", "")):
                yield values, urls.get("A" + n) or ""


def intel_row(row, url, form):
    sku, brand = clean(row["A"]), clean(row["B"])
    generation, tier = clean(row.get("C", "")), clean(row.get("D", ""))
    if sku.startswith("i") or brand == "Intel Processor" or tier in NOT_AVAILABLE | {"N/A"}:
        name = f"{brand} {sku}"
    else:
        name = f"{brand} {tier} {sku}"
    source = "intel-workbook-" + form
    mobile = form == "mobile"
    spec = {}
    for field, value in {
        "generation": "Gen " + common.number(generation) if re.fullmatch(r"\d+(?:st|nd|rd|th)", generation) else generation,
        "cores": common.number(row.get("F", "")),
        "threads": common.number(row.get("J" if mobile else "I", "")),
        "boost_clock": common.number(row.get("K" if mobile else "J", "")),
        "pbp": common.number(row.get("M" if mobile else "O", "")),
    }.items():
        if value.lower() not in NOT_AVAILABLE:
            common.add(spec, field, decimal_value(value) if re.fullmatch(r"\d+(?:\.\d+)?", value) else value, source)
    if not mobile:
        package = row.get("S", "")
        if re.fullmatch(r"(?:FC)?(?:LGA|BGA)\d+", package):
            common.add(spec, "socket", package.removeprefix("FC") if package.startswith("FCLGA") else package, source)
        base, p_base, e_base = (common.number(row.get(k, "")) for k in ("M", "K", "L"))
        if p_base and e_base:
            base = f"P {p_base} / E {e_base}"
        common.add(spec, "base_clock", base or p_base, source)
    p, e = (common.number(row.get(k, "")) for k in ("G", "H"))
    low = common.number(row.get("I", "")) if mobile else ""
    if p or e or low:
        common.add(spec, "p_cores", p, source)
        common.add(spec, "e_cores", f"{e or '0'} + {low} LP" if low and low != "0" else e, source)
    elif re.fullmatch(r"(?:[5-9]|10|11)th", generation) and not sku.startswith(("i3-L", "i5-L")):
        for field in ("p_cores", "e_cores"):
            spec[field] = common.status("not_applicable", sources=[source], note="Однородные ядра.")
    cache = row.get("L" if mobile else "N", "")
    if re.match(r"i[3579]-\d", sku) or "Core Ultra" in brand:
        # Intel Core Smart Cache is the shared last-level cache. Leave cache
        # type unknown for entries whose processor family has a different cache.
        common.add(spec, "l3", common.megabytes(cache) if mobile else common.number(cache), source)
    graphics = clean(row.get("Q" if mobile else "T", ""))
    if graphics.lower() == "no" or (graphics.lower() in NOT_AVAILABLE and re.search(r"\dK?F(?: Plus)?$", sku)):
        spec["graphics"] = common.status("absent", sources=[source])
    elif graphics.lower() not in NOT_AVAILABLE:
        common.add(spec, "graphics", graphics, source)
    memory = row.get("P" if mobile else "Q", "")
    memory = re.sub(r"\b(DDR\dL?)([- ]\d{3,5})/(\d{3,5})\b", r"\1\2 / \1-\3", memory)
    common.intel_memory(spec, memory, source)
    return {
        "key": common.model_key(name), "name": name, "vendor": "intel", "form": form,
        "form_sources": [source], "identity_confirmed": True, "specs": spec,
        **({"product_url": url} if valid_url(url, {"www.intel.com", "ark.intel.com"}) else {}),
    }


def intel_ark_row(entry, sources, form="mobile"):
    name, url, f = entry["name"], entry["url"], dict(entry["fields"])
    launch = amd_date(f["Launch Date"])
    key = common.model_key(name)
    if (f.get("Vertical Segment") != form.title() or not launch or not START <= launch <= CUTOFF
            or not key.endswith(common.model_key(f["Processor Number"]))
            or not valid_url(url, {"www.intel.com"})):
        raise ValueError(f"Intel ARK identity mismatch: {key}")
    source = "intel-ark-" + key
    sources[source] = {"publisher": "Intel ARK", "kind": "manufacturer", "url": url}
    cache = f.get("Cache", "")
    if re.search(r"\bL2 Cache\b", cache, re.I):
        f["Total L2 Cache"] = cache
        f.pop("Cache")
    elif "Smart Cache" not in cache or re.search(r"\b(?:Celeron|Pentium Silver) N", name):
        # A generic cache total is not always an L3 size.
        f.pop("Cache", None)
    spec = common.intel_specs(key, f, source)
    if memory := f.get("Memory Types"):
        types = list(dict.fromkeys(k.upper() for k in re.findall(rf"\b{common.MEMORY_TYPE}\b", memory, re.I)))
        if "memory_type" not in spec:
            common.add(spec, "memory_type", " / ".join(types), source)
        if ("memory_speed" not in spec and len(types) > 1
                and re.search(r"/.*\b(?:up\s*to|at)\b", memory, re.I)
                and len(rates := re.findall(r"\b\d{3,5}\b", memory)) == 1):
            common.add(spec, "memory_speed", " / ".join(f"{kind} {rates[0]}" for kind in types), source)
    if not f.get("Max Turbo Frequency") and f.get("Burst Frequency"):
        common.add(spec, "boost_clock", common.number(f["Burst Frequency"]), source, "Intel Burst Frequency")
    return {
        "name": name, "key": key, "vendor": "intel", "form": form, "form_sources": [source],
        "product_url": url, "identity_confirmed": True, "specs": spec,
    }


def amd_date(text):
    if not text:
        return None
    text = text.strip()
    if m := re.fullmatch(r"Q([1-4])\s*'?(\d{2}|\d{4})", text, re.I):
        year = int(m[2])
        return date(year if year > 100 else 2000 + year, 3 * int(m[1]) - 2, 1)
    if m := re.fullmatch(r"([1-4])Q(\d{2}|\d{4})", text, re.I):
        return amd_date("Q" + m[1] + m[2])
    if m := re.fullmatch(r"(\d{1,2})/(\d{1,2})/(\d{2}|\d{4})", text):
        year = int(m[3])
        return date(year if year > 100 else 2000 + year, int(m[1]), int(m[2]))
    return None


def amd_rows(path):
    source = path.read_text("utf-8")
    table = re.search(r'data-table-type="table-compare"[^>]*\bdata-json="([^"]+)"', source)
    if table is None:
        raise ValueError("AMD processor table not found")
    for item in json.loads(html.unescape(table[1]))["items"]:
        facts = {k: v.get("value") for k, v in item["elements"].items()}
        yield facts, item["productPages"].get("en", "")


def amd_row(facts, url, form):
    source = "amd-processors"
    name = re.sub(r"^(?:AMD )?\d+(?:st|nd|rd|th)\s+Gen\s+", "", clean(facts["name"]))
    if not name.startswith("AMD "):
        name = "AMD " + name
    name = name.removesuffix(" APU")
    f = lambda key: facts.get(key) or ""
    join = lambda key: " / ".join(map(str, f(key))) if isinstance(f(key), list) else str(f(key))
    spec = {}
    for field, value in {
        "generation": " · ".join(filter(None, (join("series"), join("formerCodename")))),
        "socket": join("cpuSocket"),
        "cores": common.number(f("numOfCpuCores")),
        "threads": common.number(f("numOfThreads")),
        "base_clock": decimal_value(Decimal(f("baseClock")) / 1000) if f("baseClock") else "",
        "boost_clock": decimal_value(Decimal(f("maxBoostClock")) / 1000) if f("maxBoostClock") else "",
        "l2": decimal_value(Decimal(f("l2Cache")) / 1024) if f("l2Cache") else "",
        "l3": common.number(f("l3Cache")),
        "tdp": common.number(f("defaultTdp")),
        "memory_type": join("systemMemoryType"),
        "memory_speed": " / ".join(decimal_value(v) for v in (f("systemMemorySpecification") or [])),
    }.items():
        common.add(spec, field, value, source)
    gpu = clean(f("graphicsModel"))
    if re.search(r"discrete graphics|^no$|^none$", gpu, re.I):
        spec["graphics"] = common.status("absent", sources=[source])
    else:
        common.add(spec, "graphics", gpu, source)
    # The broad product table omits several Zen/Zen c breakdowns. Never
    # establish an all-Zen or all-Zen-c topology from missing values.
    return {
        "key": common.model_key(name), "name": name, "vendor": "amd", "form": form,
        "form_sources": [source], "identity_confirmed": True, "specs": spec,
        **({"product_url": url} if valid_url(url, {"www.amd.com"}) else {}),
    }


def tech_records(path):
    records = defaultdict(list)
    prefix = f"TechAPI-{common.TECH_COMMIT}/data/cpu/"
    with ZipFile(path) as snapshot:
        for filename in snapshot.namelist():
            if not filename.startswith(prefix):
                continue
            relative = filename.removeprefix(prefix)
            if not re.fullmatch(r"(intel|amd)/(201[6-9]|202[0-6])/(consumer|enterprise)/[^/]+\.json", relative):
                continue
            raw = snapshot.read(filename)
            record = json.loads(raw)
            key = common.model_key(record["name"])
            records[key].append((relative, common.git_blob_hash(raw), record))
    return records


def crosscheck(model, records):
    checks = []
    for path, blob, data in records:
        fields = {key: data.get(key) for key in (*common.TECH_FIELDS.values(), "memory_support")}
        if model["vendor"] == "intel":
            fields["pbp_w"] = fields.get("pbp_w") or fields.pop("tdp_w", None)
        check = common.tech_disagreements(model, fields)
        checks.append({"source": common.TECH_ROOT + path, "git_blob": blob, "differences": check})
    return checks


def control_sources(models, sources):
    intel = models["intelcorei51235u"]
    amd = models["amdryzen57530u"]
    sources.update({
        "ark-i5-1235u": {"publisher": "Intel ARK", "kind": "manufacturer", "url":
            "https://www.intel.com/content/www/us/en/products/sku/226261/intel-core-i51235u-processor-12m-cache-up-to-4-40-ghz/specifications.html"},
        "amd-7530u-card": {"publisher": "AMD", "kind": "manufacturer", "url": amd["product_url"]},
        "psref-i5-1235u": {"publisher": "Lenovo PSREF", "kind": "system OEM", "url":
            "https://psref.lenovo.com/Detail/1911?M=82RK00UCMH"},
        "psref-7530u": {"publisher": "Lenovo PSREF", "kind": "system OEM", "url":
            "https://psref.lenovo.com/Detail/Lenovo/Lenovo_V15_G4_ABP?M=82YY0001TA"},
    })
    intel["product_url"] = sources["ark-i5-1235u"]["url"]
    for field, value in {"generation": "Gen 12 · Alder Lake", "socket": "FCBGA1744", "mtp": "55"}.items():
        common.add(intel["specs"], field, value, "ark-i5-1235u")
    common.add(intel["specs"], "base_clock", "P 1.3 / E 0.9", "psref-i5-1235u")
    for field in ("cores", "threads", "p_cores", "e_cores", "boost_clock", "l3"):
        intel["specs"][field]["sources"].extend(("ark-i5-1235u", "psref-i5-1235u"))
    for field, value in {
        "generation": "Ryzen 7000 Series · Zen 3",
        "memory_type": "DDR4 / LPDDR4X",
        "memory_speed": "DDR4 3200 / LPDDR4X 4267",
    }.items():
        common.add(amd["specs"], field, value, "amd-7530u-card")
    for field in ("cores", "threads", "base_clock", "boost_clock", "l2", "l3"):
        amd["specs"][field]["sources"].extend(("amd-7530u-card", "psref-7530u"))
    for field in ("p_cores", "e_cores"):
        amd["specs"][field] = common.status("not_applicable", sources=["amd-7530u-card"],
                                           note="Однородные ядра Zen 3.")


def compile_catalog(baseline, directory):
    if common.sha256(baseline) != BASELINE_SHA:
        raise ValueError("Expected the 240-model catalog from the verified WinDiag 1.28 build")
    for filename, digest in INPUTS.items():
        if common.sha256(directory / filename) != digest:
            raise ValueError(f"Input hash mismatch: {filename}")
    root = common.read_json(baseline)
    sources = root["sources"]
    for form, url in INTEL_TABLES.items():
        sources[f"intel-workbook-{form}"] = {"publisher": "Intel", "url": url, "kind": "manufacturer",
                                             "sha256": INPUTS[f"intel-{form}.xlsx"]}
    sources["amd-processors"] = {"publisher": "AMD", "url": AMD_TABLE, "kind": "manufacturer",
                                  "sha256": INPUTS["amd-products.html"]}
    roster = defaultdict(set)
    overlaps = {}
    dated_unknown = set()
    duplicate_rows = []
    group_conflicts = {}
    models = {m["key"]: m for m in root["models"]}
    for model in models.values():
        model.pop("blender", None)
        model["form"] = "unknown" if not model["identity_confirmed"] else "desktop"
        if model["form"] == "desktop":
            source = next((source for source in model["specs"]["socket"].get("sources", [])
                           if source in sources and sources[source]["kind"] == "manufacturer"), None)
            if source:
                model["form_sources"] = [source]
    imported = {}

    def accept(model, group):
        key = model["key"]
        roster[group].add(key)
        if key in imported:
            previous = imported[key]
            duplicate_rows.append((key, group))
            if {previous["form"], model["form"]} == {"mobile", "desktop"}:
                previous["form"] = "both"
            previous["form_sources"] = sorted(set(previous["form_sources"] + model["form_sources"]))
            for field in common.FIELDS:
                first, second = previous["specs"].get(field), model["specs"].get(field)
                if first and second and (first.get("value"), first["status"]) != (second.get("value"), second["status"]):
                    group_conflicts.setdefault(key, set()).add(field)
                elif second and not first:
                    previous["specs"][field] = second
        else:
            imported[key] = model

    for form in INTEL_TABLES:
        for row, url in xlsx_rows(directory / f"intel-{form}.xlsx"):
            year = int(row["E"])
            generation = clean(row.get("C", ""))
            numbered_core_x = (
                2017 <= year <= 2019
                and re.fullmatch(r"i[579]-[789]\d{3}X(?:E)?", clean(row.get("A", "")))
            )
            if form == "desktop" and generation not in {"7th", "8th", "9th"} and not numbered_core_x:
                # The full table can verify form for already shipped models.
                entry = intel_row(row, url, form)
                if entry["key"] in models:
                    models[entry["key"]]["form_sources"] = entry["form_sources"]
                continue
            if not START.year <= year <= CUTOFF.year:
                continue
            if form == "mobile" and year == 2016 and generation == "6th":
                # Pre-Kaby-Lake lineup. Record quarter-unknown candidates for the audit.
                dated_unknown.add(intel_row(row, url, form)["name"])
                continue
            accept(intel_row(row, url, form), "intel_" + form)


    ark_inputs = sorted(directory.glob("intel-ark-mobile-*.json"))
    if not ark_inputs:
        raise ValueError("Intel ARK supplement missing")
    for input_path in ark_inputs:
        for entry in common.read_json(input_path):
            accept(intel_ark_row(entry, sources), "intel_ark_mobile")
    desktop_supplement = Path(__file__).with_name("intel-ark-desktop.json")
    for entry in common.read_json(desktop_supplement):
        accept(intel_ark_row(entry, sources, form="desktop"), "intel_ark_desktop")

    for facts, url in amd_rows(directory / "amd-products.html"):
        tags = set(facts.get("formFactor") or [])
        launch = amd_date(facts.get("launchDate"))
        series = " ".join(facts.get("series") or [])
        mobile = bool(tags & {"Laptops", "Mobile Workstations"})
        desktop = bool(tags & {"Desktops", "1L Desktops", "Boxed Processor"})
        if not (mobile or desktop) or (launch and not START <= launch <= CUTOFF):
            continue
        if launch is None and not re.search(r"\b(Ryzen|Athlon (?:[23]000|Gold|Silver)|7th Gen)\b", facts["name"] + " " + series, re.I):
            dated_unknown.add(clean(facts["name"]))
            continue
        form = "both" if mobile and desktop else "mobile" if mobile else "desktop"
        model = amd_row(facts, url, form)
        if launch is None:
            dated_unknown.add(model["name"])
        accept(model, "amd_" + form)

    for key, model in imported.items():
        if key in group_conflicts:
            for field in group_conflicts[key]:
                model["specs"][field] = common.status("unknown", note="Строки производителя с этим названием расходятся.")
        if key in models:
            old = models[key]
            conflicts = {field: (old["specs"][field], spec) for field, spec in model["specs"].items()
                         if old["specs"][field]["status"] == "confirmed" and spec["status"] == "confirmed"
                         and old["specs"][field]["value"] != spec["value"]}
            if conflicts:
                overlaps[key] = conflicts
            supplement = {field: spec for field, spec in model["specs"].items()
                          if old["specs"][field]["status"] == "unknown"}
            old["specs"].update(supplement)
            old["form"], old["form_sources"] = model["form"], model["form_sources"]
        else:
            models[key] = model

    control_sources(models, sources)
    for model in models.values():
        other = "amd" if model["vendor"] == "intel" else "intel"
        for field in common.TURBO_FIELDS[other]:
            model["specs"].setdefault(field, common.status("not_applicable", note="Другая метрика производителя."))
        for field in common.FIELDS:
            note = POWER_NOTE if field in {"mtp", "ppt"} else FIELD_NOTE
            model["specs"].setdefault(field, common.status("unknown", note=note))
    print(f"Public rosters reconciled against {len(models)} exact catalog keys", flush=True)

    aliases = root["aliases"]
    for key in list(aliases):
        if key in models:
            del aliases[key]
    scores, conflicts = common.benchmark(directory / "blender.zip", models, aliases,
                                          date=CUTOFF.isoformat(), expected_sha=INPUTS["blender.zip"])
    for key, score in scores.items():
        models[key]["blender"] = score
    tech = tech_records(directory / "techapi.zip")
    field_counts = Counter(spec["status"] for model in models.values() for spec in model["specs"].values())
    audit = {
        "catalog_cutoff": CUTOFF.isoformat(), "period_start": START.isoformat(),
        "models": len(models), "input_sha256": {
            **INPUTS, **{path.name: common.sha256(path) for path in [*ark_inputs, desktop_supplement]},
        },
        "by_vendor_form": {vendor: dict(Counter(m["form"] for m in models.values() if m["vendor"] == vendor))
                           for vendor in ("intel", "amd")},
        "vendor_rosters": {group: sorted(keys) for group, keys in roster.items()},
        "missing_from_import": {group: sorted(keys - models.keys()) for group, keys in roster.items()},
        "outside_public_rosters": {
            key: [row[2]["name"] for row in rows if row[2].get("segment") == "laptop"]
            for key, rows in sorted(tech.items()) if key not in models
            and any(row[2].get("segment") == "laptop" for row in rows)
        },
        "undated_or_quarter_unknown": sorted(dated_unknown),
        "duplicate_vendor_rows": duplicate_rows,
        "conflicting_vendor_rows": {key: sorted(fields) for key, fields in group_conflicts.items()},
        "differences_from_previous_primary_sources": overlaps,
        "techapi_exact_sku_crosscheck": {key: crosscheck(model, tech[key])
                                       for key, model in models.items() if key in tech},
        "field_coverage": field_counts,
        "field_gaps": {key: {field: spec.get("note") for field, spec in model["specs"].items()
                             if spec["status"] == "unknown"}
                       for key, model in models.items()
                       if any(spec["status"] == "unknown" for spec in model["specs"].values())},
        "scored": len(scores), "few_measurements": sum(s["accepted"] < 5 for s in scores.values()),
        "conflicting_submission_ids": conflicts,
    }
    root.update(schema=3, models=sorted(models.values(), key=lambda m: m["key"]))
    root["benchmark"].update(snapshot=CUTOFF.isoformat(), sha256=INPUTS["blender.zip"])
    return root, audit


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("baseline", "inputs", "output", "audit"):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args()
    catalog, audit = compile_catalog(args.baseline, args.inputs)
    common.write_json(args.output, catalog)
    common.write_json(args.audit, audit)
    print(audit["by_vendor_form"], audit["field_coverage"], "scored:", audit["scored"])
