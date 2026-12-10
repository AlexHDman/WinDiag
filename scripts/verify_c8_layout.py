"""Compare the WinDiag 1.29 offscreen Repair traces to the compact C8 contract."""
import argparse
import json
from pathlib import Path

GROUPS = {
    "hardware": ("aida64", "lhm", "macrorit"),
    "drives": ("crystaldiskinfo", "victoria", "auslogics_defrag", "auslogics_ssd"),
    "cleanup": ("bleachbit", "cleanmgrplus", "reg_organizer"),
    "windows": ("dismpp", "win11debloat", "windows_repair_toolbox", "optimizer"),
}


def contains(container, box):
    return all(a <= b for a, b in zip(container[:2], box[:2])) and all(
        a >= b for a, b in zip(container[2:], box[2:]))


def verify(path, narrow):
    data = json.loads(path.read_text(encoding="utf-8"))
    n = data["nodes"]
    scale = data["scale"]
    bounds = lambda key: n[key]["client_rect_px"]
    panel = bounds("c8")
    dock = bounds("c6")
    groups = {key: bounds("c8.group." + key) for key in GROUPS}
    for button in ("choose_root", "open_root"):
        assert contains(panel, bounds("c8." + button)), button
    if narrow:
        assert len({r[0] for r in groups.values()}) == 1, groups
        assert groups["windows"][3] > dock[1], "narrow scenario must exercise scrolling"
    else:
        assert groups["hardware"][1] == groups["drives"][1], groups
        assert groups["cleanup"][1] == groups["windows"][1], groups
        assert groups["hardware"][2] < groups["drives"][0], groups
        assert groups["cleanup"][2] < groups["windows"][0], groups
        assert groups["drives"][3] < groups["windows"][1], groups
        assert panel[3] < dock[1], (panel, dock)
    for group, tools in GROUPS.items():
        previous_bottom = groups[group][1]
        for name in tools:
            node = "c8." + name
            row, launch, edit = map(bounds, (node, node + ".launch", node + ".edit"))
            assert row[1] >= previous_bottom, node
            assert contains(groups[group], row), node
            assert contains(panel, row), node
            assert launch[2] == edit[0], (launch, edit)
            assert contains(row, launch) and contains(row, edit), node
            assert edit[2] - edit[0] >= round(32 * scale), edit
            assert edit[3] - edit[1] >= round(32 * scale), edit
            assert n[node + ".launch"]["intent"] == "portable.launch." + name
            assert n[node + ".edit"]["intent"] == "portable.edit." + name
            assert n[node]["text"], node
            previous_bottom = row[3]
    assert len([k for k in n if k.startswith("c8.") and k.endswith(".launch")]) == 14
    return panel, dock, bounds("c6.stop"), bounds("c8.optimizer")


def main(folder):
    for dpi in ("100", "125", "150", "narrow"):
        result = verify(folder / f"measured-129-{dpi}.json", dpi == "narrow")
        print(dpi, "PASS", "C8/C6", result[:2])
    original = verify(folder / "measured-129-narrow.json", True)
    scrolled = json.loads((folder / "measured-129-scroll-narrow.json").read_text(encoding="utf-8"))["nodes"]
    bounds = lambda key: scrolled[key]["client_rect_px"]
    assert bounds("c6") == original[1]
    assert bounds("c6.stop") == original[2]
    assert bounds("c8.optimizer")[1] < original[3][1]
    assert original[0][1] <= bounds("c8.optimizer")[1]
    assert bounds("c8.optimizer")[3] < bounds("c6")[1] - 17
    print("narrow scroll PASS", "Optimizer reached with fixed C6 and Stop")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("traces", type=Path)
    main(parser.parse_args().traces)
