import json
from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

import verify_ai_markdown as verifier


FIRST = "2026-12-01T21:50:00+03:00"
SECOND = "2026-12-01T21:54:00+03:00"


class EngineeringParity(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        root = Path(self.directory.name)
        self.zip = root / "fixture.zip"
        self.md = root / "fixture.AI.md"
        self.old = [
            ("EXPC_01.12.26_21-50.json", {"StartedAt": FIRST, "Rows": [False, 0, None, "", [], 3.5]}),
            ("EXPC_01.12.26_21-54.json", {"StartedAt": SECOND, "Rows": [True, 5]}),
        ]
        with ZipFile(self.zip, "w") as archive:
            for name, value in self.old:
                archive.writestr(name, json.dumps(value))

    def write_report(self, change=None, shift=False):
        lines = ["# Test"]
        refs = []
        descriptors = []
        originals = self.old
        for section in range(31):
            lines.append(f"## {section:02}. Title")
            if section == 29:
                for number, (name, value) in enumerate(originals, 1):
                    original = json.dumps(value).encode()
                    data = dict(value)
                    if number == 1 and change:
                        data["Rows"] = change(value["Rows"])
                    body = json.dumps(data)
                    body_bytes = body.encode()
                    identifier = f"archive:{SECOND if shift and number == 1 else value['StartedAt']}"
                    original_sha = verifier.digest(original)
                    sha256 = verifier.digest(body_bytes)
                    lines.extend([
                        f'<a id="wd-evidence-{number}"></a>',
                        f"<!-- EXPC_WINDIAG_PAYLOAD {number} {len(body_bytes)} {sha256} -->",
                        f"#### {name} · наблюдение {number}",
                        f"SHA256: {original_sha}",
                        "\x60\x60\x60json", body, "\x60\x60\x60",
                    ])
                    descriptors.append({"id": number, "sha256": sha256, "bytes": len(body_bytes),
                                        "language": "json"})
                    refs.append({"id": number, "payload": number, "original_sha256": original_sha,
                                 "bytes": len(original), "operation": identifier, "name": name,
                                 "observation": number, "adapter": "check", "encoding": "UTF-8",
                                 "masked_fields": 0, "status": "FULL", "omitted": 0})
            elif section == 30:
                lines.extend([
                    "Export Integrity: **FULL**.",
                    "Export: **COMPLETE**.",
                    "| Source | Original size | SHA256 | Available | Exported | Status | Reason | Operation | Evidence |",
                    "| --- | ---: | --- | ---: | ---: | --- | --- | --- | --- |",
                ])
                for row in refs:
                    i = row["id"]
                    lines.append(f"| {row['name']} | {row['bytes']} | {row['original_sha256']} | 1 | 1 | FULL | Fixture | {row['operation']} | [§29:{i}](#wd-evidence-{i}) |")
                lines.extend([
                    verifier.MAP.decode(), "\x60\x60\x60json",
                    json.dumps({"schema": "windiag.ai.md/3", "snapshot_id": "fixture-export",
                                "sources": refs, "payloads": descriptors,
                                "operations": [{"id": "archive:" + stamp, "provenance": "ARCHIVE_EXPC_TIMESTAMP"}
                                               for stamp in (FIRST, SECOND)]}),
                    "\x60\x60\x60", verifier.END.decode(),
                ])
        self.md.write_bytes(("\n".join(lines) + "\n").encode())

    def comparison(self):
        mapping, payloads, _ = verifier.parse_report(self.md)
        return verifier.compare_archive(self.zip, mapping, payloads)

    def test_correct_and_value_change_at_same_count(self):
        self.write_report()
        self.assertEqual(self.comparison()["unexplained_sources"], 0)
        self.write_report(change=lambda values: [*values[:-1], 8.5])
        result = self.comparison()
        self.assertEqual(result["unexplained_sources"], 1)
        self.assertEqual(result["matrix"][0]["facts"]["changed"], 1)

    def test_removed_array_member_detected(self):
        self.write_report(change=lambda values: values[:-1])
        result = self.comparison()
        self.assertEqual(result["unexplained_sources"], 1)
        self.assertEqual(result["matrix"][0]["facts"]["missing"], 1)

    def test_valid_map_cannot_move_a_fact_to_another_archive_operation(self):
        self.write_report(shift=True)
        result = self.comparison()
        self.assertEqual(result["unexplained_sources"], 1)
        self.assertEqual(result["matrix"][0]["result"], "WRONG_OPERATION")

    def test_types_and_plaintext_masks(self):
        counts = verifier.compare_values([False, 0, None, "", [], {}], [0, False, "", None, {}, []], set())
        self.assertEqual(counts["changed"], 6)
        self.assertTrue(verifier.permitted_mask("CPU 38 °C; user@example.invalid", "CPU 38 °C; [ID_0001]", set()))
        self.assertFalse(verifier.permitted_mask("CPU 38 °C; user@example.invalid", "CPU 99 °C; [ID_0001]", set()))

    def test_unverified_footer_and_corrupt_legacy_fails(self):
        self.write_report()
        contents = self.md.read_bytes()
        start = contents.index(b'"Rows": [false')
        self.md.write_bytes(contents[:start] + contents[start:].replace(b'false', b'true ', 1))
        with self.assertRaisesRegex(verifier.InvalidReport, "payload SHA256"):
            self.comparison()
        self.md.write_text("## 30. Проверка\nExport Integrity: **FULL**. Источников: 9.\n"
                           "| Source | Original size |\n| --- | ---: |\n"
                           "| First | 15 | hash | 1 | 1 | FULL | Включён · UTF", encoding="utf-8")
        with self.assertRaisesRegex(verifier.InvalidReport, "terminates"):
            verifier.parse_legacy(self.md)


if __name__ == "__main__":
    unittest.main()
