import unittest
from copy import deepcopy
from import_cpu_catalog import (
    BLENDER_BUILD, BLENDER_VERSION, SCENES, SCRIPT_HASHES, aggregate, amd_specs,
    complete_run, estimate, model_key,
)


class CpuImportTest(unittest.TestCase):
    def setUp(self):
        self.model = "intelcorei711700k"
        self.specs = {
            self.model: {"identity_confirmed": True, "specs": {
                "cores": {"value": "8"}, "threads": {"value": "16"},
            }},
        }
        self.rows = [
            {
                "device_info": {
                    "device_type": "CPU", "num_cpu_threads": 16,
                    "compute_devices": [{
                        "type": "CPU",
                        "name": "11th Gen Intel(R) Core(TM) i7-11700K @ 3.60GHz",
                    }],
                },
                "system_info": {"num_cpu_sockets": 1, "system": "Windows", "bitness": "64bit",
                                "machine": "AMD64", "num_cpu_threads": 16, "num_cpu_cores": 8},
                "blender_version": {"version": BLENDER_VERSION, "build_hash": BLENDER_BUILD},
                "benchmark_script": {"checksum": sorted(SCRIPT_HASHES)[0]},
                "scene": {"label": label, "checksum": checksum},
                "stats": {"samples_per_minute": 100, "number_of_samples": 50,
                          "time_for_samples": 30, "time_limit": 30},
            }
            for label, checksum in SCENES.items()
        ]

    def test_exact_complete_run_and_republication(self):
        expected = (self.model, (50, 30), (50, 30), (50, 30))
        self.assertEqual(complete_run(self.rows, self.specs, {}), expected)
        self.assertEqual(complete_run(list(reversed(self.rows)), self.specs, {}), expected)
        self.assertEqual(aggregate([expected, expected])[self.model], {
            "mean": 300, "min": 300, "max": 300, "accepted": 1, "excluded": 0, "duplicates": 1,
            "version": BLENDER_VERSION,
        })

    def test_incompatible_and_partial_runs(self):
        for field, key, value in [
            ("blender_version", "version", "5.1.0"),
            ("blender_version", "build_hash", "custom-build"),
            ("device_info", "device_type", "CUDA"),
            ("device_info", "num_cpu_threads", 8),
            ("system_info", "num_cpu_sockets", 2),
            ("system_info", "system", "Linux"),
            ("system_info", "num_cpu_cores", 6),
            ("scene", "checksum", "other"),
            ("benchmark_script", "checksum", "other"),
            ("stats", "time_limit", 60),
            ("stats", "samples_per_minute", 900),
        ]:
            with self.subTest(field=field, key=key):
                rows = deepcopy(self.rows)
                rows[0][field][key] = value
                self.assertIsNone(complete_run(rows, self.specs, {}))
        self.assertIsNone(complete_run(self.rows[:-1], self.specs, {}))
        self.assertIsNone(complete_run([self.rows[0]] * 3, self.specs, {}))

    def test_normalized_mad_retains_boundary_and_excludes_spike(self):
        assert estimate([80, 90, 100, 100, 110, 140, 160]) == (103.3333, 6, 1)
        assert estimate([100, 100, 100, 100, 140]) == (108, 5, 0)
        assert estimate([80, 100, 124, 300]) == (151, 4, 0)
        runs = [(self.model, (x, 60), (1, 60), (1, 60)) for x in [80, 90, 100, 110, 140, 300]]
        score = aggregate(runs)[self.model]
        self.assertEqual((score["min"], score["max"], score["accepted"], score["excluded"]), (82, 142, 5, 1))

    def test_preserve_exact_sku_suffixes(self):
        self.assertEqual(model_key("Intel(R) Core(TM) i7-11700K @ 3.60GHz"), self.model)
        self.assertNotEqual(self.model, model_key("Intel Core i7-11700KF"))
        self.assertNotEqual(model_key("Intel Core Ultra 7 270K Plus"), model_key("Intel Core Ultra 7 270K"))
        self.assertEqual(model_key("AMD Ryzen 7 9700X 8-Core Processor"), "amdryzen79700x")
        self.assertNotEqual(model_key("AMD Ryzen 7 PRO 8700GE"), model_key("AMD Ryzen 7 8700G"))

    def test_amd_mixed_cores_and_memory_population(self):
        fields = {
            "Processor Architecture": "2x Zen 4 , 4x Zen 4c",
            "Graphics Model": "Discrete Graphics Card Required",
            "System Memory Type": "DDR5",
            "Max Memory Speed": "2x1R | DDR5-5200 | 2x2R | DDR5-5200 | 4x1R | DDR5-3600 | 4x2R | DDR5-3600",
        }
        specs = amd_specs(fields, "manufacturer")
        self.assertEqual(specs["p_cores"]["value"], "2 Zen 4")
        self.assertEqual(specs["e_cores"]["value"], "4 Zen 4c")
        self.assertEqual(specs["graphics"]["status"], "absent")
        self.assertEqual(specs["memory_speed"]["value"], "2×1/2R: 5200 / 4×1/2R: 3600")
        self.assertNotIn("ppt", specs)


if __name__ == "__main__":
    unittest.main()
