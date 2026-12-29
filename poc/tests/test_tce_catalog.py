import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
from tce_catalog import build_systems_catalog, filter_systems


class TceCatalogTests(unittest.TestCase):
    def test_catalog_has_69_synthetic_public_system_entries(self):
        result = filter_systems()
        self.assertEqual(result["summary"]["total"], 69)
        self.assertEqual(result["summary"]["criticas"], 19)
        self.assertEqual(result["summary"]["medias"], 20)
        self.assertEqual(result["summary"]["baixas"], 24)
        self.assertEqual(result["summary"]["exclusoes"], 6)
        self.assertTrue(all(row["live_integration"] == "NOT_CONFIGURED" for row in result["systems"]))

    def test_filtering_is_composable_and_does_not_change_catalog_totals(self):
        result = filter_systems(criticality="MEDIA", security_priority="P0", recalibrated_only=True)
        self.assertGreater(result["summary"]["filtered"], 0)
        self.assertTrue(all(row["business_criticality"] == "MEDIA" for row in result["systems"]))
        self.assertTrue(all("P0" in row["security_priority"] for row in result["systems"]))
        self.assertTrue(all(row["recalibrated"] for row in result["systems"]))
        self.assertEqual(result["summary"]["total"], 69)

    def test_every_catalog_entry_has_unique_id_and_declared_event_contract(self):
        rows = build_systems_catalog()
        ids = [row["system_id"] for row in rows]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(all(row["log_events"] for row in rows))
        self.assertTrue(all(row["poc_status"] in {"SIMULATED_SYNTHETIC", "SPEC_CONTRACT_ONLY"} for row in rows))


if __name__ == "__main__":
    unittest.main()
