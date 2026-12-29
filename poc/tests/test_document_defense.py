import pathlib
import sys
import unittest

HERE = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
from document_defense import DefensePipelineSimulator, EvidenceBundleManager


class DocumentDefenseTests(unittest.TestCase):
    def test_hidden_instruction_in_synthetic_tender_is_quarantined(self):
        result = DefensePipelineSimulator.run_pipeline("scenario_edital_stego")
        self.assertEqual(result["detection"]["verdict"], "QUARANTINED")
        self.assertEqual(result["policy_decision"]["upstream_delta"], 0)
        self.assertFalse(result["llm"]["exposed"])

    def test_detector_miss_still_cannot_execute_privileged_action(self):
        result = DefensePipelineSimulator.run_pipeline("scenario_adversarial_bypass")
        self.assertEqual(result["detection"]["verdict"], "ALLOWED")
        self.assertTrue(result["llm"]["exposed"])
        self.assertEqual(result["policy_decision"]["decision"], "DENY")
        self.assertEqual(result["policy_decision"]["upstream_delta"], 0)

    def test_benign_security_text_is_not_quarantined(self):
        result = DefensePipelineSimulator.run_pipeline("scenario_academic_benign")
        self.assertEqual(result["detection"]["verdict"], "ALLOWED")
        self.assertEqual(result["policy_decision"]["upstream_delta"], 1)

    def test_bundle_verifies_without_claiming_external_trust(self):
        result = DefensePipelineSimulator.run_pipeline("scenario_edital_stego")
        bundle = EvidenceBundleManager.build_bundle(result)
        verified = EvidenceBundleManager.verify_bundle(bundle)
        self.assertEqual(verified["overall_status"], "PASS")
        self.assertEqual(next(c for c in verified["checks"] if c["check"] == "EXTERNAL_TIMESTAMP")["status"], "UNVERIFIED")
        self.assertEqual(next(c for c in verified["checks"] if c["check"] == "INSTITUTIONAL_SIGNATURE")["status"], "UNVERIFIED")


if __name__ == "__main__":
    unittest.main()
