import sys, importlib.util
from pathlib import Path
_spec = importlib.util.spec_from_file_location('core', Path(__file__).resolve().parents[1]/'src'/'iam_mfa_coverage_analyzer'/'core.py')
core = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(core); sys.modules['core'] = core
import copy, unittest
from core import analyze, analyze_item, CHECKS
GOOD = {'id': 'alice.admin', 'mfa_enabled': True, 'privileged_no_mfa': False, 'mfa_method': 'webauthn', 'console_without_mfa': False}
BAD = {'id': 'bob.legacy', 'mfa_enabled': False, 'privileged_no_mfa': True, 'mfa_method': 'none', 'console_without_mfa': True}
class T(unittest.TestCase):
    def test_good_is_clean(self):
        r = analyze_item(copy.deepcopy(GOOD)); self.assertEqual(r["grade"], "clean"); self.assertEqual(r["findings"], [])
    def test_bad_triggers_first_check(self):
        ids = [f["check"] for f in analyze_item(copy.deepcopy(BAD))["findings"]]
        self.assertIn("MFA-01", ids)
    def test_bad_is_high_risk(self):
        r = analyze_item(copy.deepcopy(BAD)); self.assertGreaterEqual(r["risk_score"], 40)
    def test_score_capped_at_100(self):
        self.assertLessEqual(analyze_item(copy.deepcopy(BAD))["risk_score"], 100)
    def test_critical_check_present_in_bad(self):
        ids = [f["check"] for f in analyze_item(copy.deepcopy(BAD))["findings"]]
        self.assertIn("MFA-02", ids)
    def test_analyze_counts_and_clean_pct(self):
        r = analyze([copy.deepcopy(GOOD), copy.deepcopy(BAD)])
        self.assertEqual(r["total"], 2); self.assertEqual(r["clean"], 1); self.assertEqual(r["clean_pct"], 50.0)
    def test_sorted_worst_first(self):
        r = analyze([copy.deepcopy(GOOD), copy.deepcopy(BAD)])
        self.assertEqual(r["items"][0]["id"], BAD["id"])
    def test_finding_counts_sum(self):
        r = analyze([copy.deepcopy(BAD)])
        self.assertEqual(sum(r["finding_counts"].values()), r["total_findings"])
        self.assertGreater(r["total_findings"], 0)
    def test_empty_input(self):
        r = analyze([]); self.assertEqual(r["total"], 0); self.assertEqual(r["clean_pct"], 0.0)
    def test_invalid_input_rejected(self):
        with self.assertRaises(ValueError): analyze({"not": "a list"})
        with self.assertRaises(ValueError): analyze_item("not-a-dict")
    def test_checks_have_unique_ids(self):
        ids = [c["id"] for c in CHECKS]; self.assertEqual(len(ids), len(set(ids)))
    def test_unknown_fields_ignored(self):
        item = copy.deepcopy(GOOD); item["extra_field"] = "x"
        self.assertEqual(analyze_item(item)["grade"], "clean")

if __name__ == '__main__': unittest.main()
