"""CLI for IAM MFA Coverage Analyzer."""
import argparse, json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
try:
    from iam_mfa_coverage_analyzer.core import analyze
except ImportError:  # direct file execution
    from core import analyze

DEMO = json.loads('[{"id": "alice.admin", "mfa_enabled": true, "privileged_no_mfa": false, "mfa_method": "webauthn", "console_without_mfa": false}, {"id": "bob.legacy", "mfa_enabled": false, "privileged_no_mfa": true, "mfa_method": "none", "console_without_mfa": true}]')

def main(argv=None):
    ap = argparse.ArgumentParser(description="IAM MFA Coverage Analyzer - Cyber Legends")
    ap.add_argument("input", nargs="?", help="JSON file: list of items (see examples/sample.json)")
    ap.add_argument("--demo", action="store_true", help="run with built-in demo data")
    ap.add_argument("--output", help="write JSON report to this file")
    args = ap.parse_args(argv)
    data = DEMO if (args.demo or not args.input) else json.loads(Path(args.input).read_text(encoding="utf-8"))
    text = json.dumps(analyze(data), indent=2)
    print(text)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
