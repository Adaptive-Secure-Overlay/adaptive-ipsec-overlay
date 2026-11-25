# -*- coding: utf-8 -*-

import hashlib
import importlib.util
import json
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent
TEST_FILES = (
    ROOT / "tests" / "test_trust_registry.py",
    ROOT / "src" / "tools" / "test_universal_cascade.py",
    ROOT / "src" / "tools" / "test_universal_cascade_daemon.py",
)
OUTPUT = ROOT / "artifacts" / "result.json"
LEGACY = ROOT.parent / "LegacyWorkspace" / "hybrid-overlay"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class RecordingResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.records = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.records.append({"test": test.id().split(".")[-1], "status": "passed"})

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.records.append({"test": test.id().split(".")[-1], "status": "failed"})

    def addError(self, test, err):
        super().addError(test, err)
        self.records.append({"test": test.id().split(".")[-1], "status": "error"})


def main() -> int:
    suite = unittest.TestSuite()
    for index, test_file in enumerate(TEST_FILES):
        spec = importlib.util.spec_from_file_location(f"isolated_test_{index}", test_file)
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(module)
        suite.addTests(unittest.defaultTestLoader.loadTestsFromModule(module))
    runner = unittest.TextTestRunner(verbosity=2, resultclass=RecordingResult)
    result = runner.run(suite)

    legacy_paths = [LEGACY / name for name in ("config.py", "node_daemon.py", "universal_cascade.py")]
    isolated = ROOT / "src" / "hybrid-overlay"
    payload = {
        "schema": "ipsec-ike-trust-registry-validation/v1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "scope": "IPsec/IKE universal cascade",
        "live_eve_ng_executed": False,
        "privileged_actions_executed": False,
        "status": "passed" if result.wasSuccessful() else "failed",
        "tests": {
            "passed": sum(item["status"] == "passed" for item in result.records),
            "total": result.testsRun,
            "cases": sorted(result.records, key=lambda item: item["test"]),
        },
        "historical_case": {
            "name": "remote_public_key_substitution_without_signed_registry",
            "expected": "rejected before CascadeIdentity creation",
            "status": next(
                (item["status"] for item in result.records if item["test"] == "test_remote_public_key_substitution_without_signed_registry"),
                "missing",
            ),
        },
        "legacy_source_sha256": {path.name: sha256(path) for path in legacy_paths},
        "isolated_source_sha256": {
            name: sha256(isolated / name)
            for name in ("config.py", "node_daemon.py", "universal_cascade.py", "trust_registry.py", "trust_registry_admin.py")
        },
    }
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"result": str(OUTPUT), "status": payload["status"], "tests": payload["tests"]}, ensure_ascii=False))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
