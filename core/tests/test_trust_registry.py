# -*- coding: utf-8 -*-

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519


CASE_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = CASE_ROOT / "src" / "hybrid-overlay"
sys.path.insert(0, str(SOURCE_ROOT))

from trust_registry import (  # noqa: E402
    REGISTRY_SCHEMA,
    ROOT_SCHEMA,
    TrustRegistryError,
    TrustRegistryStore,
    verify_registry_bytes,
)


def b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def canonical(value) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def make_root(private_key, key_id="lab-root-1") -> bytes:
    public_raw = private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    value = {
        "schema": ROOT_SCHEMA,
        "signers": {
            key_id: {
                "algorithm": "Ed25519",
                "public_key": b64url(public_raw),
            }
        },
    }
    return canonical(value) + b"\n"


def make_envelope(private_key, nodes, version=1, key_id="lab-root-1") -> bytes:
    signed = {
        "schema": REGISTRY_SCHEMA,
        "version": version,
        "nodes": dict(nodes),
    }
    envelope = {
        "signed": signed,
        "signatures": [
            {
                "key_id": key_id,
                "algorithm": "Ed25519",
                "sig": b64url(private_key.sign(canonical(signed))),
            }
        ],
    }
    return canonical(envelope) + b"\n"


def x25519_material(names):
    private_hex = {}
    public_hex = {}
    for name in names:
        private = x25519.X25519PrivateKey.generate()
        private_hex[name] = private.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        ).hex()
        public_hex[name] = private.public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        ).hex()
    return private_hex, public_hex


class TrustRegistryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="ipsec-trust-registry-")
        self.root_dir = Path(self.temp.name)
        self.nodes = ("User1", "User2", "User3")
        self.private_hex, self.public_keys = x25519_material(self.nodes)
        self.signer = ed25519.Ed25519PrivateKey.generate()
        self.root_path = self.root_dir / "root.json"
        self.live_path = self.root_dir / "registry.json"
        self.state_path = self.root_dir / "state.json"
        self.backup_path = self.root_dir / "last-valid.json"
        self.candidate_path = self.root_dir / "candidate.json"
        self.root_path.write_bytes(make_root(self.signer))
        self.live_v1 = make_envelope(self.signer, self.public_keys, version=1)
        self.live_path.write_bytes(self.live_v1)
        self.store = TrustRegistryStore(
            self.live_path,
            self.root_path,
            self.state_path,
            self.backup_path,
        )

    def tearDown(self):
        self.temp.cleanup()

    def assert_code(self, code, callback):
        with self.assertRaises(TrustRegistryError) as raised:
            callback()
        self.assertEqual(code, raised.exception.code)

    def test_valid_version_is_accepted_and_state_is_pinned(self):
        verified = self.store.load(self.nodes)
        self.assertEqual(1, verified.version)
        self.assertEqual(set(self.nodes), set(verified.nodes))
        self.assertTrue(verified.status()["authenticated"])
        state = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.assertEqual(1, state["accepted_version"])
        self.assertEqual(hashlib.sha256(self.live_v1).hexdigest(), state["accepted_sha256"])

    def test_missing_signature_is_rejected(self):
        value = json.loads(self.live_v1)
        value["signatures"] = []
        raw = canonical(value)
        self.assert_code(
            "missing_signature",
            lambda: verify_registry_bytes(raw, self.root_path, self.nodes),
        )

    def test_bad_signature_is_rejected(self):
        value = json.loads(self.live_v1)
        value["signatures"][0]["sig"] = b64url(b"x" * 64)
        raw = canonical(value)
        self.assert_code(
            "bad_signature",
            lambda: verify_registry_bytes(raw, self.root_path, self.nodes),
        )

    def test_unknown_signer_is_rejected(self):
        raw = make_envelope(self.signer, self.public_keys, key_id="untrusted-root")
        self.assert_code(
            "unknown_signer",
            lambda: verify_registry_bytes(raw, self.root_path, self.nodes),
        )

    def test_key_change_after_signing_is_rejected(self):
        value = json.loads(self.live_v1)
        replacement = x25519.X25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        ).hex()
        value["signed"]["nodes"]["User2"] = replacement
        raw = canonical(value)
        self.assert_code(
            "bad_signature",
            lambda: verify_registry_bytes(raw, self.root_path, self.nodes),
        )

    def test_missing_node_is_rejected(self):
        nodes = dict(self.public_keys)
        nodes.pop("User3")
        raw = make_envelope(self.signer, nodes)
        self.assert_code(
            "missing_node",
            lambda: verify_registry_bytes(raw, self.root_path, self.nodes),
        )

    def test_unknown_node_is_rejected(self):
        nodes = dict(self.public_keys)
        nodes["Intruder"] = nodes["User3"]
        raw = make_envelope(self.signer, nodes)
        self.assert_code(
            "unknown_node",
            lambda: verify_registry_bytes(raw, self.root_path, self.nodes),
        )

    def test_stale_version_update_is_rejected(self):
        self.store.load(self.nodes)
        self.candidate_path.write_bytes(make_envelope(self.signer, self.public_keys, version=1))
        self.assert_code(
            "stale_version",
            lambda: self.store.install_update(self.candidate_path, self.nodes),
        )

    def test_missing_live_file_cannot_reset_accepted_version(self):
        self.store.load(self.nodes)
        self.candidate_path.write_bytes(make_envelope(self.signer, self.public_keys, version=2))
        self.store.install_update(self.candidate_path, self.nodes)
        self.live_path.unlink()
        self.candidate_path.write_bytes(make_envelope(self.signer, self.public_keys, version=1))
        self.assert_code(
            "stale_version",
            lambda: self.store.install_update(self.candidate_path, self.nodes),
        )
        self.assertEqual(2, self.store.load(self.nodes).version)

    def test_corrupt_update_preserves_current_registry(self):
        self.store.load(self.nodes)
        before = self.live_path.read_bytes()
        self.candidate_path.write_bytes(b'{"signed":')
        self.assert_code(
            "corrupt_json",
            lambda: self.store.install_update(self.candidate_path, self.nodes),
        )
        self.assertEqual(before, self.live_path.read_bytes())
        self.assertEqual(1, self.store.load(self.nodes).version)

    def test_atomic_update_and_recovery_of_last_valid_copy(self):
        self.store.load(self.nodes)
        v2 = make_envelope(self.signer, self.public_keys, version=2)
        self.candidate_path.write_bytes(v2)
        installed = self.store.install_update(self.candidate_path, self.nodes)
        self.assertEqual(2, installed.version)
        self.assertEqual(v2, self.live_path.read_bytes())
        self.assertEqual(v2, self.backup_path.read_bytes())
        self.live_path.write_bytes(b"corrupt live registry")
        recovered = self.store.load(self.nodes)
        self.assertTrue(recovered.recovered)
        self.assertEqual(2, recovered.version)
        self.assertEqual(v2, self.live_path.read_bytes())

    def _subprocess_environment(self):
        env = dict(os.environ)
        env.update(
            {
                "PYTHONPATH": str(SOURCE_ROOT),
                "OVERLAY_ACTIVE_USERS": ",".join(self.nodes),
                "IKE_CASCADE_ENABLED": "1",
                "IKE_CASCADE_PRIVATE_KEY_HEX": self.private_hex["User1"],
            }
        )
        for name in (
            "IKE_CASCADE_PUBLIC_KEYS_JSON",
            "IKE_CASCADE_PUBLIC_KEYS_FILE",
            "IKE_CASCADE_TRUST_REGISTRY_FILE",
            "IKE_CASCADE_TRUST_ROOT_FILE",
            "IKE_CASCADE_TRUST_STATE_FILE",
            "IKE_CASCADE_TRUST_BACKUP_FILE",
        ):
            env.pop(name, None)
        return env

    def test_config_to_node_daemon_to_cascade_identity_path(self):
        env = self._subprocess_environment()
        env.update(
            {
                "IKE_CASCADE_TRUST_REGISTRY_FILE": str(self.live_path),
                "IKE_CASCADE_TRUST_ROOT_FILE": str(self.root_path),
                "IKE_CASCADE_TRUST_STATE_FILE": str(self.state_path),
                "IKE_CASCADE_TRUST_BACKUP_FILE": str(self.backup_path),
            }
        )
        code = (
            "import json, node_daemon; "
            "identity=node_daemon.build_authenticated_cascade_identity('User1'); "
            "print(json.dumps({'name':identity.name,'public_key':identity.public_key_hex," 
            "'trust_version':node_daemon.IKE_CASCADE_TRUST_STATUS['version']}))"
        )
        completed = subprocess.run(
            [sys.executable, "-c", code],
            cwd=SOURCE_ROOT,
            env=env,
            text=True,
            capture_output=True,
            timeout=30,
        )
        self.assertEqual(0, completed.returncode, completed.stderr)
        result = json.loads(completed.stdout.strip().splitlines()[-1])
        self.assertEqual("User1", result["name"])
        self.assertEqual(self.public_keys["User1"], result["public_key"])
        self.assertEqual(1, result["trust_version"])

    def test_bad_signed_registry_blocks_config_before_identity(self):
        value = json.loads(self.live_v1)
        value["signed"]["nodes"]["User2"] = self.public_keys["User1"]
        self.live_path.write_bytes(canonical(value))
        env = self._subprocess_environment()
        env.update(
            {
                "IKE_CASCADE_TRUST_REGISTRY_FILE": str(self.live_path),
                "IKE_CASCADE_TRUST_ROOT_FILE": str(self.root_path),
                "IKE_CASCADE_TRUST_STATE_FILE": str(self.state_path),
                "IKE_CASCADE_TRUST_BACKUP_FILE": str(self.backup_path),
            }
        )
        completed = subprocess.run(
            [sys.executable, "-c", "import config"],
            cwd=SOURCE_ROOT,
            env=env,
            text=True,
            capture_output=True,
            timeout=30,
        )
        self.assertNotEqual(0, completed.returncode)
        self.assertIn("bad_signature", completed.stderr)
        self.assertFalse(self.state_path.exists())

    def test_remote_public_key_substitution_without_signed_registry(self):
        env = self._subprocess_environment()
        env["IKE_CASCADE_PUBLIC_KEYS_JSON"] = json.dumps(self.public_keys)
        completed = subprocess.run(
            [sys.executable, "-c", "import config"],
            cwd=SOURCE_ROOT,
            env=env,
            text=True,
            capture_output=True,
            timeout=30,
        )
        self.assertNotEqual(0, completed.returncode)
        self.assertIn("unsigned_registry_rejected", completed.stderr)
        self.assertNotIn(self.private_hex["User1"], completed.stderr)

    def test_status_and_errors_do_not_expose_private_key(self):
        verified = self.store.load(self.nodes)
        rendered = json.dumps(verified.status(), sort_keys=True)
        self.assertNotIn(self.private_hex["User1"], rendered)
        self.assertNotIn("password", rendered.lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
