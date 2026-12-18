import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import oci_sniper


class TestOciSniper(unittest.TestCase):
    def test_priority_order_includes_1_1_last(self):
        self.assertEqual(oci_sniper.PRIORITY_ORDER, ["2/12", "1/6", "1/4", "1/2", "1/1"])
        self.assertIn("1/1", oci_sniper.SHAPES)
        self.assertEqual(oci_sniper.SHAPES["1/1"], (1.0, 1.0))

    def test_fallback_rotation_covers_all_shapes(self):
        for shape in oci_sniper.PRIORITY_ORDER:
            self.assertIn(shape, oci_sniper.FALLBACK_ROTATION)

    def test_select_available_shape_prefers_largest(self):
        avail = {
            "2/12": "OUT_OF_HOST_CAPACITY",
            "1/6": "AVAILABLE",
            "1/4": "AVAILABLE",
            "1/2": "AVAILABLE",
            "1/1": "AVAILABLE",
        }
        self.assertEqual(oci_sniper.select_available_shape(avail), "1/6")

    def test_select_available_shape_picks_1_1_rescue_tier(self):
        avail = {
            "2/12": "OUT_OF_HOST_CAPACITY",
            "1/6": "OUT_OF_HOST_CAPACITY",
            "1/4": "OUT_OF_HOST_CAPACITY",
            "1/2": "OUT_OF_HOST_CAPACITY",
            "1/1": "AVAILABLE",
        }
        self.assertEqual(oci_sniper.select_available_shape(avail), "1/1")

    def test_select_available_shape_none(self):
        avail = {k: "OUT_OF_HOST_CAPACITY" for k in oci_sniper.PRIORITY_ORDER}
        self.assertIsNone(oci_sniper.select_available_shape(avail))

    def test_parse_env_file_handles_comments_quotes_and_newlines(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / ".env.local"
            p.write_text(
                '# comment\n'
                'OCI_AD="DEhX:ME-RIYADH-1-AD-1"\n'
                "OCI_SSH_AUTHORIZED_KEYS='ssh-ed25519 AAAA\\nssh-rsa BBBB'\n"
                'EMPTY=\n',
                encoding="utf-8",
            )
            parsed = oci_sniper.parse_env_file(p)
            self.assertEqual(parsed["OCI_AD"], "DEhX:ME-RIYADH-1-AD-1")
            self.assertEqual(parsed["OCI_SSH_AUTHORIZED_KEYS"], "ssh-ed25519 AAAA\nssh-rsa BBBB")
            self.assertEqual(parsed["EMPTY"], "")

    def test_load_local_config_uses_oci_file_and_env(self):
        fake_oci_cfg = {
            "user": "ocid1.user.oc1..fake",
            "fingerprint": "aa:bb",
            "tenancy": "ocid1.tenancy.oc1..fake",
            "region": "me-riyadh-1",
            "key_file": "/fake/key.pem",
        }
        with tempfile.TemporaryDirectory() as td:
            env_path = Path(td) / ".env.local"
            env_path.write_text(
                "OCI_AD=DEhX:ME-RIYADH-1-AD-1\n"
                "OCI_BOOT_VOLUME_OCID=ocid1.bootvolume.oc1..fake\n"
                "OCI_SUBNET_OCID=ocid1.subnet.oc1..fake\n"
                "OCI_SSH_AUTHORIZED_KEYS=ssh-ed25519 AAAA test\n",
                encoding="utf-8",
            )
            with mock.patch("oci.config.from_file", return_value=fake_oci_cfg):
                cfg = oci_sniper.load_local_config(env_path=env_path)
            self.assertTrue(cfg["local_mode"])
            self.assertEqual(cfg["compartment_id"], fake_oci_cfg["tenancy"])
            self.assertEqual(cfg["run_duration_sec"], 0)
            self.assertEqual(cfg["sensor_min"], 20)

    def test_write_status_json_atomic(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "logs" / "status.json"
            data = {"state": "RUNNING", "sensor_polls": 5, "launch_attempts": 1}
            oci_sniper.write_status_json(p, data)
            self.assertTrue(p.exists())
            loaded = json.loads(p.read_text(encoding="utf-8"))
            self.assertEqual(loaded, data)


if __name__ == "__main__":
    unittest.main()
