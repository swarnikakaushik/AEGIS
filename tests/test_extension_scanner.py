"""Unit tests for AEGIS Microsoft Edge Extension Scanner."""

import json
import tempfile
import unittest
from pathlib import Path

from modules.extension_scanner import (
    _resolve_localized_name,
    analyze_manifest_json,
    calculate_extension_risk,
    get_extension_states,
    get_sample_extensions,
    scan_edge_extensions,
    separate_permissions
)


class TestExtensionScanner(unittest.TestCase):

    def test_manifest_v2_separation(self):
        # In Manifest V2, URLs and API permissions were mixed in 'permissions'
        manifest_v2 = {
            "manifest_version": 2,
            "permissions": [
                "storage",
                "webRequest",
                "tabs",
                "<all_urls>",
                "https://*.example.com/*"
            ],
            "optional_permissions": ["cookies"]
        }
        api_perms, host_perms, opt_perms, opt_hosts = separate_permissions(manifest_v2)
        self.assertIn("storage", api_perms)
        self.assertIn("webRequest", api_perms)
        self.assertIn("tabs", api_perms)
        self.assertIn("<all_urls>", host_perms)
        self.assertIn("https://*.example.com/*", host_perms)
        self.assertIn("cookies", opt_perms)

    def test_manifest_v3_separation(self):
        # In Manifest V3, host permissions are in 'host_permissions'
        manifest_v3 = {
            "manifest_version": 3,
            "permissions": ["storage", "scripting"],
            "host_permissions": ["*://*/*"],
            "optional_permissions": ["downloads"],
            "optional_host_permissions": ["https://api.github.com/*"]
        }
        api_perms, host_perms, opt_perms, opt_hosts = separate_permissions(manifest_v3)
        self.assertEqual(set(api_perms), {"storage", "scripting"})
        self.assertEqual(host_perms, ["*://*/*"])
        self.assertEqual(opt_perms, ["downloads"])
        self.assertEqual(opt_hosts, ["https://api.github.com/*"])

    def test_calculate_extension_risk_broad_hosts(self):
        manifest = {
            "permissions": ["webRequest", "webRequestBlocking"],
            "host_permissions": ["<all_urls>"]
        }
        risk = calculate_extension_risk(manifest)
        # webRequest(20) + webRequestBlocking(25) + broad host(35) = 80
        self.assertGreaterEqual(risk["risk_points"], 75)
        self.assertEqual(risk["risk_level"], "HIGH")
        self.assertLessEqual(risk["safety_score"], 25)
        self.assertTrue(any("Broad Website Access" in f for f in risk["findings"]))

    def test_calculate_extension_risk_benign(self):
        manifest = {
            "permissions": ["storage"],
            "host_permissions": []
        }
        risk = calculate_extension_risk(manifest)
        self.assertLess(risk["risk_points"], 20)
        self.assertEqual(risk["risk_level"], "LOW")
        self.assertGreaterEqual(risk["safety_score"], 80)

    def test_extension_states_parsing(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            profile_path = Path(tmpdir)
            pref_file = profile_path / "Preferences"
            mock_prefs = {
                "extensions": {
                    "settings": {
                        "ext_alpha": {"state": 1},
                        "ext_beta": {"state": 0}
                    }
                }
            }
            with open(pref_file, "w", encoding="utf-8") as f:
                json.dump(mock_prefs, f)

            states = get_extension_states(profile_path)
            self.assertEqual(states.get("ext_alpha"), 1)
            self.assertEqual(states.get("ext_beta"), 0)
            self.assertIsNone(states.get("ext_gamma"))

    def test_missing_and_invalid_json_preferences(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            profile_path = Path(tmpdir)
            # Empty folder without Preferences
            self.assertEqual(get_extension_states(profile_path), {})

            # Corrupt Preferences file
            corrupt_file = profile_path / "Preferences"
            with open(corrupt_file, "w", encoding="utf-8") as f:
                f.write("{ invalid json text ")
            self.assertEqual(get_extension_states(profile_path), {})

    def test_localized_name_resolution(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            ver_dir = Path(tmpdir)
            loc_dir = ver_dir / "_locales" / "en"
            loc_dir.mkdir(parents=True)
            msg_file = loc_dir / "messages.json"
            with open(msg_file, "w", encoding="utf-8") as f:
                json.dump({
                    "extensionName": {"message": "AdBlock Plus Ultimate"}
                }, f)

            resolved = _resolve_localized_name(ver_dir, "__MSG_extensionName__")
            self.assertEqual(resolved, "AdBlock Plus Ultimate")

            # Fallback if key missing
            fallback = _resolve_localized_name(ver_dir, "__MSG_nonExistentKey__")
            self.assertEqual(fallback, "__MSG_nonExistentKey__")

    def test_scan_edge_extensions_mock_structure(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            profile_dir = Path(tmpdir)
            exts_dir = profile_dir / "Extensions"
            ext_folder = exts_dir / "abcdefghijklmnop"
            ver_folder = ext_folder / "1.0.0"
            ver_folder.mkdir(parents=True)

            manifest_file = ver_folder / "manifest.json"
            with open(manifest_file, "w", encoding="utf-8") as f:
                json.dump({
                    "name": "Test Secure Extension",
                    "version": "1.0.0",
                    "manifest_version": 3,
                    "permissions": ["storage"],
                    "host_permissions": []
                }, f)

            res = scan_edge_extensions(str(profile_dir))
            self.assertIsNone(res["error"])
            self.assertEqual(len(res["extensions"]), 1)
            first_ext = res["extensions"][0]
            self.assertEqual(first_ext["name"], "Test Secure Extension")
            self.assertEqual(first_ext["risk_level"], "LOW")

    def test_scan_non_existent_profile(self):
        res = scan_edge_extensions("/non/existent/path/for/sure")
        self.assertIsNotNone(res["error"])
        self.assertEqual(res["extensions"], [])

    def test_sample_extensions_integrity(self):
        samples = get_sample_extensions()
        self.assertGreaterEqual(len(samples), 4)
        for s in samples:
            self.assertIn("name", s)
            self.assertIn("risk_level", s)
            self.assertIn("safety_score", s)
            self.assertIn("permissions", s)
            self.assertIn("status", s)

    def test_analyze_manifest_json_valid_and_invalid(self):
        invalid = analyze_manifest_json("{bad json")
        self.assertIsNotNone(invalid["error"])

        valid = analyze_manifest_json('{"name": "Custom Helper", "version": "1.2", "manifest_version": 3, "permissions": ["tabs"], "host_permissions": ["<all_urls>"]}')
        self.assertIsNone(valid["error"])
        self.assertEqual(valid["name"], "Custom Helper")
        self.assertEqual(valid["risk_level"], "MEDIUM")

    def test_latest_version_folder_selected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            profile_dir = Path(tmpdir)
            ext_dir = profile_dir / "Extensions" / "testext123"
            old_ver = ext_dir / "1.0.0_0"
            new_ver = ext_dir / "2.1.0_0"
            old_ver.mkdir(parents=True)
            new_ver.mkdir(parents=True)
            (old_ver / "manifest.json").write_text('{"name": "Old Ext", "version": "1.0.0", "permissions": ["debugger"]}', encoding="utf-8")
            (new_ver / "manifest.json").write_text('{"name": "New Ext", "version": "2.1.0", "permissions": ["storage"]}', encoding="utf-8")

            res = scan_edge_extensions(str(profile_dir))
            self.assertEqual(len(res["extensions"]), 1)
            self.assertEqual(res["extensions"][0]["version"], "2.1.0")
            self.assertEqual(res["extensions"][0]["name"], "New Ext")


if __name__ == "__main__":
    unittest.main()
