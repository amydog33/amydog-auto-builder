"""Offline release checks; no upstream checkout required."""

import ast
import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


class ReleaseMetadata(unittest.TestCase):
    def test_versions(self):
        values = {}
        for node in ast.parse(read("patch.py")).body:
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
                key = node.targets[0].id
                if key in ("PATCH_VERSION", "BUILD_PROFILES"):
                    values[key] = ast.literal_eval(node.value)
        version = values["PATCH_VERSION"]
        self.assertRegex(version, r"^V[0-9]+[.][0-9]+[.][0-9]+$")
        self.assertEqual(json.loads(read("package.json"))["version"], version[1:])
        build = read(".github/workflows/build.yml")
        release = read(".github/workflows/release-profiles.yml")
        self.assertEqual(re.findall(r"(?m)^ +PATCH_VERSION: +([V0-9.]+) *$", build), [version])
        tags = re.findall(r"(?m)^ +tag_name: +(v[0-9.]+)-(v[0-9.]+) *$", release)
        self.assertEqual(len(tags), 1, "Expected one versioned release tag")
        upstream, patch = tags[0]
        self.assertEqual(patch, version.lower())
        self.assertIn(f"$manifest.patch_version -ne '{version}'", release)
        prefix = f"xray-windows-amd64-{upstream}-{version}-"
        template = prefix + "${{ inputs.profile }}.zip"
        paths = {line.strip() for line in build.splitlines()}
        self.assertIn(template, paths)
        self.assertIn(template + ".sha256", paths)
        for profile in values["BUILD_PROFILES"]:
            with self.subTest(profile=profile):
                self.assertIn(f"archive = '{prefix}{profile}.zip'", release)
