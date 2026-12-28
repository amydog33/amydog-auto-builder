"""Run in a clean Xray source root, before invoking patch.py."""

from contextlib import chdir
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

# Include release checks in the explicit CI unittest suite.
from .test_release_metadata import ReleaseMetadata
from .common import checked_rewrite, pinned_section
from .compatibility import require, verify_inputs
from .dns_and_sockopt import _patch_race_dial
from .routed_vless import patch_routed_vless


class PatchGuards(unittest.TestCase):
    def test_upstream(self):
        verify_inputs()

    def test_wireguard_sections(self):
        for name, start, end, digest in (
            ("client.go", "type entry struct {", "type blockup struct {",
             "1b575c93c3c3ae509e12b88d704d59d3f9366268c3813fe85087480a73f9649d"),
            ("netstack.go", "func (tnet *Net) LookupContextHost(", "func partialDeadline(",
             "a06692241a506711037fec55174bdd4ff1a01c8482652862a226515a52f2e7bf"),
        ):
            text = (Path("proxy/wireguard") / name).read_text(encoding="utf-8")
            section = pinned_section(text, start, end, digest)
            self.assertTrue(section.startswith(start))
            for bad in (text + end, text + start, text.replace(section, ""), text.replace(start, start + " ")):
                with self.subTest(name=name), self.assertRaises(RuntimeError):
                    pinned_section(bad, start, end, digest)

    def test_partial_or_repeated_rewrite(self):
        pairs = [("first()", "first(1)"), ("second()", "second(2)")]
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.go"
            path.write_text("first(); second()", encoding="utf-8")
            result = checked_rewrite(path, pairs)
            self.assertEqual(result, "first(1); second(2)")
            path.write_text(result, encoding="utf-8")
            self.assertEqual(checked_rewrite(path, pairs), result)
            for bad in ("first()", "first(); first(); second()", "first(1); second()", result * 2):
                path.write_text(bad, encoding="utf-8")
                with self.subTest(code=bad), self.assertRaises(RuntimeError):
                    checked_rewrite(path, pairs)

    def test_dialer_migration(self):
        path = Path("transport/internet/dialer.go")
        src = path.read_text(encoding="utf-8")
        start = "func TcpRaceDial("
        with TemporaryDirectory() as tmp, chdir(tmp):
            path.parent.mkdir(parents=True)
            with self.assertRaises(FileNotFoundError):
                _patch_race_dial()
            for bad in (src.replace(start, "func Renamed("), src + start,
                        src.replace(start, start + " "), src.replace("sockopt.HappyEyeballs == nil", "false")):
                self.assertNotEqual(bad, src)
                path.write_text(bad, encoding="utf-8")
                with self.assertRaises(RuntimeError):
                    _patch_race_dial()
                self.assertEqual(path.read_text(encoding="utf-8"), bad)
            path.write_text(src, encoding="utf-8")
            _patch_race_dial()
            installed = {p: p.read_bytes() for p in path.parent.glob("*.go")}
            _patch_race_dial()
            self.assertEqual(installed, {p: p.read_bytes() for p in path.parent.glob("*.go")})
            require(path, (start, 0), "return TcpRaceDial(")
            require(path.with_name("zz_happy_eyeballs.go"), start, "tryDelayMs := 120 * time.Millisecond",
                    "maxConcurrentTry := uint32(4)")

    def test_routed_vless_guard(self):
        path = Path("infra/conf/xray.go")
        src = path.read_text(encoding="utf-8")
        with TemporaryDirectory() as tmp, chdir(tmp):
            path.parent.mkdir(parents=True)
            for bad in (src.replace("vless without TLS", "changed"), src + src,
                        src.replace("for _, rawOutboundConfig", "for i, rawOutboundConfig")):
                self.assertNotEqual(src, bad)
                path.write_text(bad, encoding="utf-8")
                with self.assertRaises(RuntimeError):
                    patch_routed_vless()
                self.assertEqual(path.read_text(encoding="utf-8"), bad)
            path.write_text(src, encoding="utf-8")
            patch_routed_vless()
            installed = {p: p.read_bytes() for p in path.parent.glob("*.go")}
            patch_routed_vless()
            self.assertEqual(installed, {p: p.read_bytes() for p in path.parent.glob("*.go")})
            require(path, "if err := plainVLESSError(vlessCfg); err != nil {",
                    "err == errPublicPlainVLESS && i > 0 && routedTags[rawOutboundConfig.Tag]")
            require(path.with_name("zz_routed_vless.go"), "[VLESS-PLAIN]", ("if c.Port == 80 {", 0), "return nil", "freedom.RuleAction_Block")

    def test_routed_vless_preserves_plain_override_marker(self):
        path = Path("infra/conf/xray.go")
        upstream = path.read_text(encoding="utf-8")
        old = 'return errors.New("vless without TLS or other encryption is prohibited unless the server address is a private IP or domain")'
        marker = "// [ALLOW-PLAIN-VLESS] 已解除公网无 TLS VLESS 限制"
        self.assertEqual(upstream.count(old), 1)
        with TemporaryDirectory() as tmp, chdir(tmp):
            path.parent.mkdir(parents=True)
            marked = upstream.replace(old, marker)
            for bad in (upstream + marker, marked + marker, marked.replace("&vlessCfg.Address", "&other.Address")):
                path.write_text(bad, encoding="utf-8")
                with self.assertRaises(RuntimeError):
                    patch_routed_vless()
                self.assertEqual(path.read_text(encoding="utf-8"), bad)
            path.write_text(upstream, encoding="utf-8")
            patch_routed_vless()
            reference = path.read_text(encoding="utf-8")
            path.write_text(marked, encoding="utf-8")
            patch_routed_vless()
            result = path.read_text(encoding="utf-8")
            self.assertEqual(result.replace("\n\t\t\t" + marker, ""), reference)
            self.assertEqual(result.count(marker), 1)
            self.assertEqual(result.count("if err := plainVLESSError(vlessCfg); err != nil {"), 1)
            patch_routed_vless()
            self.assertEqual(path.read_text(encoding="utf-8"), result)
