#!/usr/bin/env python3
"""Test tự chứa cho agent_ipa.py: dựng Mach-O/IPA giả, không cần IPA thật hay macOS.

  python3 scripts/test_agent_ipa.py
"""
from __future__ import annotations

import io
import plistlib
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

TOOL = Path(__file__).with_name("agent_ipa.py")


def sig_blob(kind: str, team: bytes = b"OU=ABCDE12345") -> bytes:
    """SuperBlob tối thiểu: CodeDirectory (+ CMS nếu 'signed')."""
    flags = 0x20002 if kind == "adhoc" else 0
    cd = struct.pack(">IIII", 0xFADE0C02, 16, 0x20400, flags)
    entries = [(0, cd)] + ([(0x10000, struct.pack(">II", 0xFADE0B01, 8 + len(team)) + team)] if kind == "signed" else [])
    off = 12 + 8 * len(entries); idx = b""; body = b""
    for typ, b in entries:
        idx += struct.pack(">II", typ, off + len(body)); body += b
    return struct.pack(">III", 0xFADE0CC0, off + len(body), len(entries)) + idx + body


def macho(deps: list[str], fat: bool = False, signed: bool | str = False, team: bytes = b"OU=ABCDE12345") -> bytes:
    kind = "signed" if signed is True else (signed or "")
    cmds = b""
    for d in deps:
        name = d.encode() + b"\0"
        size = (24 + len(name) + 7) // 8 * 8
        cmds += struct.pack("<IIIIII", 0x0C, size, 24, 2, 0, 0) + name.ljust(size - 24, b"\0")
    ncmds = len(deps)
    blob = sig_blob(kind, team) if kind else b""
    if kind:
        ncmds += 1
        cmds_len = len(cmds) + 16
        cmds += struct.pack("<IIII", 0x1D, 16, 32 + cmds_len, len(blob))
    thin = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 6, ncmds, len(cmds), 0, 0) + cmds + blob
    if not fat:
        return thin
    off = 4096
    return struct.pack(">II", 0xCAFEBABE, 1) + struct.pack(">IIIII", 0x0100000C, 0, off, len(thin), 14) \
        + b"\0" * (off - 28) + thin


def profile(exp="2099-01-01T00:00:00Z", app_id="ABCDE12345.com.automationphone.agent.xctrunner", all_devices=True) -> bytes:
    import datetime as dt
    d = {"Name": "Test", "TeamName": "Test Team", "TeamIdentifier": ["ABCDE12345"], "ProvisionsAllDevices": all_devices,
         "ExpirationDate": dt.datetime.fromisoformat(exp.replace("Z", "+00:00")).replace(tzinfo=None),
         "Entitlements": {"application-identifier": app_id, "get-task-allow": False}}
    return b"\x30\x82CMS-HEADER" + plistlib.dumps(d) + b"CMS-TRAILER"


def signed_files(skip_xctest_sig=False, **kw) -> dict[str, bytes]:
    f = {"WebDriverAgentRunner-Runner": macho(["@rpath/XCTest.framework/XCTest"], fat=True, signed=True),
         "PkgInfo": b"APPL????", "embedded.mobileprovision": profile(**kw), "_CodeSignature/CodeResources": b"<plist/>",
         "PlugIns/WebDriverAgentRunner.xctest/WebDriverAgentRunner": macho(["@rpath/WebDriverAgentLib.framework/WebDriverAgentLib"], signed=True),
         "PlugIns/WebDriverAgentRunner.xctest/Info.plist": plistlib.dumps({"CFBundleIdentifier": "com.automationphone.agent"}),
         "PlugIns/WebDriverAgentRunner.xctest/Frameworks/WebDriverAgentLib.framework/WebDriverAgentLib": macho(["/usr/lib/libSystem.B.dylib"], signed=True),
         "PlugIns/WebDriverAgentRunner.xctest/Frameworks/WebDriverAgentLib.framework/_CodeSignature/CodeResources": b"<plist/>",
         "PlugIns/WebDriverAgentRunner.xctest.dSYM/Contents/Resources/DWARF/WebDriverAgentRunner": macho([])}
    if not skip_xctest_sig:
        f["PlugIns/WebDriverAgentRunner.xctest/_CodeSignature/CodeResources"] = b"<plist/>"
    else:  # bộ ký chỉ ký app ngoài
        f["PlugIns/WebDriverAgentRunner.xctest/WebDriverAgentRunner"] = macho(["@rpath/WebDriverAgentLib.framework/WebDriverAgentLib"])
    return f


def ipa(files: dict[str, bytes], bundle_id="com.automationphone.agent.xctrunner") -> bytes:
    app = "Payload/WebDriverAgentRunner-Runner.app"
    info = plistlib.dumps({"CFBundleIdentifier": bundle_id, "CFBundleExecutable": "WebDriverAgentRunner-Runner"})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(f"{app}/Info.plist", info)
        for rel, data in files.items():
            z.writestr(f"{app}/{rel}", data)
    return buf.getvalue()


CLEAN_MAIN = macho(["@rpath/XCTest.framework/XCTest", "/usr/lib/libobjc.A.dylib", "/usr/lib/libSystem.B.dylib"], fat=True)
CLEAN_TEST = macho(["@rpath/XCTest.framework/XCTest", "@rpath/WebDriverAgentLib.framework/WebDriverAgentLib",
                    "/System/Library/Frameworks/Foundation.framework/Foundation", "@rpath/libswiftCore.dylib"])
CLEAN = {
    "WebDriverAgentRunner-Runner": CLEAN_MAIN,
    "PkgInfo": b"APPL????",
    "PlugIns/WebDriverAgentRunner.xctest/WebDriverAgentRunner": CLEAN_TEST,
    "PlugIns/WebDriverAgentRunner.xctest/Info.plist": plistlib.dumps({}),
}


def run(data: bytes, *args: str) -> int:
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "x.ipa"
        p.write_bytes(data)
        return subprocess.run([sys.executable, "-I", str(TOOL), "verify", str(p), *args],
                              capture_output=True).returncode


class VerifyTests(unittest.TestCase):
    def test_clean_unsigned_passes(self):
        self.assertEqual(run(ipa(CLEAN), "--bundle-id", "com.automationphone.agent.xctrunner", "--expect-unsigned"), 0)

    def test_injected_dylib_fails(self):
        files = dict(CLEAN)
        files["WebDriverAgentRunner-Runner"] = macho(["@rpath/XCTest.framework/XCTest", "@executable_path/hhhhsd.dylib"], fat=True)
        files["hhhhsd.dylib"] = macho(["/usr/lib/libSystem.B.dylib"])
        self.assertEqual(run(ipa(files)), 1)

    def test_unknown_rpath_fails(self):
        files = dict(CLEAN)
        files["PlugIns/WebDriverAgentRunner.xctest/WebDriverAgentRunner"] = macho(["@rpath/TimeLock.framework/TimeLock"])
        self.assertEqual(run(ipa(files)), 1)

    def test_wrong_bundle_id_fails(self):
        self.assertEqual(run(ipa(CLEAN, bundle_id="com.anylink.ai"), "--bundle-id", "com.automationphone.agent.xctrunner"), 1)

    def test_unexpected_signature_fails(self):
        files = dict(CLEAN)
        files["_CodeSignature/CodeResources"] = b"<plist/>"
        self.assertEqual(run(ipa(files), "--expect-unsigned"), 1)

    def test_expect_signed_requires_profile(self):
        files = dict(CLEAN)
        files["WebDriverAgentRunner-Runner"] = macho(["@rpath/XCTest.framework/XCTest"], signed=True)
        self.assertEqual(run(ipa(files), "--expect-signed"), 1)

    def test_properly_signed_passes(self):
        self.assertEqual(run(ipa(signed_files()), "--expect-signed", "--bundle-id", "com.automationphone.agent.xctrunner"), 0)

    def test_signer_skipped_xctest_fails(self):
        self.assertEqual(run(ipa(signed_files(skip_xctest_sig=True)), "--expect-signed"), 1)

    def test_expired_profile_fails(self):
        self.assertEqual(run(ipa(signed_files(exp="2020-01-01T00:00:00Z")), "--expect-signed"), 1)

    def test_profile_for_other_team_fails(self):
        self.assertEqual(run(ipa(signed_files(app_id="ZZZZZ99999.com.x")), "--expect-signed"), 1)

    def test_profile_bundle_mismatch_only_warns(self):
        # Panda đang chạy thật với profile lệch ID → chỉ cảnh báo, không chặn
        self.assertEqual(run(ipa(signed_files(app_id="ABCDE12345.dev.other.app")), "--expect-signed"), 0)

    def test_device_profile_requires_udid(self):
        self.assertEqual(run(ipa(signed_files(all_devices=False)), "--expect-signed"), 1)

    def test_set_bundle_id_unsigned(self):
        with tempfile.TemporaryDirectory() as d:
            src, dst = Path(d) / "in.ipa", Path(d) / "out.ipa"
            src.write_bytes(ipa(CLEAN, bundle_id="com.facebook.WebDriverAgentRunner.xctrunner"))
            r = subprocess.run([sys.executable, "-I", str(TOOL), "set-bundle-id", str(src), str(dst), "--bundle-id", "com.automationphone.agent"], capture_output=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(run(dst.read_bytes(), "--bundle-id", "com.automationphone.agent.xctrunner", "--expect-unsigned"), 0)
            with zipfile.ZipFile(dst) as z:
                x = plistlib.loads(z.read("Payload/WebDriverAgentRunner-Runner.app/PlugIns/WebDriverAgentRunner.xctest/Info.plist"))
            self.assertEqual(x["CFBundleIdentifier"], "com.automationphone.agent")

    def test_set_bundle_id_refuses_signed(self):
        with tempfile.TemporaryDirectory() as d:
            src, dst = Path(d) / "in.ipa", Path(d) / "out.ipa"
            src.write_bytes(ipa(signed_files()))
            r = subprocess.run([sys.executable, "-I", str(TOOL), "set-bundle-id", str(src), str(dst), "--bundle-id", "com.automationphone.agent"], capture_output=True)
            self.assertEqual(r.returncode, 2); self.assertFalse(dst.exists())

    def test_main_binary_still_apple_signed_fails(self):
        files = signed_files()
        files["WebDriverAgentRunner-Runner"] = macho(["@rpath/XCTest.framework/XCTest"], fat=True, signed=True, team=b"Apple Inc.")
        self.assertEqual(run(ipa(files), "--expect-signed"), 1)

    def test_apple_signed_stub_is_still_unsigned_ipa(self):
        files = dict(CLEAN)
        files["WebDriverAgentRunner-Runner"] = macho(["@rpath/XCTest.framework/XCTest"], fat=True, signed=True, team=b"Apple Inc.")
        self.assertEqual(run(ipa(files), "--expect-unsigned"), 0)

    def test_adhoc_only_is_not_signed(self):
        files = signed_files()
        for k in ("WebDriverAgentRunner-Runner", "PlugIns/WebDriverAgentRunner.xctest/WebDriverAgentRunner"):
            files[k] = macho(["@rpath/XCTest.framework/XCTest"], signed="adhoc")
        self.assertEqual(run(ipa(files), "--expect-signed"), 1)

    def test_adhoc_counts_as_unsigned(self):
        files = dict(CLEAN)
        files["WebDriverAgentRunner-Runner"] = macho(["@rpath/XCTest.framework/XCTest"], fat=True, signed="adhoc")
        self.assertEqual(run(ipa(files), "--expect-unsigned"), 0)

    def test_set_info(self):
        with tempfile.TemporaryDirectory() as d:
            app = Path(d) / "R.app"
            app.mkdir()
            (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "x"}))
            r = subprocess.run([sys.executable, "-I", str(TOOL), "set-info", str(app),
                                "--display-name", "Automation Phone Agent", "--version", "1.0.0"], capture_output=True)
            self.assertEqual(r.returncode, 0)
            info = plistlib.loads((app / "Info.plist").read_bytes())
            self.assertEqual(info["CFBundleDisplayName"], "Automation Phone Agent")
            self.assertEqual(info["CFBundleShortVersionString"], "1.0.0")
            self.assertEqual(info["CFBundleIdentifier"], "x")


if __name__ == "__main__":
    unittest.main(verbosity=2)
