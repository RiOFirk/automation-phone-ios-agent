#!/usr/bin/env python3
"""Kiểm tra / chỉnh thông tin IPA agent iOS của Automation Phone.

  agent_ipa.py verify <file.ipa> [--bundle-id ID] [--expect-unsigned | --expect-signed]
  agent_ipa.py set-info <Runner.app> --display-name NAME --version X.Y.Z
  agent_ipa.py set-bundle-id <unsigned.ipa> <out.ipa> --bundle-id com.automationphone.agent

Với --expect-signed còn kiểm: mọi binary đã ký, mọi bundle (.app/.xctest/.framework) có
_CodeSignature, profile còn hạn, đúng team, khớp bundle ID, (tùy chọn) có UDID máy.

verify thất bại (exit 1) khi:
  - binary nạp thư viện ngoài nhóm cho phép (vd @executable_path/hhhhsd.dylib),
  - có .dylib/file thực thi lạ ở thư mục gốc .app,
  - bundle ID khác mong đợi,
  - trạng thái ký không đúng (--expect-unsigned / --expect-signed).
Chỉ đọc file; không ký, không gửi dữ liệu đi đâu. Chỉ dùng thư viện chuẩn Python.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import plistlib
import re
import struct
import sys
import zipfile
from pathlib import Path

LC_REQ_DYLD = 0x80000000
DYLIB_CMDS = {
    0x0C: "LOAD_DYLIB",
    0x18 | LC_REQ_DYLD: "LOAD_WEAK_DYLIB",
    0x1F | LC_REQ_DYLD: "REEXPORT_DYLIB",
    0x20: "LAZY_LOAD_DYLIB",
    0x23 | LC_REQ_DYLD: "LOAD_UPWARD_DYLIB",
}
LC_CODE_SIGNATURE = 0x1D
MH_MAGIC_64, FAT_MAGIC, FAT_MAGIC_64 = 0xFEEDFACF, 0xCAFEBABE, 0xCAFEBABF

# @rpath chỉ được trỏ tới bộ XCTest của Apple hoặc WebDriverAgentLib của chính WDA.
ALLOWED_RPATH = re.compile(
    r"^@rpath/("
    r"WebDriverAgentLib\.framework/WebDriverAgentLib"
    r"|(XCTest|XCTestCore|XCUIAutomation|XCUnit|XCTAutomationSupport|XCTestSupport|Testing)\.framework/\w+"
    r"|lib(XCTestSwiftSupport|XCTestBundleInject|_TestingInterop)\.dylib"
    r"|libswift\w+\.dylib"
    r")$"
)
SYSTEM_PREFIXES = ("/System/Library/", "/usr/lib/")


def macho_slices(data: bytes):
    magic_be = struct.unpack(">I", data[:4])[0]
    if magic_be in (FAT_MAGIC, FAT_MAGIC_64):
        n = struct.unpack(">I", data[4:8])[0]
        for i in range(n):
            if magic_be == FAT_MAGIC:
                _, _, off, _, _ = struct.unpack(">IIIII", data[8 + i * 20: 28 + i * 20])
            else:
                _, _, off, _, _, _ = struct.unpack(">IIQQII", data[8 + i * 32: 40 + i * 32])
            yield off
    elif struct.unpack("<I", data[:4])[0] == MH_MAGIC_64:
        yield 0


def is_macho(data: bytes) -> bool:
    return len(data) >= 8 and (struct.unpack(">I", data[:4])[0] in (FAT_MAGIC, FAT_MAGIC_64)
                               or struct.unpack("<I", data[:4])[0] == MH_MAGIC_64)


CS_ADHOC, CS_LINKER_SIGNED = 0x2, 0x20000


def signature_kind(data: bytes, base: int, dataoff: int, datasize: int) -> tuple[str, bytes]:
    """'signed' = có CMS thật; 'adhoc' = ad-hoc/linker-signed (Xcode luôn gắn cho arm64); 'none'."""
    blob = data[base + dataoff: base + dataoff + datasize]
    if len(blob) < 12 or struct.unpack(">I", blob[:4])[0] != 0xFADE0CC0:
        return "none", b""
    count = struct.unpack(">I", blob[8:12])[0]
    flags, cms, cms_bytes = 0, 0, b""
    for i in range(count):
        typ, off = struct.unpack(">II", blob[12 + i * 8: 20 + i * 8])
        magic = struct.unpack(">I", blob[off: off + 4])[0] if off + 8 <= len(blob) else 0
        if typ == 0 and magic == 0xFADE0C02:
            flags = struct.unpack(">I", blob[off + 12: off + 16])[0]
        elif typ == 0x10000 and magic == 0xFADE0B01:
            cms = struct.unpack(">I", blob[off + 4: off + 8])[0] - 8
            cms_bytes = blob[off + 8: off + 8 + cms]
    if cms > 0 and not flags & (CS_ADHOC | CS_LINKER_SIGNED):
        return "signed", cms_bytes
    return "adhoc", b""


def load_commands(data: bytes):
    """deps, signature kind (kind yếu nhất trong các slice), CMS gộp các slice."""
    deps, kinds, cms_all = set(), [], b""
    for base in macho_slices(data):
        if struct.unpack("<I", data[base: base + 4])[0] != MH_MAGIC_64:
            continue
        ncmds = struct.unpack("<I", data[base + 16: base + 20])[0]
        off, kind = base + 32, "none"
        for _ in range(ncmds):
            cmd, size = struct.unpack("<II", data[off: off + 8])
            if cmd in DYLIB_CMDS:
                name_off = struct.unpack("<I", data[off + 8: off + 12])[0]
                name = data[off + name_off: off + size].split(b"\0")[0].decode("utf-8", "replace")
                deps.add((DYLIB_CMDS[cmd], name))
            elif cmd == LC_CODE_SIGNATURE:
                dataoff, datasize = struct.unpack("<II", data[off + 8: off + 16])
                kind, cms_part = signature_kind(data, base, dataoff, datasize)
                cms_all += cms_part
            off += size
        kinds.append(kind)
    order = {"none": 0, "adhoc": 1, "signed": 2}
    return deps, (min(kinds, key=order.get) if kinds else "none"), cms_all


def dep_allowed(name: str) -> bool:
    return name.startswith(SYSTEM_PREFIXES) or bool(ALLOWED_RPATH.match(name))


def profile_dict(raw: bytes) -> dict | None:
    """Plist của embedded.mobileprovision (nằm nguyên văn trong CMS DER); không cần openssl, không xuất khóa."""
    a, b = raw.find(b"<?xml"), raw.find(b"</plist>")
    if a < 0 or b < 0:
        return None
    try:
        return plistlib.loads(raw[a: b + len(b"</plist>")])
    except Exception:  # noqa: BLE001
        return None


def check_profile(d: dict | None, bundle_id: str | None, udid: str | None, problems: list[str], warnings: list[str]) -> dict:
    if d is None:
        problems.append("embedded.mobileprovision không đọc được")
        return {"error": "không đọc được profile"}
    ent = d.get("Entitlements") or {}
    team = (d.get("TeamIdentifier") or [""])[0]
    app_id = str(ent.get("application-identifier", ""))
    exp = d.get("ExpirationDate")
    devices = d.get("ProvisionedDevices")
    info = {"Name": d.get("Name"), "TeamName": d.get("TeamName"), "TeamIdentifier": team,
            "applicationIdentifier": app_id, "ExpirationDate": str(exp),
            "ProvisionsAllDevices": bool(d.get("ProvisionsAllDevices")),
            "provisionedDeviceCount": len(devices) if isinstance(devices, list) else None,
            "getTaskAllow": ent.get("get-task-allow")}
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    if isinstance(exp, datetime.datetime) and exp.replace(tzinfo=None) <= now:
        problems.append(f"profile đã hết hạn ({exp})")
    if team and not app_id.startswith(team + "."):
        problems.append(f"application-identifier {app_id} không thuộc team {team}")
    if bundle_id:
        pattern = app_id[len(team) + 1:] if team and app_id.startswith(team + ".") else app_id
        ok = pattern == bundle_id or pattern == "*" or (pattern.endswith(".*") and bundle_id.startswith(pattern[:-1]))
        if not ok:  # Panda đang chạy thật với profile lệch ID → chỉ cảnh báo
            warnings.append(f"profile cấp cho '{pattern}', khác bundle ID {bundle_id} (có bộ ký vẫn chạy được; nên dùng profile đúng ID)")
    if not d.get("ProvisionsAllDevices"):
        if not isinstance(devices, list) or not devices:
            problems.append("profile không có thiết bị nào (không phải enterprise/all-devices)")
        elif udid and udid.lower() not in {str(x).lower() for x in devices}:
            problems.append(f"UDID {udid} không có trong profile")
    return info


def verify(ipa: Path, bundle_id: str | None, expect: str | None, udid: str | None = None) -> int:
    problems: list[str] = []
    warnings: list[str] = []
    report: dict = {"ipa": str(ipa), "sha256": hashlib.sha256(ipa.read_bytes()).hexdigest()}
    with zipfile.ZipFile(ipa) as z:
        names = z.namelist()
        apps = sorted({m.group(1) for n in names if (m := re.match(r"^(Payload/[^/]+\.app)/", n))})
        if len(apps) != 1:
            print(json.dumps({"error": f"cần đúng 1 .app trong Payload, thấy {apps}"}, ensure_ascii=False))
            return 1
        app = apps[0]
        info = plistlib.loads(z.read(f"{app}/Info.plist"))
        report["bundleId"] = info.get("CFBundleIdentifier")
        report["executable"] = info.get("CFBundleExecutable")
        report["displayName"] = info.get("CFBundleDisplayName") or info.get("CFBundleName")
        if bundle_id and report["bundleId"] != bundle_id:
            problems.append(f"bundle ID {report['bundleId']} khác mong đợi {bundle_id}")

        xctests = sorted({m.group(1) for n in names if (m := re.match(rf"^{re.escape(app)}/PlugIns/([^/]+\.xctest)/", n))})
        report["testBundles"] = xctests
        if not xctests:
            problems.append("không có PlugIns/*.xctest (không phải runner XCTest)")

        main_exec = f"{app}/{report['executable']}"
        top_level_ok = {main_exec, f"{app}/Info.plist", f"{app}/PkgInfo", f"{app}/embedded.mobileprovision"}
        foreign, machos, any_signed = [], [], False
        for n in names:
            if n.endswith("/"):
                continue
            rel = n[len(app) + 1:]
            top = "/" not in rel
            data = z.read(n)
            if ".dSYM/" in rel:  # ký hiệu gỡ lỗi: iPhone không nạp, không ký
                continue
            if is_macho(data):
                deps, kind, cms = load_commands(data)
                any_signed |= kind == "signed"
                machos.append({"path": rel, "signature": kind, "signed": kind == "signed", "_cms": cms})
                bad = sorted(f"{kind} {name}" for kind, name in deps if not dep_allowed(name))
                if bad:
                    foreign.append({"binary": rel, "loads": bad})
                if top and n not in top_level_ok:
                    problems.append(f"file thực thi lạ ở gốc .app: {rel}")
            elif top and n not in top_level_ok and not re.search(r"\.(png|car|plist|strings|nib|storyboardc|lproj)$", rel) \
                    and rel not in ("CodeResources",):
                report.setdefault("unexpectedTopLevelFiles", []).append(rel)
        report["machO"] = machos
        if foreign:
            report["foreignLoads"] = foreign
            problems.append("có binary nạp thư viện ngoài nhóm cho phép (nghi bị chèn dylib)")
        if report.get("unexpectedTopLevelFiles"):
            problems.append("có file lạ ở gốc .app: " + ", ".join(report["unexpectedTopLevelFiles"]))

        has_profile = f"{app}/embedded.mobileprovision" in names
        bundles = sorted({app} | {m.group(1) for n in names if (m := re.match(rf"^({re.escape(app)}/(?:.*/)?[^/]+\.(?:xctest|framework|appex))/", n))})
        sig_missing = [b[len(app) + 1:] or "(runner .app)" for b in bundles if f"{b}/_CodeSignature/CodeResources" not in names]
        unsigned_bins = [f'{m["path"]} ({m["signature"]})' for m in machos if not m["signed"]]
        report["bundles"] = [b[len(app) + 1:] or "(runner .app)" for b in bundles]
        report["xctestBundleIds"] = {}
        for x in xctests:
            try:
                report["xctestBundleIds"][x] = plistlib.loads(z.read(f"{app}/PlugIns/{x}/Info.plist")).get("CFBundleIdentifier")
            except KeyError:
                pass
        has_sig_dir = any("/_CodeSignature/" in n for n in names)
        report["signed"] = has_profile or has_sig_dir
        if expect == "unsigned" and report["signed"]:
            problems.append("mong đợi IPA chưa ký nhưng đã có profile/_CodeSignature")
        if expect == "signed":
            if not has_profile:
                problems.append("thiếu embedded.mobileprovision trong runner .app")
            if unsigned_bins:
                problems.append("binary chưa được ký (công cụ ký bỏ sót): " + ", ".join(unsigned_bins))
            if sig_missing:
                problems.append("bundle thiếu _CodeSignature (thường do bỏ sót xctest/framework): " + ", ".join(sig_missing))
        prof = profile_dict(z.read(f"{app}/embedded.mobileprovision")) if has_profile else None
        team = ((prof or {}).get("TeamIdentifier") or [""])[0]
        if expect == "signed" and team:
            other = [m["path"] for m in machos if m["signed"] and team.encode() not in m["_cms"]]
            if other:
                problems.append(f"binary ký bằng chứng chỉ khác team {team} (bộ ký bỏ sót): " + ", ".join(other))
        for m in machos:
            m.pop("_cms", None)
        if has_profile:
            report["profile"] = check_profile(prof,
                                              report["bundleId"], udid, problems if expect == "signed" else [], warnings)

    report["result"] = "FAIL" if problems else "PASS"
    report["problems"] = problems
    report["warnings"] = warnings
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 1 if problems else 0


def set_info(app: Path, display_name: str, version: str) -> int:
    plist = app / "Info.plist"
    info = plistlib.loads(plist.read_bytes())
    info["CFBundleDisplayName"] = display_name
    info["CFBundleShortVersionString"] = version
    plist.write_bytes(plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
    print(f"Đã đặt CFBundleDisplayName={display_name}, CFBundleShortVersionString={version}")
    return 0


def set_bundle_id(src: Path, dst: Path, base: str) -> int:
    """Đổi bundle ID trên IPA CHƯA KÝ: runner = <base>.xctrunner, test bundle = <base>. Không đụng binary."""
    if not re.fullmatch(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+", base):
        print(f"bundle ID không hợp lệ: {base}", file=sys.stderr); return 2
    if dst.exists():
        print(f"không ghi đè file có sẵn: {dst}", file=sys.stderr); return 2
    with zipfile.ZipFile(src) as zin:
        names = zin.namelist()
        if any("/_CodeSignature/" in n or n.endswith("embedded.mobileprovision") for n in names):
            print("IPA đã ký: đổi Info.plist sẽ làm hỏng chữ ký. Đổi bundle ID trong công cụ ký.", file=sys.stderr); return 2
        apps = sorted({m.group(1) for n in names if (m := re.match(r"^(Payload/[^/]+\.app)/", n))})
        if len(apps) != 1:
            print(f"cần đúng 1 .app trong Payload, thấy {apps}", file=sys.stderr); return 2
        app = apps[0]
        targets = {f"{app}/Info.plist": base + ".xctrunner"}
        for n in names:
            if re.fullmatch(rf"{re.escape(app)}/PlugIns/[^/]+\.xctest/Info.plist", n):
                targets[n] = base
        with zipfile.ZipFile(dst, "x", zipfile.ZIP_DEFLATED) as zout:
            for item in zin.infolist():
                data = zin.read(item)
                if item.filename in targets:
                    info = plistlib.loads(data)
                    print(f"{item.filename}: {info.get('CFBundleIdentifier')} -> {targets[item.filename]}")
                    info["CFBundleIdentifier"] = targets[item.filename]
                    data = plistlib.dumps(info, fmt=plistlib.FMT_BINARY)
                zout.writestr(item, data)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify")
    v.add_argument("ipa", type=Path)
    v.add_argument("--bundle-id")
    v.add_argument("--udid", help="kiểm UDID có trong profile (development/ad hoc)")
    g = v.add_mutually_exclusive_group()
    g.add_argument("--expect-unsigned", action="store_const", const="unsigned", dest="expect")
    g.add_argument("--expect-signed", action="store_const", const="signed", dest="expect")
    s = sub.add_parser("set-info")
    s.add_argument("app", type=Path)
    s.add_argument("--display-name", required=True)
    s.add_argument("--version", required=True)
    b = sub.add_parser("set-bundle-id")
    b.add_argument("src", type=Path)
    b.add_argument("dst", type=Path)
    b.add_argument("--bundle-id", required=True, help="ID gốc, vd com.automationphone.agent")
    a = ap.parse_args()
    if a.cmd == "verify":
        return verify(a.ipa, a.bundle_id, a.expect, a.udid)
    if a.cmd == "set-bundle-id":
        return set_bundle_id(a.src, a.dst, a.bundle_id)
    return set_info(a.app, a.display_name, a.version)


if __name__ == "__main__":
    sys.exit(main())
