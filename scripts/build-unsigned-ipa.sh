#!/usr/bin/env bash
# Build Automation Phone iOS Agent (WebDriverAgent sạch) thành IPA CHƯA KÝ.
# Chạy trên macOS có Xcode. Không ký, không chứa chứng chỉ/khóa, không gửi dữ liệu đi đâu.
#
#   bash scripts/build-unsigned-ipa.sh [thư-mục-output]
#
# Kết quả trong output:
#   AutomationPhoneAgent-<ver>-unsigned.ipa, .sha256, provenance.json, LICENSE-WebDriverAgent.txt
set -euo pipefail

KIT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=../agent.env
source "$KIT_DIR/agent.env"

OUT_DIR="${1:-$KIT_DIR/dist}"
WORK_DIR="${WORK_DIR:-$(mktemp -d)}"
SRC="$WORK_DIR/WebDriverAgent"
DERIVED="$WORK_DIR/derived"
SCHEME=WebDriverAgentRunner
PRODUCTS="$DERIVED/Build/Products/Debug-iphoneos"
IPA_NAME="AutomationPhoneAgent-${AGENT_VERSION}-unsigned.ipa"

[[ "$(uname -s)" == "Darwin" ]] || { echo "Cần macOS + Xcode để build agent iOS." >&2; exit 2; }
command -v xcodebuild >/dev/null || { echo "Không thấy xcodebuild." >&2; exit 2; }
mkdir -p "$OUT_DIR"

echo "==> Lấy WebDriverAgent $WDA_TAG"
git clone --quiet --depth 1 --branch "$WDA_TAG" "$WDA_REPO" "$SRC"
ACTUAL_COMMIT="$(git -C "$SRC" rev-parse HEAD)"
if [[ "$ACTUAL_COMMIT" != "$WDA_COMMIT" ]]; then
  echo "Commit của tag $WDA_TAG là $ACTUAL_COMMIT, khác pin $WDA_COMMIT. Dừng để tránh build nguồn lạ." >&2
  exit 3
fi

echo "==> xcodebuild build-for-testing (không ký, arm64)"
xcodebuild clean build-for-testing \
  -project "$SRC/WebDriverAgent.xcodeproj" \
  -scheme "$SCHEME" \
  -destination "generic/platform=iOS" \
  -derivedDataPath "$DERIVED" \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" \
  ARCHS=arm64 \
  | tee "$WORK_DIR/xcodebuild.log" | grep -E "^(\*\*|error:|warning: .*deprecated)" || true
[[ "${PIPESTATUS[0]}" -eq 0 ]] || { echo "xcodebuild lỗi, xem $WORK_DIR/xcodebuild.log" >&2; exit 4; }

APP="$PRODUCTS/$SCHEME-Runner.app"
[[ -d "$APP" ]] || { echo "Không thấy $APP" >&2; exit 4; }

echo "==> Đóng gói Payload"
STAGE="$WORK_DIR/stage"
mkdir -p "$STAGE/Payload"
# Giống script build-real.sh của Appium: bỏ Frameworks/ cấp runner để XCTest
# lấy thư viện từ Developer Disk Image trên máy thật; giữ WebDriverAgentLib trong PlugIns.
cp -R "$APP" "$STAGE/Payload/"
rm -rf "$STAGE/Payload/$SCHEME-Runner.app/Frameworks"
# Bỏ ký hiệu gỡ lỗi .dSYM: iPhone không dùng; Sideloadly không ký được file DWARF và dừng (code -69/-40).
find "$STAGE/Payload" -name "*.dSYM" -type d -prune -exec rm -rf {} +
python3 "$KIT_DIR/scripts/agent_ipa.py" set-info "$STAGE/Payload/$SCHEME-Runner.app" \
  --display-name "$AGENT_DISPLAY_NAME" --version "$AGENT_VERSION"

rm -f "$OUT_DIR/$IPA_NAME" "$WORK_DIR/default-id.ipa"
(cd "$STAGE" && /usr/bin/zip -qry "$WORK_DIR/default-id.ipa" Payload)
# Đổi bundle ID chỉ ở runner + xctest (WebDriverAgentLib giữ ID riêng, tránh trùng ID trong 1 app)
python3 "$KIT_DIR/scripts/agent_ipa.py" set-bundle-id "$WORK_DIR/default-id.ipa" "$OUT_DIR/$IPA_NAME" --bundle-id "$AGENT_BUNDLE_ID"

echo "==> Kiểm tra IPA (không có dylib lạ, bundle ID đúng, chưa ký)"
python3 "$KIT_DIR/scripts/agent_ipa.py" verify "$OUT_DIR/$IPA_NAME" \
  --bundle-id "$AGENT_BUNDLE_ID.xctrunner" --expect-unsigned

(cd "$OUT_DIR" && shasum -a 256 "$IPA_NAME" > "$IPA_NAME.sha256")
cp "$SRC/LICENSE" "$OUT_DIR/LICENSE-WebDriverAgent.txt"

XCODE_LINE="$(xcodebuild -version | tr '\n' ' ')"
python3 - "$OUT_DIR/provenance.json" <<EOF
import json, sys, hashlib, datetime
ipa = "$OUT_DIR/$IPA_NAME"
json.dump({
  "artifact": "$IPA_NAME",
  "sha256": hashlib.sha256(open(ipa, "rb").read()).hexdigest(),
  "signed": False,
  "runnerBundleId": "$AGENT_BUNDLE_ID.xctrunner",
  "testBundle": "WebDriverAgentRunner.xctest",
  "wda": {"repo": "$WDA_REPO", "tag": "$WDA_TAG", "commit": "$ACTUAL_COMMIT", "license": "BSD-3-Clause"},
  "xcode": "$XCODE_LINE".strip(),
  "builtAtUtc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
  "ci": {"run": "${GITHUB_SERVER_URL:-}/${GITHUB_REPOSITORY:-}/actions/runs/${GITHUB_RUN_ID:-}", "sha": "${GITHUB_SHA:-}"} if "${GITHUB_RUN_ID:-}" else None
}, open(sys.argv[1], "w"), indent=2, ensure_ascii=False)
EOF

echo "==> Xong: $OUT_DIR/$IPA_NAME"
cat "$OUT_DIR/$IPA_NAME.sha256"
