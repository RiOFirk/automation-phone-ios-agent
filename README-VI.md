# Automation Phone iOS Agent — WDA sạch, tự build

Agent iOS tương đương cặp `app-uiautomator(.test).apk` bên Android: là **WebDriverAgent (WDA) mã nguồn mở của Appium** (BSD-3-Clause), build nguyên bản và **không chèn thêm gì**. Khác Panda Helper / AnyLink / mode1pro:

| | Agent này | Panda / AnyLink | mode1pro |
|---|---|---|---|
| Nguồn | Appium WDA `v16.15.3` (commit ghim) | WDA đóng gói lại | WDA/idb đóng gói lại |
| Dylib chèn thêm | Không | `hhhhsd.dylib` (khóa license TimeLock) | `CQx559CDH464.dylib` (BypassTimeLock, hook URL, report ra ngoài) |
| Giới hạn số máy | Không | Có thể bị giới hạn theo license | — |
| Chứng chỉ | Bạn tự ký bằng tài khoản của mình | Enterprise của công ty khác | Enterprise của công ty khác |

Bundle ID runner: `com.automationphone.agent.xctrunner`, test bundle: `WebDriverAgentRunner.xctest`. WDA port 8100, MJPEG port 9100 (mặc định, phần mềm đã dùng).

## Tương thích với Automation Phone (đã đối chiếu source, 26/11/2026)

Mọi route `IosWdaClient` gọi đều có trong WDA `v16.15.3`: `/status`, `/session`, `/source?format=xml`, `/screenshot`, `/window/size`, `/wda/tap`, `/wda/touchAndHold`, `/wda/doubleTap`, `/wda/pressButton`, `/wda/keys`, `/wda/dragfromtoforduration`, `/wda/pressAndDragWithVelocity`, `/wda/apps/launch|terminate|state`, `/wda/activeAppInfo`, `/wda/lock|unlock`, `/wda/setPasteboard|getPasteboard`, `/appium/settings`. Tham số chạm `{x,y}` / `{x,y,duration}` khớp. `/wda/apps/uninstall` không có ở WDA gốc — phần mềm đã chặn sẵn. Không cần alias `/wda/tap1` của Panda.

Chưa kiểm chứng trên iPhone thật. Giới hạn khởi chạy của phần mềm vẫn như Panda (iOS 14–16, cần DDI).

## Build bằng GitHub Actions (không cần máy Mac)

1. Tạo repo **riêng tư** trên GitHub, đưa nội dung thư mục này lên gốc repo; chuyển `github/workflows/build-ios-agent.yml` thành `.github/workflows/build-ios-agent.yml`. Repo chỉ chứa bộ kit này, **không chứa source Automation Phone**.
2. Tab **Actions** → *Build Automation Phone iOS Agent (unsigned)* → **Run workflow** (~10–20 phút, runner `macos-15`, Xcode 16.4).
3. Tải artifact `AutomationPhoneAgent-1.0.0-unsigned`: IPA chưa ký, `.sha256`, `provenance.json` (tag/commit WDA, Xcode, link lần chạy), `LICENSE-WebDriverAgent.txt`.

Build trên máy Mac có Xcode: `bash scripts/build-unsigned-ipa.sh dist`.

## Sau khi bạn ký

Ký cả runner và `PlugIns/WebDriverAgentRunner.xctest` (kèm `WebDriverAgentLib.framework`) bằng chứng chỉ + profile của bạn. Nếu bộ ký đổi bundle ID thì ghi lại ID mới. Kiểm tra bản đã ký:

```
python3 scripts/agent_ipa.py verify AutomationPhoneAgent-signed.ipa --expect-signed --bundle-id <bundle-id-sau-khi-ký>
```

`PASS` = không có dylib lạ, đúng bundle ID, có chữ ký + profile (in Team/hạn profile). Trong Automation Phone: *Cài iOS & Điều khiển* → *Chọn IPA đã ký lại / IPA khác* → nhập bundle ID runner và `WebDriverAgentRunner.xctest` ở mục nâng cao.

## Tệp

- `agent.env` — thông số ghim (tag/commit WDA, bundle ID, Xcode).
- `scripts/build-unsigned-ipa.sh` — build + đóng gói + kiểm tra + provenance. Dừng nếu commit của tag khác pin.
- `scripts/agent_ipa.py` — kiểm tra IPA (dylib lạ, bundle ID, trạng thái ký) và đặt tên hiển thị.
- `scripts/test_agent_ipa.py` — test tự chứa cho công cụ kiểm tra (chạy trong CI trước khi build).
- `github/workflows/build-ios-agent.yml` — workflow GitHub Actions.
