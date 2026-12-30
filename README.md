<div align="center">

# ShadowSpace

**台灣用語友善的 macOS 代理工具：選單列常駐、SwiftUI 介面、支援原生與完整引擎雙路線**

![platform](https://img.shields.io/badge/macOS-14%2B-blue)
![license](https://img.shields.io/badge/license-GPL--3.0-green)
![swift](https://img.shields.io/badge/Swift-6-orange)

</div>

ShadowSpace 是一款 Shadowrocket 風格的 macOS 代理工具。它保留簡單的一鍵連線體驗，以 Developer ID 簽章與 Apple 公證的 DMG 對外發佈，並內建兩種可在「設定」隨時切換的代理引擎：

| 引擎 | 用途 | 技術 |
|---|---|---|
| `sing-box（完整）` | 需要完整協議、TUN、系統代理控制、GeoIP / Geosite 與 DNS 分流 | 內嵌官方 sing-box 核心；XHTTP 等新型節點由同樣內嵌的官方 Xray 核心連線 |
| `原生` | 純 Apple 框架、不依賴外部核心，啟動輕量，具抗封鎖能力 | `ShadowCore`（SS / SS-2022 / Trojan / VLESS，含 REALITY / XTLS Vision / 自建 TLS 1.3 指紋 / UDP） |

<div align="center">
<img src="docs/screenshot-main.png" width="560" alt="ShadowSpace 主視窗">
</div>

[建置規則](Makefile) · [套件設定](Package.swift) · [測試](Tests) · [封裝說明](PACKAGING.md)

## 只想看備份會改到哪些資料

以下是目前原始碼的介面。已安裝的舊版若只有「匯入備份…」按鈕，選檔後可能直接覆寫，請勿用它試看。

1. 在「設定 → 進階」選「預覽並匯入備份…」，挑選先前從 ShadowSpace 匯出的本機 JSON。
2. 對照「目前」與「還原後」的節點、訂閱、群組及規則數量，並檢查自動連線和訂閱排程更新是否改變。即使筆數相同，「比對」欄仍會標出內容不同的類別。完整設定包含上方兩個開關，模式與選取項目另外比對。
3. 只想確認就按「取消」或 Esc。這個預覽不會寫入設定、連線、更新訂閱或下載引擎。原本已執行的服務和背景排程仍會繼續。

<img src="images/backup-review.png" width="500" alt="以合成資料示範備份預覽，群組同為一筆但比對結果不同，訂閱由零筆變成一筆，自動連線由關閉變成開啟。尚未勾選確認，覆寫按鈕無法按下。">

比對以本機解讀的備份為準，順序、識別碼或儲存的設定不同都可能造成差異。畫面只標出哪些類別不同，不列出名稱、密碼、訂閱網址或識別碼。

要還原前，請先匯出目前的備份並妥善保管。檔案可能含密碼、識別碼和訂閱網址，請勿貼到公開 issue。只有在「未連線」狀態，勾選覆寫確認後才能按「覆寫並還原」。還原會取代現有資料、模式、選取項目與設定。舊備份若缺少部分欄位，這些內容會清空或重設。若備份開啟了自動連線或排程更新，之後可能產生網路活動。

### 其他匯入入口

| 操作 | 實際影響 |
| --- | --- |
| 在「手動貼上」視窗輸入文字，尚未按「匯入」 | 只編輯輸入框。取消即可放棄。 |
| 按下「匯入」、從剪貼簿直接匯入或掃描 QR | 會處理資料並可能寫入。重複項目可能略過或更新，沒有選取項目時可能選取第一筆。更新已連線中的項目可能重新套用設定。 |
| 匯入訂閱網址 | 會向該來源發出請求。只想離線檢視時，請留在本機備份預覽。 |

#### 重複貼上時會發生什麼？

手動匯入先比對名稱、伺服器、連接埠、協定、內附憑證與 VLESS Vision 狀態。這六項相同時會保留已有的節點。同一批資料也只收第一筆。若整批都是重複節點，且沒有其他項目或訂閱錯誤，會看到「略過重複節點」。

| 更動 | 手動匯入的結果 |
| --- | --- |
| 只改密碼或帳號識別碼 | 比對欄位沒變，舊設定會保留。要換帳號資料請直接編輯原節點。 |
| 只改名稱 | 新名稱沒有其他相符項目時會新增一筆。 |
| 舊節點缺少 Vision 設定或內附憑證 | 只有下列相容情形會原地更新。無法唯一對應時會新增，已有完整相同項目時先略過。 |

相容更新只處理手動建立的舊節點。VLESS 由空白流量設定補上 Vision 時，除了內部 ID、中轉與該設定外，其餘資料都要相同。Hysteria 2 補上憑證時，需啟用驗證、密碼非空，且密碼、SNI 與其他比對欄位相符。兩者都需恰好一筆符合，原 ID 和中轉設定會沿用。

訂閱更新有自己的帳號配對規則。從備份還原則會取代整份設定，請先看預覽。

## 下載

到 **[Releases](https://github.com/voidful/shadowspace/releases)** 下載最新 `.dmg`，拖進「應用程式」即可。直發版使用 Developer ID 簽章與 Apple 公證，第一次開啟應可通過 Gatekeeper。

## 功能

### 共用體驗

- 一鍵連線：首頁大圓鈕，連線與中斷狀態清楚
- 三種模式：規則、全域、直連
- 匯入：節點分享連結、base64 訂閱、**Clash / Clash.Meta YAML 訂閱**、sing-box JSON、剪貼簿、**URL scheme（`shadowspace://`）**與**剪貼簿 QR 掃描**
- 節點管理：手動新增、編輯、複製分享連結、QR Code 匯出
- **代理群組**：手動選擇與自動測速（urltest）群組，可調測試網址、間隔、容差與大量節點並行數
- **節點鏈 / Relay**：先經中轉節點再落地（`detour`）
- 分流規則：網域後綴 / 關鍵字 / 完整網域、IP CIDR、GeoIP、Geosite、程序名稱，策略可選代理、直連、拒絕
- **Rule Providers**：可訂閱的遠端規則集（`.srs`）
- 訂閱管理：剩餘流量、到期日、面板公告、一鍵更新、定時自動更新、可調拉取 User-Agent；支援 3x-ui 的裝置數限制（HWID）
- **即時流量圖**：上傳 / 下載速率折線圖與本次用量統計
- **Kill switch 防洩漏**：引擎意外停止時保留系統代理擋住流量外洩
- **自動連線 On-demand**：偵測到網路就自動連上
- **設定備份 / 匯出**與**原始 sing-box 設定檢視**
- **自動更新檢查**（GitHub Releases）
- **多語系**：繁體中文與英文介面（隨系統語言）
- 選單列常駐：快速連線、切換模式、切換節點、查看流量
- 本機資料：設定與節點存在 `~/Library/Application Support/ShadowSpace/`

### 原生引擎

- 使用純 Apple 框架（Network.framework / CryptoKit / CommonCrypto）實作的 `ShadowCore`，不依賴外部代理核心
- 支援 Shadowsocks、**Shadowsocks-2022（`2022-blake3-aes-*`）**、Trojan、VLESS、SOCKS5
- 支援 TCP、TLS、WebSocket / WSS，以及 **SOCKS5 UDP ASSOCIATE + UDP relay**（QUIC / DNS 等）
- **抗封鎖 / 抗偵測**：自建 TLS 1.3 客戶端，把 ClientHello 偽裝成瀏覽器指紋（macOS 26+ 送後量子 X25519MLKEM768），
  並原生支援 **REALITY**（抗主動探測）與 **XTLS Vision**（藏 TLS-in-TLS 特徵）
- **TLS 分片（抗封鎖）**：把 TLS ClientHello 切段送出，干擾 DPI 的 SNI 偵測
- 不支援 VMess、Hysteria2、TUIC、WireGuard、XHTTP、TUN、GeoIP / Geosite 與 DoH / DoT 分流（請改用 sing-box 引擎）

更多原生核心細節見 [Sources/ShadowCore/README.md](Sources/ShadowCore/README.md)。

### sing-box 完整引擎

- 支援 Shadowsocks、VMess、VLESS（含 Reality）、Trojan、Hysteria2（含 Gecko 混淆與連接埠跳躍）、TUIC、**AnyTLS**、SOCKS5、WireGuard
- **支援 3x-ui 3.13 產生的節點**：XHTTP（含上下行分離與 XMUX）、mKCP、MASQUE、VLESS 加密、REALITY ML-DSA-65、FinalMask 與憑證指紋（`pinSHA256`）。這些節點由官方 Xray 核心連線，分流、DNS、TUN 與中轉照常可用
- 支援 TUN / 增強模式，可接管終端機、Docker 等不吃系統代理的流量
- 可自動設定系統代理，也可手動指向 `127.0.0.1:7890`
- 支援 GeoIP / Geosite、程序名稱規則、**Rule Providers（可訂閱規則集）**、一鍵廣告阻擋
- 支援遠端 / 直連 DNS 分流，包含 DoH、DoH3 與 DoT
- **Tailscale 私有組網**：MagicDNS、子網路路由與 Exit Node，可安全存取家中電腦、NAS 與私有服務
- **Kill switch**：引擎意外停止時保留系統代理，避免流量直連外洩
- 發佈版已內嵌核心與常用分流規則；自行編譯且沒有內嵌時，第一次連線會自動下載官方核心並核對雜湊值

## 系統需求

- macOS 14 Sonoma 以上；[Releases](https://github.com/voidful/shadowspace/releases) 的版本只支援 Apple 晶片
- 編譯需要 Xcode 或 Command Line Tools

## 快速開始

```bash
make setup
make run
```

`make setup` 會下載 sing-box 與 Xray 核心、編譯並打包 `.app`。如果只想跑開發版：

```bash
make dev
```

第一次使用：

1. 複製你的節點分享連結或訂閱網址。
2. 開啟 ShadowSpace，點「從剪貼簿匯入」。
3. 回首頁選節點與模式，按下連線按鈕。

可在「設定」切換代理引擎：

- `原生`：預設引擎，純 Swift / Apple framework，適合 SS / SS-2022 / Trojan / VLESS（含 REALITY、XTLS Vision、自建 TLS 1.3 指紋與 UDP），強化抗封鎖能力。
- `sing-box（完整）`：完整協議與 TUN 能力，適合需要 VMess、Hysteria2、TUIC、WireGuard、XHTTP、TUN 或 GeoIP / Geosite 的使用者。

## 常見問題

**原生引擎和 sing-box 引擎差在哪？**  
原生引擎用純 Apple 框架實作、不依賴外部核心，除 SS / Trojan / VLESS / SOCKS5 外，還自建 TLS 1.3（偽裝瀏覽器指紋）並支援 REALITY、XTLS Vision、Shadowsocks-2022 與 UDP，具備抗主動探測 / TLS-in-TLS 偵測的抗封鎖能力；sing-box 引擎功能最完整，額外含 TUN、VMess、Hysteria2、TUIC、WireGuard、XHTTP 與 GeoIP / Geosite 分流。

**第一次連線很慢？**  
自行編譯、又沒有先用 `make engine` 內嵌核心時，首次連線會先下載核心。[Releases](https://github.com/voidful/shadowspace/releases) 的版本已經內嵌核心與常用分流規則，不需要另外下載。

**連不上新版 Xray / 3x-ui 的 REALITY 節點？**  
Xray 26.10.31 起，REALITY 伺服器只接受帶有後量子金鑰交換（X25519MLKEM768）的客戶端。請更新到 ShadowSpace 0.8.0 以上；使用原生引擎時需要 macOS 26 以上，較舊的 macOS 請改用 sing-box 引擎。

**哪些 3x-ui 節點不能用？**  
AmneziaWG（`vpn://`）請用 AmneziaVPN。MTProto（`tg://proxy`）是 Telegram 專用代理，請直接在 Telegram 開啟。XDRIVE 在 3x-ui 中沒有分享連結，無法匯入。

**設定系統代理失敗？**  
修改網路設定需要管理員帳號。也可以關掉「連線時自動設定系統代理」，手動把 HTTP / SOCKS 代理指到 `127.0.0.1:7890`。

**為什麼 GitHub 版選了原生引擎，macOS 沒出現 VPN 或網路擴充功能？**

GitHub DMG 的原生引擎開啟本機 HTTP／SOCKS 代理。開啟「連線時自動設定系統代理」後，使用 macOS 系統代理的 App 會走這個入口。這個模式不會安裝 NetworkExtension 或新增 VPN 設定。

若要讓終端機等不使用系統代理的 App 也能分流，可在「設定 → 引擎」點選「切換至 sing-box 並啟用 TUN」。回到首頁連線，並依 macOS 提示完成管理員授權。TUN 會建立虛擬網卡，在 macOS 的 VPN 清單中不會新增設定。全域模式下，網站的網域查詢也會改走 VPN（規則模式只有中國網站仍問直連 DNS），中斷後自動還原；路由器自訂的區網名稱（例如 `nas.lan`）這時會查不到，請改用 IP 位址。

旅館、機場的 Wi-Fi 需要登入時，先切到「直連」，開 <http://captive.apple.com> 完成登入，再切回原本的模式。登入後仍連不上，到「設定」把「直連 DNS」改成「系統解析」，再重新連線。

App Store 建置使用 Apple NetworkExtension 透明代理。該建置需以對應的 entitlement 簽署，首次連線時請允許 macOS 加入 ShadowSpace 的代理設定。

**如何使用 [hy2vpn](https://github.com/joshhu/hy2vpn) 產生的雙線路設定？**

在 GitHub 版選「節點 → 新增 → 匯入 sing-box JSON…」，開啟 `client/sing-box-client.json`。在「設定 → 引擎」選「sing-box（完整）」。在節點清單選 `home-reality` 走 VLESS + XTLS Vision + REALITY（TCP），選 `home-hy2` 走 Hysteria 2（UDP）。兩者是可切換的獨立節點。App Store 版的原生引擎不支援 Hysteria 2。

ShadowSpace 只取出節點，保留 Hysteria 2 的內嵌 PEM 憑證。DNS、TUN 和分流規則由 ShadowSpace 管理。含 `pinSHA256` 的分享連結也可以直接匯入。

**訂閱匯入失敗？**  
支援 base64 節點清單、Clash / Clash.Meta YAML 與 sing-box JSON，會依內容自動判型。若仍失敗，可到「設定 → 訂閱」調整拉取 User-Agent 再試（機場常依 UA 回傳不同格式）。

## 專案結構

```text
Sources/
├── ShadowCore/                       # 純 Apple framework 原生代理核心
├── ShadowSpace/                      # App 進入點
├── ShadowSpaceKit/                   # SwiftUI UI、AppState、設定與引擎橋接
└── shadow-demo/                      # ShadowCore smoke test executable

Tests/
├── ShadowCoreTests/
└── ShadowSpaceKitTests/

scripts/
├── fetch-engines.sh
├── sign.sh
├── make-dmg.sh
└── notarize.sh
```

## 開發

```bash
swift test
make dev
make app
make engine
```

常用命令：

- `swift test`：單元測試
- `make dev`：直接執行開發版
- `make app`：打包 `build/ShadowSpace.app`
- `make engine`：下載 sing-box、Xray 與常用分流規則到 `vendor/`，供打包時內嵌

## 發佈

直發版使用 **Developer ID 簽章 + Apple 公證 + DMG**。完整步驟見 [PACKAGING.md](PACKAGING.md)。

```bash
make engine
make release SIGN_IDENTITY="Developer ID Application: 你的名字 (TEAMID)"
```

完成後會產出 `build/ShadowSpace-<版本>.dmg`。不帶 `SIGN_IDENTITY` 時會使用 ad-hoc 簽章，僅適合本機測試，不能拿來對外發佈。

## 路線圖

- [x] 原生 ShadowCore 引擎
- [x] sing-box 完整引擎
- [x] TUN / 增強模式
- [x] 規則編輯器與一鍵廣告阻擋
- [x] 連線檢視器
- [x] 節點編輯、分享連結與 QR Code 匯出
- [x] DNS 自訂與訂閱自動更新
- [x] 代理群組、節點鏈 / Relay
- [x] Rule Providers（可訂閱規則集）
- [x] Clash / Clash.Meta YAML 訂閱
- [x] 即時流量圖、Kill switch、自動連線 On-demand
- [x] 設定備份 / 匯出、URL scheme、剪貼簿 QR 掃描匯入
- [x] TLS 分片（原生引擎）、AnyTLS（sing-box）
- [x] Tailscale / MagicDNS / Exit Node 與 DNS over HTTP/3
- [x] 多語系 UI（繁中 / 英文）
- [x] 自動更新檢查（GitHub Releases）
- [x] 3x-ui 3.13 新協議（Xray 核心）
- [ ] Sparkle 靜默自動安裝（需簽章環境 / appcast）
- [ ] 全域快捷鍵

## 授權

本專案以 **[GPL-3.0](LICENSE)** 釋出。

sing-box 引擎使用 [sing-box](https://github.com/SagerNet/sing-box)（GPLv3）作為獨立、未修改的子程序；二進位檔來自官方 GitHub Releases，發佈版可內嵌於 `.app`。[Xray-core](https://github.com/XTLS/Xray-core)（MPL-2.0）以相同方式使用。分流規則集來自 [sing-geosite](https://github.com/SagerNet/sing-geosite) 與 [sing-geoip](https://github.com/SagerNet/sing-geoip)。

原生引擎以 `ShadowCore`（純 Apple 框架）實作，不使用 `sing-box`、Xray 或其他外部核心。
