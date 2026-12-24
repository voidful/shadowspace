# 變更紀錄

版本依語意化版本（SemVer）。

## v0.8.0（build 15）

### 新增
- **支援 3x-ui 3.13 的新節點**：XHTTP（含上下行分離與 XMUX）、mKCP、MASQUE、VLESS 加密、REALITY ML-DSA-65、FinalMask、HTTPUpgrade，以及 Hysteria 2 的 Gecko 混淆與連接埠跳躍。sing-box 不支援的節點由內嵌的官方 Xray 核心連線，分流、DNS、TUN 與中轉照常可用。
- **憑證指紋**：含 `pinSHA256` 的 Hysteria 2 與 TLS 節點可以直接匯入，不必再改用 JSON。
- **3x-ui 訂閱**：支援裝置數限制（HWID）、面板公告與訂閱名稱。裝置識別碼是隨機產生的，只有面板要求時才會送出，而且每個面板收到的都不同。
- 節點編輯器可以修改 XHTTP 等節點的進階參數。

### 修正
- **連不上新版 Xray 的 REALITY 伺服器**：Xray 26.10.31 起要求後量子金鑰交換（X25519MLKEM768）。原生引擎在 macOS 26 以上已支援；較舊的 macOS 請改用 sing-box 引擎。
- **規則檔下載不到就無法連線**：常用分流規則改為隨 App 內嵌，更新時經由代理下載。GitHub 連不上時也能正常啟動。
- **更新 App 後仍在用舊核心**：現在一律使用版本最新的核心，不會再被以前下載過的舊版蓋過。
- 加密方式設為自動的 VMess + TLS 節點連不上新版 Xray 伺服器。
- 更新訂閱後，選取的節點、群組成員與中轉設定不會因為節點改名而遺失。

### 改善
- sing-box 核心更新為 1.14.11，新增 Xray 核心 26.12.22；自動下載的核心會核對官方雜湊值。

## v0.7.0（build 14）

- 節點頁可選取或貼上 sing-box 客戶端 JSON。匯入 hy2vpn 設定後可切換 VLESS + XTLS Vision + REALITY 與 Hysteria 2；DNS、分流與 TUN 沿用 ShadowSpace 的設定。
- Hysteria 2 會保留內嵌的自簽憑證。舊手動節點重新匯入時可補上憑證。只有整張憑證指紋（`pinSHA256`）的分享連結不會降級成略過驗證，請改用內含憑證的 JSON。
- 首頁依實際連線顯示本機代理、系統代理或 TUN。GitHub 版可在引擎設定中切換到 sing-box 並啟用 TUN。

## v0.6.1

### 修正
- **舊版 Shadowrocket VLESS 匯入**：支援 Base64 包裝的 `auto:UUID@host:port` authority，以及 `remarks`、`tls=1`、`peer`、`xtls=2`、`pbk`、`sid` 等舊式欄位；`xtls=2` 會正確映射為 `xtls-rprx-vision`，Reality 公鑰與 Short ID 不再於匯入時遺失。
- **舊式傳輸欄位**：相容 `obfs=websocket`、`obfsParam` 與 `path`，同時拒絕破損或缺少端點的 Base64 VLESS 內容。
- **Vision 節點重新匯入**：同一個手動 VLESS 節點可透過分享連結補上 `xtls-rprx-vision`，並保留既有節點 ID、群組關聯與中轉設定。

## v0.6.0

### 新增
- **Tailscale 私有組網**：sing-box 完整引擎可直接加入 tailnet，支援 MagicDNS、子網路路由、Exit Node、自訂控制伺服器與無金鑰登入流程。
- **DNS over HTTP/3**：遠端與直連 DNS 新增 `h3://` 設定與 Google／Cloudflare DoH3 預設值，並以獨立 bootstrap resolver 避免加密 DNS 網域解析循環。
- **ClientHello 指紋選項**：補齊 Android、360、QQ、random 與 randomized 等 sing-box uTLS 指紋。
- **大型群組測速調校**：可設定 HTTPS 測試網址、自動重測間隔、切換容差與 1–64 路批次並行數；自動最快群組加入 idle timeout，減少閒置資源與延遲抖動造成的頻繁換線。

### 修正
- 原生引擎連線時，手動測速會正確使用 TCP 握手，不再誤呼叫未啟動的 sing-box API。
- **介面卡頓**：日誌、活躍連線與流量統計改為獨立且批次發布；大量節點匯入／訂閱刷新只發布一次，去重與清單分組改為線性處理，QR 辨識、分享內容解析、sing-box 設定生成及狀態寫檔移出主執行緒；大量節點測速合併更新，設定文字輸入延遲存檔，避免高流量或大型訂閱讓整個主視窗反覆重繪。
- **連線後操作卡頓**：系統代理的 `networksetup` 指令改由背景序列控制器執行；網路事件加入防抖，且相同網路服務與代理設定不再重複清除／套用，避免主執行緒被數秒的子程序等待完全鎖住。

## v0.5.0

### 新增
- **全域選單命令與 ⌘ 快速鍵**：⌘K 連線/取消、⌘T 測延遲、⌘R 更新訂閱、⌘1–⌘6 切換分頁、⌘, 開設定；App 常駐選單列時命令會自動開啟/聚焦主視窗。
- **節點清單搜尋與排序**：可依名稱或伺服器搜尋，並依延遲由低到高排序（上百節點的訂閱更好操作）。
- **連線檢視可排序**：連線分頁表格欄位（目標/規則/節點/上下傳/時間）可點標題排序，預設依下載量。
- **連線中可取消**：連線過程（尤其首次下載核心引擎）可再按一次取消，不再被鎖在轉圈狀態。
- **單一節點測延遲**：節點右鍵可只測該節點延遲。
- **手動編輯節點可直接刪除**：編輯節點表單新增刪除鈕。

### 改善
- **設定即時套用防抖**：連續調整多個設定時合併成一次重連並顯示「正在套用設定…」，不再每改一項就重連一輪。
- **匯入回饋**：貼上多行內容時，無法辨識的行會提示「另有 N 行無法辨識」而非無聲消失；貼上匯入失敗會就地顯示錯誤並保留輸入。
- **刪除訂閱／群組前確認**：避免一鍵誤刪整包節點。
- **無障礙**：首頁電源鈕、模式切換、規則列開關補上 VoiceOver 標籤與滑鼠提示。
- **原生引擎規則提示**：原生引擎下不支援的內建規則／GeoIP／Geosite 會明確標示，避免誤以為已生效。
- **文案**：更新原生引擎支援範圍說明（REALITY／XTLS Vision 已支援）、統一術語與匯入格式說明，修正殘留簡體字。

### 修正
- **日誌自動捲動**：超過 800 行後自動捲動失效的問題已修復。
- **分享連結／QR 往返**：VLESS／Trojan 的 ALPN、Clash 訂閱的 uTLS 指紋（`client-fingerprint`）不再於匯入/分享時遺失。
- **Hysteria2 匯入**：統一 `insecure` 別名（`allowInsecure`／`allow_insecure`），修正收不到「允許不安全憑證」設定。
- **設定持久化**：節點/訂閱/規則/群組補上防禦性解碼，未來新增欄位不會讓舊設定檔整包失效；狀態改為原子寫入，寫檔失敗會記錄而非無聲吞掉。
- **啟動穩定性**：修正自動連線可能與殘留代理清理搶跑、導致「連上卻不走代理」的競態；啟動副作用移出初始化以免卡第一幀。
- **備份匯出／匯入**：失敗時明確報錯，不再假成功。
- **App Store 版建置**：修正一項長期無法編譯的問題。

### 內部
- 大規模重構：即時流量統計獨立成 store（停止每秒重繪整個 App），匯入解析、設定綁定、出口選單、設定頁等抽出共用元件與純函式，並補上多項單元測試（共 160 項全綠）。

## v0.4.2

### 修正
- **原生 XTLS Vision（`flow=xtls-rprx-vision`）完整可用**：修復切換後資料流損毀、HTTP/2 與大檔傳輸失敗的問題。
  XTLS Vision 在偵測到內層 TLS 握手完成後，會切換為 **TLS splice**——之後兩個方向都裸傳內層 TLS record、
  繞過外層 TLS（避免雙重加密）。先前原生實作在切換後仍以外層 TLS 讀寫，導致上行/下行資料錯位（外層解密
  失敗、內層 record MAC 錯誤），表現為「HTTP/1.1 小回應僥倖可用、HTTP/2 與大檔下載/上傳全損」。現已在自建
  TLS 1.3 上實作**對稱 splice**（切 Direct 後改讀/寫原始 TCP），vision 節點恢復由原生引擎處理。
  已對本機與真實節點逐 byte 驗證：h1/h2、雙向 128 KB、108 KB 檔上傳下載皆無誤。vision 一律走 nativeTLS
  （splice 依賴自建 TLS，Apple `NWProtocolTLS` 無法配合）。

## v0.4.1

### 修正
- **修復連上 VLESS XTLS Vision（`flow=xtls-rprx-vision`）節點後所有流量損毀、系統網路卡死（「打開就當機」）的問題**：
  原生引擎的 Vision 實作尚未對真機驗證、會破壞資料流，已暫停用。改為在連線時，原生引擎不支援的節點
  （XTLS Vision / Hysteria2 / TUIC 等）自動改用 sing-box 引擎，避免「連上卻通不了」。原生支援的節點
  （ws / SS / SS-2022 / Trojan / flow-less REALITY）仍走原生引擎。

## v0.4.0

### 新增（原生引擎抗封鎖堆疊，純 Apple 框架、零 sing-box）
- **自建 TLS 1.3 客戶端**：以 CryptoKit 在原始 TCP 上實作可控 ClientHello 的 TLS 1.3，
  取代不可自訂握手的 `NWProtocolTLS`，把外層握手偽裝成瀏覽器指紋；macOS 26+ 送現代 Chrome
  的後量子 X25519MLKEM768 混合金鑰。金鑰排程對 RFC 8448 測試向量逐 byte 驗證。原生引擎
  預設對 Trojan / VLESS 的 TCP+TLS 啟用（可於設定關閉），並提供指紋選擇（Chrome/Safari…）。
- **REALITY**：原生支援 VLESS REALITY（authKey 衍生、session_id 認證封裝、HMAC-SHA512 憑證
  驗證），抗主動探測。
- **XTLS Vision**：原生支援 `flow=xtls-rprx-vision`（padding / TLS-in-TLS 過濾 / direct 切換），
  打散內層握手的長度與時序特徵。（v0.4.1 因互通問題暫停用；v0.4.2 補上 TLS splice 後恢復原生處理。）
- **Shadowsocks-2022**：原生支援 `2022-blake3-aes-128/256-gcm`（TCP 與 AES 系 UDP），含純 Swift
  BLAKE3（對官方測試向量驗證）。
- **原生 UDP 子系統**：SOCKS5 UDP ASSOCIATE 入站 + UDP relay，支援 Direct 與 SS-2022 UDP 出站，
  讓原生引擎可代理 UDP（QUIC/HTTP3、DNS 等）。
- sing-box 引擎：TLS 節點未指定指紋時預設套用 uTLS `chrome`，對齊 Shadowrocket 的抗指紋作法。

## v0.3.2

### 修正
- **原生引擎自迴圈根治**：原生引擎的出站連線不再遵循系統代理（`preferNoProxies`），
  避免「系統代理指向引擎自己 → 出站被繞回引擎」造成的連線後完全沒網路。比先前
  只把節點主機加進 bypass 的修補更徹底，direct／規則模式命中直連的流量也不再迴圈。
- **VPN 開關殘留修正**：系統代理只設在主要網路服務，不再污染 Tailscale／Surfshark
  等其他服務，且關閉時徹底還原（清掉本機代理與 bypass 例外清單）；網路切換時代理
  跟著主要服務搬。
- **啟動校正**：上次強制結束／閃退若殘留系統代理或孤兒引擎，啟動時自動清除，回到
  乾淨的未連線狀態；啟動引擎前先清孤兒程序，避免埠衝突導致開不起來。

## v0.2.1

### 新增
- 原生引擎的 NetworkExtension 透明代理補上 UDP flow 與 DNS 分流處理。
- ShadowCore 新增 datagram session 介面，Direct outbound 可做 UDP 直連，為透明代理 DNS / UDP 路徑鋪路。

### 改進
- NetworkExtension 透明代理改用共享設定目錄與 tunnel payload 啟動流程，與 sing-box / 系統代理流程分離。
- 設定頁版本改讀取 bundle metadata，之後發版不需同步硬編碼版本字串。

## v0.2.0

功能對齊 Shadowrocket 核心能力，維持簡潔的分頁式介面。

### 新增
- **TUN／增強模式**：虛擬網卡接管全部流量（含終端機、Docker 等不吃系統代理的程式）。連線時輸入一次管理員密碼；以哨兵檔案＋看門狗管理 root 引擎，中斷或 App 閃退都不殘留程序。
- **分流規則編輯器**：網域後綴／關鍵字／完整網域／IP 區段／GeoIP／Geosite／程序名稱，策略可選代理／直連／拒絕，可拖曳排序。
- **一鍵廣告阻擋**：AdGuard 網域清單，所有模式皆生效。
- **連線檢視器**：即時顯示每條連線的目標、命中規則、出口節點與流量，可單條或全部中斷。
- **節點手動新增／編輯表單**，依協議動態顯示欄位。
- **分享節點**：複製分享連結、產生 QR Code。
- **DNS 自訂**：遠端／直連 DNS 分流，支援 DoH 與 DoT。
- **訂閱定時自動更新**（6／12／24 小時）。
- **選單列 VPN 狀態**：圖示三態（已連線／連線中／未連線），下拉面板顯示模式、節點與即時流量。
- **App 圖示**（火箭穿越星空）。

### 改進
- 延遲測試：連線中改用引擎做真實 URL 測試，未連線時用 TCP。
- 首頁加上本次連線流量總量。
- 設定檔向後相容，升級不丟失既有節點與設定。

## v0.1.0

- 首個版本：一鍵連線、三種模式（規則／全域／直連）、系統代理自動設定。
- 協議：Shadowsocks、VMess、VLESS（含 Reality）、Trojan、Hysteria2、TUIC、SOCKS5。
- 訂閱與分享連結匯入、TCP 延遲測試、即時流量、選單列常駐。
- 首次連線自動下載 sing-box 核心。
