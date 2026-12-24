import CryptoKit
import Foundation

/// 抓取與解析訂閱連結（base64 節點清單格式）。
enum SubscriptionManager {

    /// 預設拉取 User-Agent。機場常依 UA 決定回傳格式，送 sing-box 可拿到最完整的設定。
    static let defaultUserAgent = "sing-box/1.14.11"

    enum SubError: LocalizedError {
        case badURL
        case fetchFailed(String)
        case noNodes

        var errorDescription: String? {
            switch self {
            case .badURL: return "訂閱連結格式不正確"
            case .fetchFailed(let msg): return "訂閱下載失敗：\(msg)"
            case .noNodes: return "訂閱內容解析不到任何節點（支援 base64 分享連結、sing-box JSON、Clash YAML）。可到「設定 → 訂閱」調整 User-Agent 再試。"
            }
        }
    }

    struct FetchResult {
        var nodes: [ProxyNode]
        var userInfo: String?
        var suggestedName: String?
        var announcement: String?
    }

    /// deviceID 只有在面板回報「有裝置數限制」時才會送出（見 deviceHeaders）。
    static func fetch(urlString: String, userAgent: String = defaultUserAgent,
                      deviceID: String? = nil) async throws -> FetchResult {
        guard let url = URL(string: urlString.trimmingCharacters(in: .whitespacesAndNewlines)),
              let scheme = url.scheme, ["http", "https"].contains(scheme.lowercased()) else {
            throw SubError.badURL
        }
        var req = URLRequest(url: url)
        // 機場常依 User-Agent 決定回傳格式（base64 分享連結 / sing-box JSON / Clash YAML）
        req.setValue(userAgent.isEmpty ? defaultUserAgent : userAgent, forHTTPHeaderField: "User-Agent")
        req.timeoutInterval = 20

        var (data, http) = try await load(req)
        if let deviceID, let host = url.host, requiresDeviceID(http) {
            for (field, value) in deviceHeaders(deviceID: deviceID, host: host) {
                req.setValue(value, forHTTPHeaderField: field)
            }
            (data, http) = try await load(req)
        }
        guard http.statusCode == 200 else {
            throw SubError.fetchFailed(deviceRejection(http) ?? "HTTP \(http.statusCode)")
        }
        guard let text = String(data: data, encoding: .utf8) else {
            throw SubError.fetchFailed("回應內容無法解碼")
        }

        let nodes = parseContent(text, data: data)
        guard !nodes.isEmpty else { throw SubError.noNodes }

        let userInfo = http.value(forHTTPHeaderField: "subscription-userinfo")

        // 訂閱名稱：profile-title > content-disposition 檔名 > 主機名
        let name = headerText(http.value(forHTTPHeaderField: "profile-title"))
            ?? http.value(forHTTPHeaderField: "content-disposition").flatMap(filename(fromContentDisposition:))
            ?? url.host
        return FetchResult(nodes: nodes, userInfo: userInfo, suggestedName: name,
                           announcement: headerText(http.value(forHTTPHeaderField: "announce")))
    }

    private static func load(_ req: URLRequest) async throws -> (Data, HTTPURLResponse) {
        do {
            let (data, response) = try await URLSession.shared.data(for: req)
            guard let http = response as? HTTPURLResponse else { throw SubError.fetchFailed("伺服器無回應") }
            return (data, http)
        } catch let error as SubError {
            throw error
        } catch {
            throw SubError.fetchFailed(error.localizedDescription)
        }
    }

    /// 面板可用 `base64:` 前綴傳送含中文的標頭。
    static func headerText(_ value: String?) -> String? {
        guard let value else { return nil }
        let text = value.hasPrefix("base64:") ? Base64Util.decodeString(String(value.dropFirst("base64:".count))) : value
        let trimmed = text?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return trimmed.isEmpty ? nil : trimmed
    }

    // MARK: - 裝置數限制（3x-ui / Remnawave 的 X-HWID）

    private static func flag(_ http: HTTPURLResponse, _ field: String) -> Bool {
        http.value(forHTTPHeaderField: field)?.lowercased() == "true"
    }

    static func requiresDeviceID(_ http: HTTPURLResponse) -> Bool {
        flag(http, "X-Hwid-Active") || flag(http, "X-Hwid-Not-Supported")
    }

    /// 識別碼是安裝時產生的亂數，再依訂閱主機雜湊：同一面板看到固定值，不同機場之間無法比對出同一台 Mac。
    static func deviceHeaders(deviceID: String, host: String) -> [String: String] {
        let digest = SHA256.hash(data: Data("\(deviceID)|\(host.lowercased())".utf8))
        let version = ProcessInfo.processInfo.operatingSystemVersion
        return [
            "X-HWID": digest.prefix(16).map { String(format: "%02x", $0) }.joined(),
            "X-Device-OS": "macOS",
            "X-Ver-OS": "\(version.majorVersion).\(version.minorVersion)",
            "X-Device-Model": "Mac",
        ]
    }

    private static func deviceRejection(_ http: HTTPURLResponse) -> String? {
        if flag(http, "X-Hwid-Blocked") { return "此裝置已被面板封鎖" }
        if flag(http, "X-Hwid-Max-Devices-Reached") || flag(http, "X-Hwid-Limit") {
            return "已達訂閱的裝置數上限，請在面板移除不用的裝置"
        }
        return nil
    }

    /// 從 content-disposition 標頭取檔名：filename*=UTF-8''（RFC 5987 百分比編碼）優先，其次 filename=。
    /// 純函式，可離線測。取不到或為空回 nil（讓呼叫端落回主機名）。
    static func filename(fromContentDisposition disposition: String) -> String? {
        func firstToken(after marker: String) -> String? {
            guard let range = disposition.range(of: marker) else { return nil }
            return String(disposition[range.upperBound...]).split(separator: ";").first.map(String.init)
        }
        if let raw = firstToken(after: "filename*=UTF-8''") {
            // 解碼失敗（含非法 % 序列）→ nil，讓呼叫端落回主機名（與舊行為一致，不回傳未解碼的原字串）
            guard let decoded = raw.removingPercentEncoding, !decoded.isEmpty else { return nil }
            return decoded
        }
        if let raw = firstToken(after: "filename=") {
            let trimmed = raw.trimmingCharacters(in: CharacterSet(charactersIn: "\" "))
            return trimmed.isEmpty ? nil : trimmed
        }
        return nil
    }

    /// 依內容判型解析節點：sing-box JSON > Clash YAML > base64 / 分享連結。
    /// 純函式（不碰網路），可離線測判型優先序。
    static func parseContent(_ text: String, data: Data) -> [ProxyNode] {
        if SingBoxNodeParser.looksLikeConfig(text) {
            return SingBoxNodeParser.parse(data)
        } else if ClashYAMLParser.looksLikeConfig(text) {
            let parsed = ClashYAMLParser.parse(text)
            return parsed.isEmpty ? URIParser.parseMultiple(text) : parsed
        } else {
            return URIParser.parseMultiple(text)
        }
    }
}
