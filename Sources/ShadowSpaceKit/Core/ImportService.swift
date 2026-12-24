import Foundation
import AppKit
import CoreImage

/// 匯入來源的解析：shadowspace:// URL 分派與剪貼簿 QR Code 解碼。
/// 與 AppState 分離以便單元測試 URL 分派邏輯，並把 CoreImage 依賴收攏在一處。
enum ImportService {
    private struct NodeDedupKey: Hashable {
        let server: String
        let port: Int
        let proto: NodeProtocol
        let name: String
        let certificate: [String]?
        let vision: Bool

        init(_ node: ProxyNode, vision: Bool? = nil) {
            certificate = node.tlsCertificate
            server = node.server
            port = node.port
            proto = node.proto
            name = node.name
            self.vision = vision ?? (node.proto == .vless && node.flow == "xtls-rprx-vision")
        }
    }

    /// 同一個連線帳號的身分。刻意不含名稱、SNI 與 Short ID：3x-ui 會把剩餘流量與天數寫進名稱，
    /// REALITY 的 SNI 與 Short ID 也是每次抓訂閱時隨機挑選。
    private struct NodeIdentity: Hashable {
        let proto: NodeProtocol
        let server: String
        let port: Int
        let credentials: [String?]
        let transport: [String?]

        init(_ node: ProxyNode) {
            proto = node.proto
            server = node.server
            port = node.port
            credentials = [node.uuid, node.password, node.username, node.wgPrivateKey]
            transport = [node.network, node.wsPath, node.grpcServiceName]
        }
    }

    /// 訂閱更新後，相同帳號沿用舊節點的 ID 與中轉設定，選取、群組與延遲紀錄才不會失效。
    /// 身分相同的節點有多個時，先配同名的，其餘依順序配。
    static func keepingIDs(of old: [ProxyNode], in incoming: [ProxyNode]) -> [ProxyNode] {
        var pool = Dictionary(grouping: old, by: NodeIdentity.init)
        var result = incoming
        var pending = Array(incoming.indices)
        for sameNameOnly in [true, false] {
            pending = pending.filter { index in
                let key = NodeIdentity(incoming[index])
                guard let match = pool[key]?.firstIndex(where: { !sameNameOnly || $0.name == incoming[index].name }),
                      let previous = pool[key]?.remove(at: match) else { return true }
                result[index].id = previous.id
                result[index].dialerNodeID = previous.dialerNodeID
                return false
            }
        }
        return result
    }

    /// 重新匯入同一個手動 VLESS 節點時，補上 Vision 並保留原有 ID 與中轉設定。
    static func mergeNodes(_ incoming: [ProxyNode], into existing: [ProxyNode])
        -> (nodes: [ProxyNode], added: Int, upgraded: [UUID]) {
        var nodes = existing
        var known = Set(existing.map { NodeDedupKey($0) })
        let legacyIndices = Dictionary(grouping: existing.indices.filter {
            let node = existing[$0]
            return node.proto == .vless && node.subscriptionID == nil && (node.flow ?? "").isEmpty
        }, by: { NodeDedupKey(existing[$0]) })
        // Older releases discarded hy2vpn's PEM. Keep selection and routing when
        // the same manual account is reimported with its certificate.
        let legacyHY2 = Dictionary(grouping: existing.indices.filter {
            let n = existing[$0]
            return n.proto == .hysteria2 && n.subscriptionID == nil && n.tlsCertificate == nil
        }, by: { NodeDedupKey(existing[$0]) })
        var upgraded: [UUID] = []

        for node in incoming {
            let key = NodeDedupKey(node)
            guard known.insert(key).inserted else { continue }
            if node.proto == .hysteria2, node.tlsCertificate != nil, !node.insecure,
               let password = node.password, !password.isEmpty {
                var legacy = node
                legacy.tlsCertificate = nil
                let matches = (legacyHY2[NodeDedupKey(legacy)] ?? []).filter { index in
                    let old = nodes[index]
                    return old.tlsCertificate == nil && old.password == password && old.sni == node.sni
                }
                if matches.count == 1, let index = matches.first {
                    var replacement = node
                    replacement.id = nodes[index].id
                    replacement.dialerNodeID = nodes[index].dialerNodeID
                    nodes[index] = replacement
                    upgraded.append(replacement.id)
                    continue
                }
            }
            if key.vision,
               let candidates = legacyIndices[NodeDedupKey(node, vision: false)] {
                let matches = candidates.filter { index in
                    var old = existing[index]
                    old.id = node.id
                    old.flow = node.flow
                    old.dialerNodeID = node.dialerNodeID
                    return old == node
                }
                if matches.count == 1, let index = matches.first {
                    nodes[index].flow = node.flow
                    upgraded.append(nodes[index].id)
                    continue
                }
            }
            nodes.append(node)
        }

        return (nodes, nodes.count - existing.count, upgraded)
    }


    /// shadowspace:// URL 的解析結果。
    enum URLImport: Equatable {
        case notOurs                // 不是我們的 scheme，靜默忽略
        case unrecognized           // 是我們的 scheme 但取不出內容
        case payload(String)        // 取出的匯入內容（分享連結或訂閱網址）
    }

    /// 解析 shadowspace://import?url=<訂閱網址> 或 ?text=<分享連結，可多行>；
    /// 後備：shadowspace://import/<百分比編碼內容>。純函式，可測。
    static func classifyURL(_ url: URL) -> URLImport {
        guard url.scheme?.lowercased() == "shadowspace" else { return .notOurs }
        let comps = URLComponents(url: url, resolvingAgainstBaseURL: false)
        if let payload = comps?.queryItems?.first(where: { $0.name == "url" || $0.name == "text" })?.value,
           !payload.isEmpty {
            return .payload(payload)
        }
        let tail = ((comps?.host == "import" ? "" : (comps?.host ?? "")) + (comps?.path ?? ""))
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let decoded = (tail.removingPercentEncoding ?? tail).trimmingCharacters(in: .whitespacesAndNewlines)
        return decoded.isEmpty ? .unrecognized : .payload(decoded)
    }

    /// AppKit 剪貼簿讀取留在 MainActor，先轉成可安全送往背景工作的資料。
    static func qrImageDataFromClipboard() -> Data? {
        guard let image = NSPasteboard.general.readObjects(forClasses: [NSImage.self])?.first as? NSImage,
              let tiff = image.tiffRepresentation else { return nil }
        return tiff
    }

    /// CoreImage 偵測可能需要明顯 CPU 時間，呼叫端可把這段送到背景執行。
    static func qrPayloads(imageData: Data) -> [String] {
        guard let ci = CIImage(data: imageData) else { return [] }
        let detector = CIDetector(ofType: CIDetectorTypeQRCode, context: nil,
                                  options: [CIDetectorAccuracy: CIDetectorAccuracyHigh])
        return (detector?.features(in: ci) ?? [])
            .compactMap { ($0 as? CIQRCodeFeature)?.messageString }
            .filter { !$0.isEmpty }
    }
}
