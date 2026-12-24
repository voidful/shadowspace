import Foundation

/// 解析 Shadowrocket 風格的分享連結：
/// ss:// vmess:// vless:// trojan:// hysteria2:// (hy2://) tuic:// socks:// wireguard:// (wg://) masque://
/// 以及 base64 包裝的多行訂閱內容。
enum URIParser {

    /// 支援的分享連結協議清單（UI 說明與匯入失敗訊息共用，避免各處手抄漂移）。
    static let supportedSchemesText = "ss:// vmess:// vless:// trojan:// hysteria2:// tuic:// socks:// anytls:// wireguard:// masque://"

    /// App Store 版（原生 NetworkExtension）支援的協議子集。
    static let appStoreSupportedSchemesText = "ss:// trojan:// vless:// socks://"

    // MARK: - URI 結構

    struct URIParts {
        var scheme: String
        var userinfo: String?
        var host: String = ""
        var port: Int = 0
        /// Hysteria 2 可在連接埠後面接跳躍範圍：`host:443,20000-30000`
        var extraPorts: String?
        var query: [String: String] = [:]
        var fragment: String?
    }

    /// 手動拆解 URI。分享連結常含未編碼的中文名稱或特殊字元，
    /// URLComponents 會直接解析失敗，所以自己處理。
    static func splitURI(_ raw: String) -> URIParts? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let schemeRange = s.range(of: "://") else { return nil }
        let scheme = String(s[..<schemeRange.lowerBound]).lowercased()
        var rest = String(s[schemeRange.upperBound...])
        var parts = URIParts(scheme: scheme)

        if let hash = rest.firstIndex(of: "#") {
            let frag = String(rest[rest.index(after: hash)...])
            parts.fragment = frag.removingPercentEncoding ?? frag
            rest = String(rest[..<hash])
        }
        if let qmark = rest.firstIndex(of: "?") {
            let qs = String(rest[rest.index(after: qmark)...])
            rest = String(rest[..<qmark])
            for pair in qs.split(separator: "&") {
                let kv = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                let key = String(kv[0]).removingPercentEncoding ?? String(kv[0])
                let value = kv.count > 1 ? (String(kv[1]).removingPercentEncoding ?? String(kv[1])) : ""
                parts.query[key] = value
            }
        }
        if let at = rest.lastIndex(of: "@") {
            parts.userinfo = String(rest[..<at])
            rest = String(rest[rest.index(after: at)...])
        }
        // 切掉 host 後的路徑。要在取出 userinfo 之後做：WireGuard 金鑰是 base64，本身可能含「/」
        if let slash = rest.firstIndex(of: "/") {
            rest = String(rest[..<slash])
        }
        // host[:port]，支援 [IPv6]
        if rest.hasPrefix("["), let close = rest.firstIndex(of: "]") {
            parts.host = String(rest[rest.index(after: rest.startIndex)..<close])
            let after = rest[rest.index(after: close)...]
            if after.hasPrefix(":") {
                parts.port = Int(after.dropFirst().prefix(while: \.isNumber)) ?? 0
            }
        } else if let colon = rest.lastIndex(of: ":") {
            parts.host = String(rest[..<colon])
            let portText = rest[rest.index(after: colon)...]
            parts.port = Int(portText.prefix(while: \.isNumber)) ?? 0
            if portText.contains(where: { $0 == "," || $0 == "-" }) { parts.extraPorts = String(portText) }
        } else {
            parts.host = rest
        }
        guard !parts.host.isEmpty else { return nil }
        return parts
    }

    // MARK: - 入口

    /// 解析單行分享連結。http(s):// 視為訂閱連結，不在此處理。
    static func parse(_ line: String) -> ProxyNode? {
        let s = line.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let schemeRange = s.range(of: "://") else { return nil }
        let scheme = String(s[..<schemeRange.lowerBound]).lowercased()
        switch scheme {
        case "ss": return parseSS(s)
        case "vmess": return parseVMess(s)
        case "vless": return parseVLESS(s)
        case "trojan": return parseTrojan(s)
        case "hysteria2", "hy2": return parseHysteria2(s)
        case "tuic": return parseTUIC(s)
        case "socks", "socks5": return parseSOCKS(s)
        case "anytls": return parseAnyTLS(s)
        case "wireguard", "wg": return parseWireGuard(s)
        case "masque": return parseMASQUE(s)
        default: return nil
        }
    }

    /// 解析多行文字（剪貼簿、訂閱內容）。
    /// 整段是 base64 時先解開；回傳節點、其中夾帶的 http(s) 訂閱連結，
    /// 以及既非訂閱網址也解不出節點的「無法辨識」行（給使用者回饋，避免貼錯的行無聲消失）。
    static func classify(_ text: String) -> (nodes: [ProxyNode], subscriptionURLs: [String], unparsedLines: [String]) {
        var content = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if !content.contains("://"),
           let decoded = Base64Util.decodeString(content),
           decoded.contains("://") {
            content = decoded
        }
        if content.hasPrefix("{") {
            let nodes = SingBoxNodeParser.parse(Data(content.utf8))
            return (nodes, [], nodes.isEmpty ? ["JSON"] : [])
        }
        if WireGuardParser.looksLikeConfig(content), let wg = WireGuardParser.parse(content) {
            return (nodes: [wg], subscriptionURLs: [], unparsedLines: [])
        }
        var nodes: [ProxyNode] = []
        var subs: [String] = []
        var unparsed: [String] = []
        for rawLine in content.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty else { continue }
            if line.lowercased().hasPrefix("http://") || line.lowercased().hasPrefix("https://") {
                subs.append(line)
            } else if let node = parse(line) {
                nodes.append(node)
            } else {
                unparsed.append(line)
            }
        }
        return (nodes, subs, unparsed)
    }

    static func parseMultiple(_ text: String) -> [ProxyNode] {
        classify(text).nodes
    }

    // MARK: - Shadowsocks

    /// SIP002: ss://base64(method:password)@host:port#name
    /// 舊式:   ss://base64(method:password@host:port)#name
    static func parseSS(_ raw: String) -> ProxyNode? {
        guard let bodyStart = raw.range(of: "://")?.upperBound else { return nil }
        var body = String(raw[bodyStart...])
        var fragName: String?
        if let hash = body.firstIndex(of: "#") {
            let frag = String(body[body.index(after: hash)...])
            fragName = frag.removingPercentEncoding ?? frag
            body = String(body[..<hash])
        }
        // 舊式：整段 base64
        if !body.contains("@"), let plain = Base64Util.decodeString(body) {
            body = plain
        }
        guard let parts = splitURI("ss://" + body),
              let rawUI = parts.userinfo, parts.port > 0 else { return nil }

        let ui = rawUI.removingPercentEncoding ?? rawUI
        func splitMethodPassword(_ s: String) -> (String, String)? {
            guard let colon = s.firstIndex(of: ":") else { return nil }
            return (String(s[..<colon]), String(s[s.index(after: colon)...]))
        }
        let pair: (String, String)
        if let decoded = Base64Util.decodeString(ui), let mp = splitMethodPassword(decoded) {
            pair = mp
        } else if let mp = splitMethodPassword(ui) {
            pair = mp
        } else {
            return nil
        }

        var node = ProxyNode(
            name: fragName ?? parts.displayName,
            proto: .shadowsocks, server: parts.host, port: parts.port
        )
        node.method = pair.0
        node.password = pair.1

        // 3x-ui 的 SS 可以疊傳輸層與 TLS；TCP 的 HTTP 偽裝則以 SIP002 的 obfs-local 外掛表示。
        var q = parts.query
        q["obfs"] = nil
        let plugin = (q["plugin"] ?? "").split(separator: ";").map(String.init)
        if plugin.first == "obfs-local", plugin.contains("obfs=http") {
            q["type"] = "tcp"
            q["headerType"] = "http"
            q["host"] = plugin.first { $0.hasPrefix("obfs-host=") }.map { String($0.dropFirst("obfs-host=".count)) }
        }
        applyTLS(&node, query: q, parts: parts, defaultTLS: false)
        applyTransport(&node, query: q)
        applyXrayParams(&node, query: q)
        // sing-box 的 Shadowsocks 沒有 TLS 與傳輸層選項，疊了任何一種都交給 Xray
        if node.xray == nil, node.tls || node.network != nil { node.xray = ["type": node.network ?? "tcp"] }
        return node
    }

    // MARK: - VMess (v2rayN JSON 格式)

    private struct VMessJSON: Decodable {
        var ps: String?
        var add: String
        var port: FlexValue
        var id: String
        var aid: FlexValue?
        var scy: String?
        var net: String?
        var type: String?
        var host: String?
        var path: String?
        var tls: String?
        var sni: String?
        var alpn: String?
        var fp: String?
        var pbk: String?
        var sid: String?
    }

    /// 兼容 Int 與 String 兩種寫法的數值欄位（機場輸出不統一）
    struct FlexValue: Decodable {
        let intValue: Int
        init(from decoder: Decoder) throws {
            let container = try decoder.singleValueContainer()
            if let i = try? container.decode(Int.self) {
                intValue = i
            } else if let s = try? container.decode(String.self) {
                intValue = Int(s.prefix(while: \.isNumber)) ?? 0
            } else {
                intValue = 0
            }
        }
    }

    static func parseVMess(_ raw: String) -> ProxyNode? {
        guard let bodyStart = raw.range(of: "://")?.upperBound else { return nil }
        let body = String(raw[bodyStart...])
        guard let data = Base64Util.decode(body),
              let json = try? JSONDecoder().decode(VMessJSON.self, from: data),
              json.port.intValue > 0 else { return nil }

        let net = (json.net ?? "tcp").lowercased()
        // QUIC 傳輸已被 Xray 移除，sing-box 的版本也不相容，直接略過
        if net == "quic" { return nil }

        var node = ProxyNode(
            name: json.ps ?? "\(json.add):\(json.port.intValue)",
            proto: .vmess, server: json.add, port: json.port.intValue
        )
        node.uuid = json.id
        node.alterId = json.aid?.intValue ?? 0
        node.security = (json.scy?.isEmpty == false) ? json.scy : "auto"
        let isReality = json.tls?.lowercased() == "reality" && json.pbk?.isEmpty == false
        node.tls = isReality || json.tls?.lowercased() == "tls"
        node.fingerprint = json.fp?.isEmpty == false ? json.fp : nil
        if isReality {
            node.realityPublicKey = json.pbk
            node.realityShortID = json.sid
        }
        if node.tls {
            node.sni = json.sni?.isEmpty == false ? json.sni : (json.host?.isEmpty == false ? json.host : nil)
            if let alpn = json.alpn, !alpn.isEmpty {
                node.alpn = alpn.split(separator: ",").map(String.init)
            }
        }
        switch net {
        case "ws":
            node.network = "ws"
            node.wsPath = json.path?.isEmpty == false ? json.path : "/"
            node.wsHost = json.host?.isEmpty == false ? json.host : nil
        case "grpc":
            node.network = "grpc"
            node.grpcServiceName = json.path?.isEmpty == false ? json.path : nil
        case "h2", "http":
            node.network = "http"
            node.wsPath = json.path?.isEmpty == false ? json.path : nil
            node.wsHost = json.host?.isEmpty == false ? json.host : nil
        default:
            // xhttp / kcp / httpupgrade / tcp：欄位名稱與其他協議的 query 相同
            applyTransport(&node, query: vmessQuery(data, net: net))
        }
        applyXrayParams(&node, query: vmessQuery(data, net: net))
        return node
    }

    /// 把 VMess 的 JSON 欄位攤成 query，與其他協議共用解析。
    /// `type` 在 VMess 是偽裝類型（kcp / tcp）或 XHTTP 模式；XHTTP 的進階欄位則直接放在最外層。
    private static func vmessQuery(_ data: Data, net: String) -> [String: String] {
        let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        var q: [String: String] = [:]
        for (key, value) in object {
            if let text = value as? String { q[key] = text } else if let number = value as? NSNumber { q[key] = number.stringValue }
        }
        let kind = q["type"]
        q["type"] = net
        switch net {
        case "xhttp":
            q["mode"] = q["mode"] ?? kind
            let nested = object.filter { ["xmux", "downloadSettings", "headers"].contains($0.key) }
            if !nested.isEmpty, let json = try? JSONSerialization.data(withJSONObject: nested, options: [.sortedKeys]) {
                q["extra"] = String(decoding: json, as: UTF8.self)
            }
        case "kcp":
            q["headerType"] = kind
            q["seed"] = q["path"]
        case "tcp":
            q["headerType"] = kind
        default: break
        }
        return q
    }

    // MARK: - VLESS

    static func parseVLESS(_ raw: String) -> ProxyNode? {
        // Shadowrocket 的舊式分享連結會把 `auto:UUID@host:port` 整段做
        // base64，再把 tls / reality 等設定放在 query；先還原成一般 authority，
        // 後續即可和標準 VLESS URI 共用同一套欄位映射。
        let normalized = normalizeShadowrocketVLESS(raw)
        guard let parts = splitURI(normalized),
              let uuid = parts.userinfo, !uuid.isEmpty, parts.port > 0 else { return nil }

        var node = ProxyNode(
            name: parts.query["remarks"] ?? parts.query["remark"] ?? parts.displayName,
            proto: .vless, server: parts.host, port: parts.port
        )
        node.uuid = uuid.removingPercentEncoding ?? uuid

        let q = parts.query
        let security = (q["security"] ?? "none").lowercased()
        let hasReality = security == "reality" || q["pbk"]?.isEmpty == false
        node.tls = security == "tls" || hasReality || truthy(q["tls"])
        node.sni = parts.sniValue
        node.fingerprint = q["fp"]?.isEmpty == false ? q["fp"] :
            (q["client-fingerprint"]?.isEmpty == false ? q["client-fingerprint"] : nil)
        node.insecure = parts.insecureFlag
        if hasReality {
            node.realityPublicKey = q["pbk"]
            node.realityShortID = q["sid"]
        }
        if let flow = q["flow"], !flow.isEmpty {
            node.flow = flow
        } else if q["xtls"] == "2" {
            // Shadowrocket / Quantumult X 相容格式：2 代表 XTLS Vision。
            node.flow = "xtls-rprx-vision"
        }
        applyTransport(&node, query: q)
        node.alpn = parts.alpnList
        applyXrayParams(&node, query: q)
        return node
    }

    /// Shadowrocket 舊式 VLESS：
    /// `vless://base64(auto:UUID@host:port)?remarks=...&tls=1&xtls=2...`
    /// 標準 URI 本來就含 `@`，會原樣回傳。
    private static func normalizeShadowrocketVLESS(_ raw: String) -> String {
        guard let bodyStart = raw.range(of: "://")?.upperBound else { return raw }
        let body = raw[bodyStart...]
        let suffixStart = body.firstIndex { $0 == "?" || $0 == "#" } ?? body.endIndex
        let encodedAuthority = String(body[..<suffixStart])
        guard !encodedAuthority.contains("@"),
              let decoded = Base64Util.decodeString(encodedAuthority),
              let at = decoded.lastIndex(of: "@") else { return raw }

        var userinfo = String(decoded[..<at])
        // Shadowrocket 目前輸出 auto:UUID；也容忍同族工具使用 none:UUID。
        if let colon = userinfo.firstIndex(of: ":") {
            let method = userinfo[..<colon].lowercased()
            if method == "auto" || method == "none" {
                userinfo = String(userinfo[userinfo.index(after: colon)...])
            }
        }
        let endpoint = decoded[decoded.index(after: at)...]
        guard !userinfo.isEmpty, !endpoint.isEmpty else { return raw }

        return String(raw[..<bodyStart]) + userinfo + "@" + endpoint + String(body[suffixStart...])
    }

    // MARK: - Trojan

    static func parseTrojan(_ raw: String) -> ProxyNode? {
        guard let parts = splitURI(raw),
              let pw = parts.userinfo, !pw.isEmpty, parts.port > 0 else { return nil }

        var node = ProxyNode(
            name: parts.displayName,
            proto: .trojan, server: parts.host, port: parts.port
        )
        node.password = pw.removingPercentEncoding ?? pw
        let q = parts.query
        applyTLS(&node, query: q, parts: parts, defaultTLS: true)
        applyTransport(&node, query: q)
        applyXrayParams(&node, query: q)
        return node
    }

    // MARK: - Hysteria2

    static func parseHysteria2(_ raw: String) -> ProxyNode? {
        guard let parts = splitURI(raw), parts.port > 0 else { return nil }
        var node = ProxyNode(
            name: parts.displayName,
            proto: .hysteria2, server: parts.host, port: parts.port
        )
        let ui = parts.userinfo ?? ""
        node.password = ui.removingPercentEncoding ?? ui
        node.tls = true
        var q = parts.query
        node.sni = parts.sniValue
        node.insecure = parts.insecureFlag
        if let obfs = q["obfs"], !obfs.isEmpty {
            node.obfs = obfs
            node.obfsPassword = q["obfs-password"]
            if obfs == "gecko", let low = q["minPacketSize"].flatMap(Int.init),
               let high = q["maxPacketSize"].flatMap(Int.init), low > 0, low <= high, high <= 2048 {
                node.obfsPacketSize = "\(low)-\(high)"
            }
        }
        node.hopPorts = q["mport"]?.isEmpty == false ? q["mport"] : parts.extraPorts
        // 這是整張憑證的指紋。sing-box 只能釘公鑰，所以有指紋的節點交給 Xray 驗證，不降級成略過驗證。
        if let pin = q.first(where: { $0.key.lowercased() == "pinsha256" })?.value {
            q["pcs"] = pin.replacingOccurrences(of: ":", with: "").lowercased()
            node.insecure = false
        }
        applyXrayParams(&node, query: q)
        return node
    }

    // MARK: - TUIC

    static func parseTUIC(_ raw: String) -> ProxyNode? {
        guard let parts = splitURI(raw),
              let ui = parts.userinfo, parts.port > 0 else { return nil }
        let decoded = ui.removingPercentEncoding ?? ui
        guard let colon = decoded.firstIndex(of: ":") else { return nil }

        var node = ProxyNode(
            name: parts.displayName,
            proto: .tuic, server: parts.host, port: parts.port
        )
        node.uuid = String(decoded[..<colon])
        node.password = String(decoded[decoded.index(after: colon)...])
        node.tls = true
        let q = parts.query
        node.sni = parts.sniValue
        node.insecure = parts.insecureFlag
        if let cc = q["congestion_control"], !cc.isEmpty {
            node.congestionControl = cc
        }
        if let relay = q["udp_relay_mode"], ["native", "quic"].contains(relay) { node.udpRelayMode = relay }
        node.alpn = parts.alpnList
        return node
    }

    // MARK: - WireGuard

    /// wireguard://私鑰@host:port?publickey=&address=&presharedkey=&mtu=&reserved=&fm=
    static func parseWireGuard(_ raw: String) -> ProxyNode? {
        guard let parts = splitURI(raw), let key = parts.userinfo, !key.isEmpty, parts.port > 0 else { return nil }
        let q = Dictionary(parts.query.map { ($0.key.lowercased(), $0.value) }, uniquingKeysWith: { a, _ in a })
        func value(_ keys: String...) -> String? { keys.lazy.compactMap { q[$0] }.first { !$0.isEmpty } }
        guard let publicKey = value("publickey", "public_key", "peerpublickey") else { return nil }

        var node = ProxyNode(name: parts.displayName, proto: .wireguard, server: parts.host, port: parts.port)
        node.wgPrivateKey = key.removingPercentEncoding ?? key
        node.wgPeerPublicKey = publicKey
        node.wgPresharedKey = value("presharedkey", "preshared_key", "psk")
        node.wgLocalAddress = value("address", "ip")?.split(separator: ",").map { item in
            let address = item.trimmingCharacters(in: .whitespaces)
            // sing-box 需要前綴長度
            return address.contains("/") ? address : address + (address.contains(":") ? "/128" : "/32")
        }
        node.wgMTU = value("mtu").flatMap(Int.init)
        let reserved = value("reserved")?.split(separator: ",").compactMap { Int($0.trimmingCharacters(in: .whitespaces)) }
        node.wgReserved = reserved?.count == 3 ? reserved : nil
        applyXrayParams(&node, query: parts.query)
        return node
    }

    // MARK: - MASQUE

    /// masque://[WARP 私鑰]@host:port?path=&headers=&sni=…（v2rayNG 格式；3x-ui 的帳密放在 headers）
    static func parseMASQUE(_ raw: String) -> ProxyNode? {
        guard let parts = splitURI(raw), parts.port > 0 else { return nil }
        let q = parts.query
        var node = ProxyNode(name: parts.displayName, proto: .masque, server: parts.host, port: parts.port)
        if let key = parts.userinfo, !key.isEmpty { node.password = key.removingPercentEncoding ?? key }
        applyTLS(&node, query: q, parts: parts, defaultTLS: true)
        node.wsPath = q["path"]?.isEmpty == false ? q["path"] : nil
        node.wsHost = q["host"]?.isEmpty == false ? q["host"] : nil
        applyXrayParams(&node, query: q)
        return node
    }

    // MARK: - AnyTLS

    /// anytls://password@host:port?sni=&insecure=&alpn=#name
    static func parseAnyTLS(_ raw: String) -> ProxyNode? {
        guard let parts = splitURI(raw),
              let pw = parts.userinfo, !pw.isEmpty, parts.port > 0 else { return nil }
        var node = ProxyNode(
            name: parts.displayName,
            proto: .anytls, server: parts.host, port: parts.port
        )
        node.password = pw.removingPercentEncoding ?? pw
        node.tls = true
        node.sni = parts.sniValue
        node.insecure = parts.insecureFlag
        node.alpn = parts.alpnList
        return node
    }

    // MARK: - SOCKS

    static func parseSOCKS(_ raw: String) -> ProxyNode? {
        guard let parts = splitURI(raw), parts.port > 0 else { return nil }
        var node = ProxyNode(
            name: parts.displayName,
            proto: .socks, server: parts.host, port: parts.port
        )
        if let ui = parts.userinfo, !ui.isEmpty {
            let plain = Base64Util.decodeString(ui) ?? (ui.removingPercentEncoding ?? ui)
            if let colon = plain.firstIndex(of: ":") {
                node.username = String(plain[..<colon])
                node.password = String(plain[plain.index(after: colon)...])
            }
        }
        return node
    }

    // MARK: - 共用：傳輸層參數 (vless / trojan)

    private static func applyTransport(_ node: inout ProxyNode, query q: [String: String]) {
        let transport = (q["type"] ?? q["obfs"] ?? "tcp").lowercased()
        switch transport {
        case "ws", "websocket":
            node.network = "ws"
            node.wsPath = q["path"]?.isEmpty == false ? q["path"] : "/"
            node.wsHost = q["host"]?.isEmpty == false ? q["host"] :
                (q["obfsParam"]?.isEmpty == false ? q["obfsParam"] : nil)
        case "grpc":
            node.network = "grpc"
            node.grpcServiceName = q["serviceName"]?.isEmpty == false ? q["serviceName"] : nil
        case "http", "h2":
            node.network = "http"
            node.wsPath = q["path"]?.isEmpty == false ? q["path"] : nil
            node.wsHost = q["host"]?.isEmpty == false ? q["host"] : nil
        case "httpupgrade", "xhttp", "splithttp":
            node.network = transport == "httpupgrade" ? "httpupgrade" : "xhttp"
            node.wsPath = q["path"]?.isEmpty == false ? q["path"] : "/"
            node.wsHost = q["host"]?.isEmpty == false ? q["host"] : nil
        case "kcp", "mkcp":
            node.network = "kcp"
        default:
            if q["headerType"] == "http" {   // TCP 的 HTTP 偽裝
                node.wsPath = q["path"]?.isEmpty == false ? q["path"] : "/"
                node.wsHost = q["host"]?.isEmpty == false ? q["host"] : nil
            }
        }
    }

    /// 共用：TLS / REALITY 欄位（trojan、ss、masque）。
    private static func applyTLS(_ node: inout ProxyNode, query q: [String: String], parts: URIParts, defaultTLS: Bool) {
        let security = (q["security"] ?? "").lowercased()
        let hasReality = security == "reality" && q["pbk"]?.isEmpty == false
        node.tls = hasReality || security == "tls" || (defaultTLS && security != "none")
        node.sni = parts.sniValue
        node.insecure = parts.insecureFlag
        node.fingerprint = q["fp"]?.isEmpty == false ? q["fp"] : nil
        node.alpn = parts.alpnList
        if hasReality {
            node.realityPublicKey = q["pbk"]
            node.realityShortID = q["sid"]
        }
    }

    // MARK: - 共用：只有 Xray 核心支援的參數

    /// 出現任何一個就代表 sing-box 無法正確連線（或會少做一道驗證）。
    private static let xrayTriggers: Set<String> = ["fm", "pqv", "ech", "vcn", "pcs", "authority"]
    /// 只有節點已確定交給 Xray 時才一併保留；單獨出現時 sing-box 不需要它們。
    private static let xrayCompanions: Set<String> = Set([
        "spx", "cs", "mode", "extra", "x_padding_bytes", "sessionPlacement", "sessionKey",
        "headerType", "seed", "mtu", "tti", "headers", "address", "publickey", "dns",
    ]).union(XrayConfigBuilder.xhttpKeys)

    private static func applyXrayParams(_ node: inout ProxyNode, query q: [String: String]) {
        // HTTP/2 傳輸已被 Xray 移除，只有 sing-box 能連
        guard node.network != "http" else { return }
        var kept = q.filter { !$0.value.isEmpty && xrayTriggers.contains($0.key) }
        if node.network != "grpc" { kept["authority"] = nil }
        if node.proto == .vless, let encryption = q["encryption"], !encryption.isEmpty, encryption != "none" {
            kept["encryption"] = encryption
        }
        if node.network == nil, q["headerType"] == "http" { kept["headerType"] = "http" }

        guard !kept.isEmpty || node.needsXray else { return }
        for (key, value) in q where !value.isEmpty && xrayCompanions.contains(key) { kept[key] = value }
        if node.proto == .wireguard { kept = kept.filter { $0.key == "fm" } }   // 其餘已有專屬欄位
        if kept["headerType"] == "none" { kept["headerType"] = nil }
        node.xray = kept.isEmpty ? nil : kept
    }

    private static func truthy(_ value: String?) -> Bool {
        guard let value else { return false }
        return ["1", "true", "yes", "tls"].contains(value.lowercased())
    }
}

// MARK: - Query 便利存取

extension URIParser.URIParts {
    /// insecure 旗標：容忍 allowInsecure / insecure / allow_insecure 三種別名（機場輸出不統一），
    /// 以「先出現者為準」——修好過去 hysteria2 只認 insecure、收不到 allowInsecure 的缺口。
    var insecureFlag: Bool {
        for key in ["allowInsecure", "insecure", "allow_insecure"] {
            if let v = query[key] { return ["1", "true"].contains(v.lowercased()) }
        }
        return false
    }

    /// alpn 清單（逗號分隔）。
    var alpnList: [String]? {
        guard let alpn = query["alpn"], !alpn.isEmpty else { return nil }
        return alpn.split(separator: ",").map(String.init)
    }

    /// SNI：容忍 sni / peer 兩種別名。
    var sniValue: String? { query["sni"] ?? query["peer"] }

    /// 顯示名稱：fragment 優先，否則 host:port。
    var displayName: String { fragment ?? "\(host):\(port)" }
}
