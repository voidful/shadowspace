import Foundation

/// sing-box 與 Xray 核心之間的本機接點。
///
/// Xray 只做協議轉換：節點流量從 `ports` 進入，對外連線再從 `egressPort` 交回 sing-box 撥號。
/// 因此 TUN 不會把 Xray 自己的連線繞回代理，節點鏈與伺服器網域解析也沿用 sing-box 的規則。
struct XrayBridge {
    /// 節點 → Xray 的 SOCKS 入口
    let ports: [UUID: Int]
    /// Xray 對外連線 → sing-box 的 SOCKS 入口
    let egressPort: Int
    /// 兩端共用的本機密碼，避免同機其他程式借道
    let password: String
    /// Xray 執行檔路徑；TUN 模式用來讓它自己的連線（例如 ECH 查詢）直連
    var binaryPath: String?

    static let user = "shadowspace"

    /// 走節點鏈的節點用自己的帳號，sing-box 才分得出要交給哪個中轉。
    static func egressUser(for node: ProxyNode) -> String {
        node.dialerNodeID == nil ? user : node.id.uuidString
    }
}

/// 把 sing-box 不支援的節點（XHTTP、mKCP、VLESS 加密、FinalMask、MASQUE…）轉成 Xray 設定。
/// 參數對應與 3x-ui 的匯入器一致。
enum XrayConfigBuilder {

    static func build(nodes: [ProxyNode], bridge: XrayBridge, defaultFingerprint: String?) -> [String: Any] {
        var inbounds: [[String: Any]] = []
        var outbounds: [[String: Any]] = [
            // 第一個 outbound 是預設出口：規則沒對上時丟棄，不直連外洩
            ["tag": "block", "protocol": "blackhole"],
        ]
        var rules: [[String: Any]] = []
        var egressUsers: Set<String> = []

        for node in nodes {
            guard let port = bridge.ports[node.id] else { continue }
            let tag = outboundTag(node)
            let user = XrayBridge.egressUser(for: node)
            if egressUsers.insert(user).inserted {
                outbounds.append([
                    "tag": egressTag(user), "protocol": "socks",
                    "settings": ["address": "127.0.0.1", "port": bridge.egressPort,
                                 "user": user, "pass": bridge.password],
                ])
            }
            inbounds.append([
                "tag": "in-\(tag)", "listen": "127.0.0.1", "port": port, "protocol": "socks",
                "settings": ["udp": true, "auth": "password",
                             "accounts": [["user": XrayBridge.user, "pass": bridge.password]]],
            ])
            outbounds.append(outbound(for: node, tag: tag, dialer: egressTag(user),
                                      defaultFingerprint: defaultFingerprint))
            rules.append(["inboundTag": ["in-\(tag)"], "outboundTag": tag])
        }
        return [
            "log": ["loglevel": "warning"],
            "inbounds": inbounds,
            "outbounds": outbounds,
            "routing": ["rules": rules],
        ]
    }

    static func outboundTag(_ node: ProxyNode) -> String { "node-\(node.id.uuidString)" }
    private static func egressTag(_ user: String) -> String { "egress-\(user)" }

    // MARK: - 單一節點 → outbound

    static func outbound(for node: ProxyNode, tag: String, dialer: String?,
                         defaultFingerprint: String? = nil) -> [String: Any] {
        let extras = node.xray ?? [:]
        var settings: [String: Any] = ["address": node.server, "port": node.port]
        let proto: String
        switch node.proto {
        case .vless:
            proto = "vless"
            settings["id"] = node.uuid ?? ""
            settings["flow"] = node.flow ?? ""
            settings["encryption"] = extras["encryption"] ?? "none"
        case .vmess:
            proto = "vmess"
            settings["id"] = node.uuid ?? ""
            // 新版 Xray 已移除 none / zero
            let cipher = node.security ?? "auto"
            settings["security"] = ["", "none", "zero"].contains(cipher) ? "auto" : cipher
        case .trojan:
            proto = "trojan"
            settings["password"] = node.password ?? ""
        case .shadowsocks:
            proto = "shadowsocks"
            settings["method"] = node.method ?? "aes-256-gcm"
            settings["password"] = node.password ?? ""
        case .hysteria2:
            proto = "hysteria"
            settings["version"] = 2
        case .masque:
            proto = "masque"
            if let dns = extras["dns"] { settings["remoteDNS"] = commaList(dns) }
        case .wireguard:
            proto = "wireguard"
            var peer: [String: Any] = [
                "publicKey": node.wgPeerPublicKey ?? "",
                "endpoint": node.server.contains(":") ? "[\(node.server)]:\(node.port)" : "\(node.server):\(node.port)",
                "allowedIPs": ["0.0.0.0/0", "::/0"],
                "keepAlive": 25,
            ]
            if let psk = node.wgPresharedKey, !psk.isEmpty { peer["preSharedKey"] = psk }
            settings = ["secretKey": node.wgPrivateKey ?? "",
                        "address": node.wgLocalAddress ?? ["172.16.0.2/32"],
                        "peers": [peer]]
            if let mtu = node.wgMTU { settings["mtu"] = mtu }
            if let reserved = node.wgReserved { settings["reserved"] = reserved }
        case .tuic, .anytls, .socks:
            // 這幾種協議的連結不會帶 Xray 參數（見 URIParser），一律由 sing-box 處理
            proto = "blackhole"
            settings = [:]
        }

        var stream = streamSettings(for: node, extras: extras, defaultFingerprint: defaultFingerprint)
        if let dialer { stream["sockopt"] = ["dialerProxy": dialer] }
        if let dialer, var xhttp = stream["xhttpSettings"] as? [String: Any],
           var download = xhttp["downloadSettings"] as? [String: Any] {
            // 上下行分離時，下行是獨立連線，也要走同一個出口
            var sockopt = download["sockopt"] as? [String: Any] ?? [:]
            sockopt["dialerProxy"] = dialer
            download["sockopt"] = sockopt
            xhttp["downloadSettings"] = download
            stream["xhttpSettings"] = xhttp
        }
        return ["tag": tag, "protocol": proto, "settings": settings, "streamSettings": stream]
    }

    // MARK: - 傳輸層

    private static func streamSettings(for node: ProxyNode, extras: [String: String],
                                       defaultFingerprint: String?) -> [String: Any] {
        var stream: [String: Any] = [:]
        let path = node.wsPath ?? "/"
        let host = node.wsHost ?? ""

        switch node.proto {
        case .wireguard:
            break
        case .hysteria2:
            stream["network"] = "hysteria"
            stream["hysteriaSettings"] = ["version": 2, "auth": node.password ?? "", "udpIdleTimeout": 60]
        case .masque:
            stream["network"] = "masque"
            stream["masqueSettings"] = masqueSettings(for: node, extras: extras)
        default:
            switch node.network {
            case "ws":
                stream["network"] = "ws"
                stream["wsSettings"] = ["path": path, "host": host]
            case "httpupgrade":
                stream["network"] = "httpupgrade"
                stream["httpupgradeSettings"] = ["path": path, "host": host]
            case "grpc":
                stream["network"] = "grpc"
                stream["grpcSettings"] = ["serviceName": node.grpcServiceName ?? "",
                                          "authority": extras["authority"] ?? "",
                                          "multiMode": extras["mode"] == "multi"]
            case "xhttp":
                stream["network"] = "xhttp"
                stream["xhttpSettings"] = xhttpSettings(path: path, host: host, extras: extras)
            case "kcp":
                stream["network"] = "kcp"
                stream["kcpSettings"] = ["mtu": bounded(extras["mtu"], 21...65535) ?? 1350,
                                         "tti": bounded(extras["tti"], 10...1000) ?? 20]
            default:
                stream["network"] = "tcp"
                if extras["headerType"] == "http" {
                    var headers: [String: Any] = [:]
                    if !host.isEmpty { headers["Host"] = commaList(host) }
                    stream["tcpSettings"] = ["header": [
                        "type": "http",
                        "request": ["version": "1.1", "method": "GET", "path": commaList(path), "headers": headers],
                    ]]
                }
            }
        }

        applySecurity(&stream, node: node, extras: extras, defaultFingerprint: defaultFingerprint)
        if let mask = finalMask(for: node, extras: extras) { stream["finalmask"] = mask }
        return stream
    }

    private static func applySecurity(_ stream: inout [String: Any], node: ProxyNode, extras: [String: String],
                                      defaultFingerprint: String?) {
        guard node.proto != .wireguard else { return }
        let isQUIC = node.proto == .hysteria2 || node.proto == .masque
        let fingerprint = node.fingerprint ?? (isQUIC ? nil : defaultFingerprint) ?? ""
        if let pbk = node.realityPublicKey, !pbk.isEmpty {
            stream["security"] = "reality"
            stream["realitySettings"] = [
                "publicKey": pbk,
                "shortId": node.realityShortID ?? "",
                "serverName": node.sni ?? "",
                "fingerprint": TLSFingerprintOptions.forReality(fingerprint),
                "spiderX": extras["spx"] ?? "",
                "mldsa65Verify": extras["pqv"] ?? "",
            ]
        } else if node.tls || isQUIC {
            stream["security"] = "tls"
            var tls: [String: Any] = [
                "serverName": node.sni ?? node.wsHost ?? node.server,
                "fingerprint": fingerprint,
                "echConfigList": extras["ech"] ?? "",
                "verifyPeerCertByName": extras["vcn"] ?? "",
                "pinnedPeerCertSha256": extras["pcs"] ?? "",
            ]
            if let alpn = node.alpn, !alpn.isEmpty { tls["alpn"] = alpn } else if isQUIC { tls["alpn"] = ["h3"] }
            if let suites = extras["cs"] { tls["cipherSuites"] = suites }
            stream["tlsSettings"] = tls
        } else {
            stream["security"] = "none"
        }
    }

    /// xhttp 的文字參數：連結把它們放在 extra（JSON）或直接放在 query，後者優先。
    private static let xhttpStringKeys = [
        "xPaddingBytes", "xPaddingKey", "xPaddingHeader", "xPaddingPlacement", "xPaddingMethod",
        "sessionIDPlacement", "sessionIDKey", "sessionIDTable", "sessionIDLength",
        "seqPlacement", "seqKey", "uplinkDataPlacement", "uplinkDataKey", "uplinkHTTPMethod",
        "scMaxEachPostBytes", "scMinPostsIntervalMs", "scStreamUpServerSecs",
    ]
    private static let xhttpIntKeys = ["scMaxBufferedPosts", "serverMaxHeaderBytes", "uplinkChunkSize"]
    private static let xhttpBoolKeys = ["xPaddingObfsMode", "noSSEHeader", "noGRPCHeader"]
    static let xhttpKeys = Set(xhttpStringKeys + xhttpIntKeys + xhttpBoolKeys)

    private static func xhttpSettings(path: String, host: String, extras: [String: String]) -> [String: Any] {
        var out = jsonObject(extras["extra"]) ?? [:]
        out["path"] = path
        out["host"] = host
        out["mode"] = extras["mode"] ?? "auto"
        if let padding = extras["x_padding_bytes"] { out["xPaddingBytes"] = padding }
        for key in xhttpStringKeys { if let value = extras[key] { out[key] = value } }
        for key in xhttpIntKeys {
            guard let value = extras[key] else { continue }
            if let number = Int(value) { out[key] = number } else if value.contains("-") { out[key] = value }
        }
        for key in xhttpBoolKeys { if let value = extras[key] { out[key] = value == "true" || value == "1" } }
        // 改名前的舊鍵
        for (legacy, current) in [("sessionPlacement", "sessionIDPlacement"), ("sessionKey", "sessionIDKey")] {
            if let value = out.removeValue(forKey: legacy) ?? extras[legacy], out[current] == nil { out[current] = value }
        }
        return out
    }

    private static func masqueSettings(for node: ProxyNode, extras: [String: String]) -> [String: Any] {
        var out: [String: Any] = [:]
        if let host = node.wsHost { out["host"] = host }
        if let path = node.wsPath { out["path"] = path }
        if let headers = jsonObject(extras["headers"]) { out["headers"] = headers }
        let publicKey = extras["publickey"] ?? ""
        if node.password?.isEmpty == false || !publicKey.isEmpty {
            out["warp"] = ["privateKey": node.password ?? "", "publicKey": publicKey,
                           "address": extras["address"].map(commaList) ?? ["172.16.0.2/32"]]
        }
        return out
    }

    // MARK: - FinalMask

    private static let mkcpHeaders = ["dns": "dns", "dtls": "dtls", "srtp": "srtp", "utp": "utp",
                                      "wechat-video": "wechat", "wireguard": "wireguard"]

    private static func finalMask(for node: ProxyNode, extras: [String: String]) -> [String: Any]? {
        var mask = jsonObject(extras["fm"]) ?? [:]
        var udp = mask["udp"] as? [[String: Any]] ?? []
        func has(_ type: String) -> Bool { udp.contains { $0["type"] as? String == type } }

        if node.network == "kcp", !has("mkcp-legacy") {
            // 每個遮罩只能帶一個欄位；鏈的最後一個在最外層
            if let seed = extras["seed"] {
                udp.append(["type": "mkcp-legacy", "settings": ["header": "", "value": seed]])
            }
            if let header = extras["headerType"].flatMap({ mkcpHeaders[$0] }) {
                udp.append(["type": "mkcp-legacy", "settings": ["header": header, "value": ""]])
            }
        }
        if node.proto == .hysteria2 {
            if node.obfs != nil, let password = node.obfsPassword, !has("salamander") {
                var settings: [String: Any] = ["password": password]
                if let size = node.obfsPacketSize { settings["packetSize"] = size }
                udp.append(["type": "salamander", "settings": settings])
            }
            if let ports = node.hopPorts, !has("udphop") {
                udp.append(["type": "udphop",
                            "settings": ["mode": "intervalremote", "interval": "5-10", "remotePorts": ports]])
            }
        }
        if !udp.isEmpty { mask["udp"] = udp }
        return mask.isEmpty ? nil : mask
    }

    // MARK: - 小工具

    private static func commaList(_ value: String) -> [String] {
        value.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }

    private static func bounded(_ value: String?, _ range: ClosedRange<Int>) -> Int? {
        value.flatMap(Int.init).flatMap { range.contains($0) ? $0 : nil }
    }

    /// 會改變撥號方式或指向本機檔案的鍵。連結來自外部，不能讓它決定這些。
    private static let hostLocalKeys: Set<String> = ["dialerproxy", "certificatefile", "keyfile", "masterkeylog"]

    /// 解析連結夾帶的 JSON 物件，並移除 hostLocalKeys。巢狀過深或不是物件就視為沒有。
    static func jsonObject(_ text: String?) -> [String: Any]? {
        guard let text, let object = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any] else {
            return nil
        }
        return sanitized(object, depth: 16) as? [String: Any]
    }

    private static func sanitized(_ value: Any, depth: Int) -> Any? {
        guard depth > 0 else { return nil }
        if let object = value as? [String: Any] {
            var out: [String: Any] = [:]
            for (key, child) in object where !hostLocalKeys.contains(key.lowercased()) {
                guard let clean = sanitized(child, depth: depth - 1) else { return nil }
                out[key] = clean
            }
            return out
        }
        if let list = value as? [Any] {
            var out: [Any] = []
            for child in list {
                guard let clean = sanitized(child, depth: depth - 1) else { return nil }
                out.append(clean)
            }
            return out
        }
        return value
    }
}
