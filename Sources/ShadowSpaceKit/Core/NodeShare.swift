import Foundation
import AppKit
import CoreImage

/// 把節點轉回分享連結（URIParser 的反向），以及產生 QR Code。
enum NodeShare {

    private static func encodeComponent(_ s: String) -> String {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))
        return s.addingPercentEncoding(withAllowedCharacters: allowed) ?? s
    }

    private static func hostPart(_ node: ProxyNode) -> String {
        node.server.contains(":") ? "[\(node.server)]" : node.server
    }

    private static func queryString(_ items: [(String, String?)], xray: [String: String]? = nil) -> String {
        // Xray 專屬參數沿用連結的鍵名，補在一般欄位後面；同名時以一般欄位為準
        let known = Set(items.filter { $0.1?.isEmpty == false }.map(\.0))
        let extras = (xray ?? [:]).filter { !known.contains($0.key) }.sorted { $0.key < $1.key }
        let pairs = (items + extras.map { ($0.key, $0.value) }).compactMap { key, value -> String? in
            guard let value, !value.isEmpty else { return nil }
            return "\(key)=\(encodeComponent(value))"
        }
        return pairs.isEmpty ? "" : "?" + pairs.joined(separator: "&")
    }

    static func uri(for node: ProxyNode) -> String? {
        guard node.tlsCertificate == nil else { return nil } // URI cannot carry the trust anchor.
        let name = "#" + encodeComponent(node.name)
        let host = hostPart(node)
        switch node.proto {
        case .shadowsocks:
            let userinfo = Data("\(node.method ?? "aes-256-gcm"):\(node.password ?? "")".utf8)
                .base64EncodedString()
            let items = node.xray == nil ? [] : securityItems(node) + transportItems(node)
            return "ss://\(userinfo)@\(host):\(node.port)\(queryString(items, xray: node.xray))\(name)"

        case .vmess:
            var json: [String: Any] = [
                "v": "2",
                "ps": node.name,
                "add": node.server,
                "port": "\(node.port)",
                "id": node.uuid ?? "",
                "aid": "\(node.alterId ?? 0)",
                "scy": node.security ?? "auto",
                "net": vmessNet(node.network),
                "type": "none",
                "tls": node.realityPublicKey != nil ? "reality" : (node.tls ? "tls" : ""),
            ]
            if let pbk = node.realityPublicKey { json["pbk"] = pbk }
            if let sid = node.realityShortID { json["sid"] = sid }
            if let sni = node.sni { json["sni"] = sni }
            if let fp = node.fingerprint { json["fp"] = fp }
            if let alpn = node.alpn { json["alpn"] = alpn.joined(separator: ",") }
            switch node.network {
            case "ws", "http", "httpupgrade", "xhttp":
                json["path"] = node.wsPath ?? "/"
                if let h = node.wsHost { json["host"] = h }
            case "grpc":
                json["path"] = node.grpcServiceName ?? ""
            default:
                if let path = node.wsPath { json["path"] = path }
                if let h = node.wsHost { json["host"] = h }
            }
            mergeVMessExtras(node.xray ?? [:], network: node.network, into: &json)
            guard let data = try? JSONSerialization.data(withJSONObject: json, options: [.sortedKeys]) else {
                return nil
            }
            return "vmess://" + data.base64EncodedString()

        case .vless:
            var items: [(String, String?)] = [("encryption", node.xray?["encryption"] ?? "none")]
            items.append(contentsOf: securityItems(node))
            items.append(("flow", node.flow))
            items.append(contentsOf: transportItems(node))
            return "vless://\(node.uuid ?? "")@\(host):\(node.port)\(queryString(items, xray: node.xray))\(name)"

        case .trojan:
            let items = securityItems(node) + transportItems(node)
            return "trojan://\(encodeComponent(node.password ?? ""))@\(host):\(node.port)\(queryString(items, xray: node.xray))\(name)"

        case .hysteria2:
            var items: [(String, String?)] = [("sni", node.sni)]
            if node.insecure { items.append(("insecure", "1")) }
            items.append(("obfs", node.obfs))
            items.append(("obfs-password", node.obfsPassword))
            let size = (node.obfsPacketSize ?? "").split(separator: "-").map(String.init)
            if size.count == 2 { items += [("minPacketSize", size[0]), ("maxPacketSize", size[1])] }
            items.append(("mport", node.hopPorts))
            var extras = node.xray ?? [:]
            if let pin = extras.removeValue(forKey: "pcs") { extras["pinSHA256"] = pin }
            return "hysteria2://\(encodeComponent(node.password ?? ""))@\(host):\(node.port)\(queryString(items, xray: extras))\(name)"

        case .tuic:
            var items: [(String, String?)] = [
                ("sni", node.sni),
                ("congestion_control", node.congestionControl),
                ("udp_relay_mode", node.udpRelayMode),
                ("alpn", node.alpn?.joined(separator: ",")),
            ]
            if node.insecure { items.append(("allow_insecure", "1")) }
            return "tuic://\(encodeComponent(node.uuid ?? "")):\(encodeComponent(node.password ?? ""))@\(host):\(node.port)\(queryString(items))\(name)"

        case .anytls:
            var items: [(String, String?)] = [("sni", node.sni)]
            if node.insecure { items.append(("allowInsecure", "1")) }
            if let alpn = node.alpn, !alpn.isEmpty { items.append(("alpn", alpn.joined(separator: ","))) }
            return "anytls://\(encodeComponent(node.password ?? ""))@\(host):\(node.port)\(queryString(items))\(name)"

        case .socks:
            if let user = node.username {
                let userinfo = Data("\(user):\(node.password ?? "")".utf8).base64EncodedString()
                return "socks://\(userinfo)@\(host):\(node.port)\(name)"
            }
            return "socks://\(host):\(node.port)\(name)"
        case .wireguard:
            guard let key = node.wgPrivateKey, let publicKey = node.wgPeerPublicKey else { return nil }
            let items: [(String, String?)] = [
                ("publickey", publicKey),
                ("address", node.wgLocalAddress?.joined(separator: ",")),
                ("presharedkey", node.wgPresharedKey),
                ("mtu", node.wgMTU.map(String.init)),
                ("reserved", node.wgReserved?.map(String.init).joined(separator: ",")),
            ]
            return "wireguard://\(encodeComponent(key))@\(host):\(node.port)\(queryString(items, xray: node.xray))\(name)"
        case .masque:
            let items = securityItems(node) + [("type", "masque"), ("path", node.wsPath), ("host", node.wsHost)]
            let key = node.password.map { encodeComponent($0) + "@" } ?? ""
            return "masque://\(key)\(host):\(node.port)\(queryString(items, xray: node.xray))\(name)"
        }
    }

    private static func vmessNet(_ network: String?) -> String {
        switch network {
        case "ws": return "ws"
        case "grpc": return "grpc"
        case "http": return "h2"
        case "httpupgrade", "xhttp", "kcp": return network!
        default: return "tcp"
        }
    }

    /// URIParser.vmessQuery 的反向：把 Xray 參數放回 VMess JSON 的欄位。
    private static func mergeVMessExtras(_ xray: [String: String], network: String?, into json: inout [String: Any]) {
        var extras = xray
        if let nested = XrayConfigBuilder.jsonObject(extras.removeValue(forKey: "extra")) {
            json.merge(nested) { current, _ in current }
        }
        if let kind = extras.removeValue(forKey: "headerType") { json["type"] = kind }
        if network == "xhttp", let mode = extras["mode"] { json["type"] = mode }
        if let seed = extras.removeValue(forKey: "seed") { json["path"] = seed }
        json.merge(extras) { current, _ in current }
    }

    private static func securityItems(_ node: ProxyNode) -> [(String, String?)] {
        var items: [(String, String?)] = []
        if node.realityPublicKey?.isEmpty == false {
            items += [("security", "reality"), ("pbk", node.realityPublicKey), ("sid", node.realityShortID)]
        } else {
            items.append(("security", node.tls ? "tls" : "none"))
        }
        items += [("sni", node.sni), ("fp", node.fingerprint), ("alpn", node.alpn?.joined(separator: ","))]
        if node.insecure { items.append(("allowInsecure", "1")) }
        return items
    }

    private static func transportItems(_ node: ProxyNode) -> [(String, String?)] {
        switch node.network {
        case "ws":
            return [("type", "ws"), ("path", node.wsPath), ("host", node.wsHost)]
        case "grpc":
            return [("type", "grpc"), ("serviceName", node.grpcServiceName)]
        case "http":
            return [("type", "http"), ("path", node.wsPath), ("host", node.wsHost)]
        case "httpupgrade", "xhttp":
            return [("type", node.network), ("path", node.wsPath), ("host", node.wsHost)]
        case "kcp":
            return [("type", "kcp")]
        default:
            // TCP：只有 HTTP 偽裝才有路徑與主機
            return node.wsPath == nil ? [] : [("type", "tcp"), ("path", node.wsPath), ("host", node.wsHost)]
        }
    }

    // MARK: - QR Code

    static func qrImage(for string: String, side: CGFloat = 240) -> NSImage? {
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(string.utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let output = filter.outputImage else { return nil }
        let scale = side / output.extent.width
        let scaled = output.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        let rep = NSCIImageRep(ciImage: scaled)
        let image = NSImage(size: rep.size)
        image.addRepresentation(rep)
        return image
    }
}
