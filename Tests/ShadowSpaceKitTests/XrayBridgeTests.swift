import CryptoKit
import Network
import XCTest
@testable import ShadowSpaceKit

/// 在本機架一個 Xray 伺服器，讓 3x-ui 的每種連線方式都走完整路徑連一次：
/// 分享連結 → 解析 → sing-box 設定與 Xray 轉接 → 伺服器 → 目標網站。
/// 需要 `make engine` 下載的核心；沒有就略過。
final class XrayBridgeTests: XCTestCase {

    /// 一種連線方式：伺服器的 inbound，以及 3x-ui 會給使用者的連結。
    private struct Route {
        let name: String
        let inbound: [String: Any]
        let link: String
        /// 預期由哪個核心連線
        let viaXray: Bool
    }

    private static let uuid = "9a4b2c33-1111-4222-8333-444455556666"
    private static let host = "dest.test"

    private var processes: [Process] = []
    private var listeners: [NWListener] = []

    override func tearDown() {
        processes.forEach { $0.terminate() }
        listeners.forEach { $0.cancel() }
        super.tearDown()
    }

    func testEveryTransportCarriesTraffic() throws {
        let bin = try binaries()
        let routes = try makeRoutes(xray: bin.xray)
        let target = try startTarget()
        try startServer(bin.xray, inbounds: routes.map(\.inbound), target: target)

        let nodes = try routes.map { route -> ProxyNode in
            let node = try XCTUnwrap(URIParser.parse(route.link), route.name)
            XCTAssertEqual(node.needsXray, route.viaXray, route.name)
            return node
        }
        let entry = try startClient(bin, nodes: nodes)
        for (index, failure) in probe(entry).enumerated() where failure != nil {
            XCTFail("\(routes[index].name)：\(failure!)")
        }
    }

    /// 節點鏈：目標伺服器的網域只有中轉解析得到，連得上就證明確實經過中轉。
    func testRelayChainsAcrossCores() throws {
        let bin = try binaries()
        let ports = try LoopbackPorts.allocate(2)
        let method = "aes-256-gcm"
        let shadowsocks: [String: Any] = inbound(ports[0], "shadowsocks", ["method": method, "password": "pw", "network": "tcp,udp"])
        let xhttp = vless(ports[1], ["network": "xhttp", "xhttpSettings": ["path": "/x"]])
        try startServer(bin.xray, inbounds: [shadowsocks, xhttp], target: try startTarget())

        func ss(_ server: String) -> ProxyNode {
            var node = ProxyNode(name: "ss", proto: .shadowsocks, server: server, port: ports[0])
            node.method = method
            node.password = "pw"
            return node
        }
        func viaXray(_ server: String) -> ProxyNode {
            var node = ProxyNode(name: "xhttp", proto: .vless, server: server, port: ports[1])
            node.uuid = Self.uuid
            node.network = "xhttp"
            node.wsPath = "/x"
            return node
        }
        let relays = [ss("127.0.0.1"), viaXray("127.0.0.1")]
        var chained: [ProxyNode] = []
        for relay in relays {
            for var node in [ss("only-via-relay.test"), viaXray("only-via-relay.test")] {
                node.dialerNodeID = relay.id
                node.name = "\(relay.name) → \(node.name)"
                chained.append(node)
            }
        }
        let unreachable = viaXray("only-via-relay.test")   // 對照組：沒有中轉就連不上
        let nodes = relays + chained + [unreachable]
        let results = probe(try startClient(bin, nodes: nodes))
        for (node, failure) in zip(nodes, results) {
            if node.id == unreachable.id {
                XCTAssertNotNil(failure, "沒有經過中轉卻連得上")
            } else {
                XCTAssertNil(failure, node.name)
            }
        }
    }

    /// 一個格式錯誤的節點只影響自己。
    func testBadNodeIsRejectedAlone() throws {
        let bin = try binaries()
        let good = try XCTUnwrap(URIParser.parse("vless://\(Self.uuid)@127.0.0.1:443?type=xhttp&path=%2F#good"))
        let bad = try XCTUnwrap(URIParser.parse("vless://\(Self.uuid)@127.0.0.1:443?type=tcp&encryption=nonsense#bad"))
        let bridge = XrayBridge(ports: [good.id: 20001, bad.id: 20002], egressPort: 20000, password: "pw")
        let result = EngineManager.prepareXray(binary: bin.xray, nodes: [bad, good], bridge: bridge, defaultFingerprint: nil)
        XCTAssertNotNil(result.launch)
        XCTAssertEqual(Array(result.rejected.keys), [bad.id])
    }

    // MARK: - 連線方式

    private func makeRoutes(xray: URL) throws -> [Route] {
        func tool(_ arguments: String...) -> String { EngineManager.runProcess(xray, arguments).1 }
        func value(_ output: String, _ label: String) throws -> String {
            let line = try XCTUnwrap(output.split(whereSeparator: \.isNewline).first { $0.contains(label) }, label)
            return line.split(separator: ":", maxSplits: 1)[1].trimmingCharacters(in: CharacterSet(charactersIn: " \","))
        }
        func query(_ items: [String: String]) -> String {
            items.map { "\($0)=\($1.addingPercentEncoding(withAllowedCharacters: .alphanumerics)!)" }.joined(separator: "&")
        }
        func json(_ object: Any) throws -> String {
            String(decoding: try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]), as: UTF8.self)
        }

        // 憑證加很多網域撐大：REALITY 的 ML-DSA-65 簽章要藏在夠長的憑證裡
        let names = [Self.host] + (0..<120).map { "padding-domain-name-\($0).\(Self.host)" }
        let certOutput = EngineManager.runProcess(xray, ["tls", "cert"] + names.map { "--domain=\($0)" }).1
        let cert = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(certOutput.utf8)) as? [String: Any])
        let pem = try XCTUnwrap(cert["certificate"] as? [String])
        let der = try XCTUnwrap(Data(base64Encoded: pem.filter { !$0.hasPrefix("-----") }.joined()))
        let pin = SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
        func tls(_ alpn: String...) -> [String: Any] {
            ["security": "tls", "tlsSettings": ["alpn": alpn, "certificates": [cert]]]
        }

        let realityKeys = tool("x25519"), mldsa = tool("mldsa65")
        let publicKey = try value(realityKeys, "PublicKey")
        var ports = try LoopbackPorts.allocate(40)[...]
        let decoy = ports.removeFirst()   // REALITY 借用的網站
        func reality(mldsa65: Bool = false) throws -> [String: Any] {
            var settings: [String: Any] = ["target": "127.0.0.1:\(decoy)", "serverNames": [Self.host], "shortIds": ["ab12"],
                                           "privateKey": try value(realityKeys, "PrivateKey")]
            if mldsa65 { settings["mldsa65Seed"] = try value(mldsa, "Seed") }
            return ["security": "reality", "realitySettings": settings]
        }
        let realityLink = ["security": "reality", "pbk": publicKey, "sid": "ab12", "sni": Self.host, "fp": "chrome", "spx": "/"]
        let pinned = ["security": "tls", "sni": Self.host, "fp": "chrome", "pcs": pin]
        let insecure = ["security": "tls", "sni": Self.host, "fp": "chrome", "allowInsecure": "1"]

        var routes = [Route(name: "decoy", inbound: vless(decoy, merge(["network": "tcp"], tls("h2", "http/1.1"))),
                            link: "vless://\(Self.uuid)@127.0.0.1:\(decoy)?\(query(insecure.merging(["type": "tcp"]) { $1 }))", viaXray: false)]

        func addVLESS(_ name: String, _ stream: [String: Any], _ link: [String: String], xray viaXray: Bool,
                      flow: String = "", decryption: String = "none") {
            let port = ports.removeFirst()
            var items = link
            if !flow.isEmpty { items["flow"] = flow }
            routes.append(Route(name: name, inbound: vless(port, stream, flow: flow, decryption: decryption),
                                link: "vless://\(Self.uuid)@127.0.0.1:\(port)?\(query(items))#\(name)", viaXray: viaXray))
        }
        func add(_ name: String, _ proto: String, _ settings: [String: Any], _ stream: [String: Any], xray viaXray: Bool,
                 link: (Int) throws -> String) rethrows {
            let port = ports.removeFirst()
            var server = inbound(port, proto, settings)
            server["streamSettings"] = stream
            routes.append(Route(name: name, inbound: server, link: try link(port), viaXray: viaXray))
        }

        let vision = "xtls-rprx-vision"
        let xhttp: [String: Any] = ["network": "xhttp", "xhttpSettings": ["path": "/x"]]
        let xhttpLink = ["type": "xhttp", "path": "/x"]

        // VLESS
        addVLESS("REALITY + Vision", merge(["network": "tcp"], try reality()), realityLink.merging(["type": "tcp"]) { $1 },
                 xray: false, flow: vision)
        addVLESS("REALITY + ML-DSA-65", merge(["network": "tcp"], try reality(mldsa65: true)),
                 realityLink.merging(["type": "tcp", "pqv": try value(mldsa, "Verify")]) { $1 }, xray: true, flow: vision)
        addVLESS("XHTTP + REALITY", merge(xhttp, try reality()), merge(xhttpLink, realityLink, ["mode": "auto"]), xray: true)
        addVLESS("XHTTP packet-up", xhttp, merge(xhttpLink, ["mode": "packet-up", "extra": try json([
            "xmux": ["maxConcurrency": "4-8"], "xPaddingBytes": "100-500"])]), xray: true)
        addVLESS("XHTTP + TLS stream-up", merge(xhttp, tls("h2")), merge(xhttpLink, pinned, ["mode": "stream-up", "alpn": "h2"]), xray: true)
        addVLESS("XHTTP + HTTP/3", merge(xhttp, tls("h3")), merge(xhttpLink, pinned, ["alpn": "h3"]), xray: true)
        let splitPort = ports.first!   // 上下行分離：下行另開一條連線
        addVLESS("XHTTP 上下行分離", merge(xhttp, tls("h2")), merge(xhttpLink, pinned, ["alpn": "h2", "extra": try json([
            "downloadSettings": ["address": "127.0.0.1", "port": splitPort, "network": "xhttp", "security": "tls",
                                 "tlsSettings": ["serverName": Self.host, "pinnedPeerCertSha256": pin, "alpn": ["h2"]],
                                 "xhttpSettings": ["path": "/x"]]])]), xray: true)
        addVLESS("mKCP", ["network": "kcp", "finalmask": ["udp": [
            ["type": "mkcp-legacy", "settings": ["header": "", "value": "seed!"]],
            ["type": "mkcp-legacy", "settings": ["header": "wechat", "value": ""]],
        ]]], ["type": "kcp", "headerType": "wechat-video", "seed": "seed!"], xray: true)
        addVLESS("TCP HTTP 偽裝", ["network": "tcp", "tcpSettings": ["header": ["type": "http"]]],
                 ["type": "tcp", "headerType": "http", "path": "/", "host": "h.example"], xray: true)
        addVLESS("HTTPUpgrade", ["network": "httpupgrade", "httpupgradeSettings": ["path": "/u", "host": "h.example"]],
                 ["type": "httpupgrade", "path": "/u?ed=2560", "host": "h.example"], xray: false)
        addVLESS("WebSocket + TLS", merge(["network": "ws", "wsSettings": ["path": "/w"]], tls("http/1.1")),
                 merge(insecure, ["type": "ws", "path": "/w?ed=2048"]), xray: false)
        addVLESS("gRPC", merge(["network": "grpc", "grpcSettings": ["serviceName": "g"]], tls("h2")),
                 merge(insecure, ["type": "grpc", "serviceName": "g"]), xray: false)
        addVLESS("gRPC + authority", merge(["network": "grpc", "grpcSettings": ["serviceName": "g"]], tls("h2")),
                 merge(pinned, ["type": "grpc", "serviceName": "g", "authority": "au.example", "mode": "multi"]), xray: true)
        addVLESS("FinalMask 分片", merge(["network": "tcp"], tls("h2")),
                 merge(pinned, ["type": "tcp", "fm": try json(["tcp": [["type": "fragment", "settings": [
                    "packets": "tlshello", "length": "100-200", "delay": "1-5"]]]])]), xray: true, flow: vision)
        let encryption = tool("vlessenc")
        addVLESS("VLESS 加密", ["network": "tcp"], ["type": "tcp", "encryption": try value(encryption, "\"encryption\"")],
                 xray: true, flow: vision, decryption: try value(encryption, "\"decryption\""))

        // VMess
        let vmessUsers: [String: Any] = ["users": [["id": Self.uuid]]]
        func vmess(_ port: Int, _ fields: [String: Any]) throws -> String {
            let all = fields.merging(["v": "2", "ps": "vm", "add": "127.0.0.1", "port": port, "id": Self.uuid, "scy": "auto"]) { $1 }
            return "vmess://" + Data(try json(all).utf8).base64EncodedString()
        }
        try add("VMess + XHTTP", "vmess", vmessUsers, xhttp, xray: true) {
            try vmess($0, ["net": "xhttp", "type": "auto", "path": "/x"])
        }
        try add("VMess + REALITY", "vmess", vmessUsers, merge(["network": "tcp"], try reality()), xray: false) {
            try vmess($0, ["net": "tcp", "type": "none", "tls": "reality", "pbk": publicKey, "sid": "ab12", "sni": Self.host, "fp": "chrome"])
        }

        // Trojan
        let trojan: [String: Any] = ["users": [["password": "p@ss"]]]
        add("Trojan + REALITY", "trojan", trojan, merge(["network": "tcp"], try reality()), xray: false) {
            "trojan://p%40ss@127.0.0.1:\($0)?\(query(merge(realityLink, ["type": "tcp"])))"
        }
        add("Trojan + WS + 憑證指紋", "trojan", trojan,
            merge(["network": "ws", "wsSettings": ["path": "/w"]], tls("http/1.1")), xray: true) {
            "trojan://p%40ss@127.0.0.1:\($0)?\(query(merge(pinned, ["type": "ws", "path": "/w"])))"
        }

        // Shadowsocks
        let ss: [String: Any] = ["method": "aes-256-gcm", "password": "pw", "network": "tcp,udp"]
        let ssUser = Data("aes-256-gcm:pw".utf8).base64EncodedString()
        add("Shadowsocks + WS", "shadowsocks", ss, ["network": "ws", "wsSettings": ["path": "/w"]], xray: true) {
            "ss://\(ssUser)@127.0.0.1:\($0)?type=ws&path=%2Fw"
        }
        add("Shadowsocks + HTTP 偽裝", "shadowsocks", ss, ["network": "tcp", "tcpSettings": ["header": ["type": "http"]]], xray: true) {
            "ss://\(ssUser)@127.0.0.1:\($0)?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dh.example"
        }

        // Hysteria 2
        let hysteria: [String: Any] = ["version": 2, "users": [["auth": "pw", "email": "u"]]]
        let gecko: [String: Any] = merge(["network": "hysteria", "hysteriaSettings": ["version": 2], "finalmask": ["udp": [
            ["type": "salamander", "settings": ["password": "obfs-pw", "packetSize": "600-1100"]]]]], tls("h3"))
        let geckoLink = ["sni": Self.host, "obfs": "gecko", "obfs-password": "obfs-pw", "minPacketSize": "600", "maxPacketSize": "1100"]
        add("Hysteria 2 Gecko + 跳埠", "hysteria", hysteria, gecko, xray: false) {
            "hysteria2://pw@127.0.0.1:\($0)?\(query(merge(geckoLink, ["insecure": "1", "mport": "\($0)-\($0)"])))"
        }
        add("Hysteria 2 Gecko + 跳埠 + 憑證指紋", "hysteria", hysteria, gecko, xray: true) {
            "hysteria2://pw@127.0.0.1:\($0)?\(query(merge(geckoLink, ["pinSHA256": pin, "mport": "\($0)-\($0)"])))"
        }

        // WireGuard
        for (name, mask) in [("WireGuard", nil), ("WireGuard + FinalMask", ["udp": [["type": "salamander", "settings": ["password": "obfs-pw"]]]])]
            as [(String, [String: Any]?)] {
            let server = tool("wg"), client = tool("wg")
            try add(name, "wireguard", ["secretKey": try value(server, "PrivateKey"), "address": ["10.77.0.1/32"], "peers": [
                ["publicKey": try value(client, "PublicKey"), "allowedIPs": ["10.77.0.2/32"], "email": "u"]]],
                    mask.map { ["finalmask": $0] } ?? [:], xray: mask != nil) {
                var items = ["publickey": try value(server, "PublicKey"), "address": "10.77.0.2/32", "mtu": "1400"]
                if let mask { items["fm"] = try json(mask) }
                let key = try value(client, "PrivateKey").addingPercentEncoding(withAllowedCharacters: .alphanumerics)!
                return "wireguard://\(key)@127.0.0.1:\($0)?\(query(items))"
            }
        }

        // MASQUE
        try add("MASQUE", "masque", ["users": [["email": "u", "pass": "pw"]], "address": ["10.78.0.1/24"]],
                merge(["network": "masque", "masqueSettings": ["path": "/m"]], tls("h3")), xray: true) {
            let headers = ["Authorization": "Basic " + Data("u:pw".utf8).base64EncodedString()]
            return "masque://127.0.0.1:\($0)?\(query(merge(pinned, ["type": "masque", "path": "/m", "alpn": "h3", "headers": try json(headers)])))"
        }
        return routes
    }

    private func merge<V>(_ parts: [String: V]...) -> [String: V] {
        parts.reduce(into: [:]) { $0.merge($1) { _, new in new } }
    }

    private func inbound(_ port: Int, _ proto: String, _ settings: [String: Any]) -> [String: Any] {
        ["listen": "127.0.0.1", "port": port, "protocol": proto, "settings": settings]
    }

    private func vless(_ port: Int, _ stream: [String: Any], flow: String = "", decryption: String = "none") -> [String: Any] {
        merge(inbound(port, "vless", ["users": [["id": Self.uuid, "flow": flow]], "decryption": decryption]),
              ["streamSettings": stream])
    }

    // MARK: - 程序

    private func binaries() throws -> (singbox: URL, xray: URL) {
        let vendor = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .appendingPathComponent("../../vendor").standardizedFileURL
        let singbox = vendor.appendingPathComponent("sing-box"), xray = vendor.appendingPathComponent("xray")
        guard [singbox, xray].allSatisfy({ FileManager.default.isExecutableFile(atPath: $0.path) }),
              FileManager.default.fileExists(atPath: vendor.appendingPathComponent("rules").path) else {
            throw XCTSkip("請先執行 make engine")
        }
        return (singbox, xray)
    }

    private static let body = Data(repeating: 0x61, count: 1 << 20)

    /// 假的目標網站：TCP 回 1 MiB 的 HTTP 回應，UDP 原樣送回。
    /// 剛挑好的埠偶爾會被其他程式搶走，所以確定兩個都開始監聽才回傳，否則換一個。
    private func startTarget() throws -> Int {
        for _ in 0..<5 {
            let port = try LoopbackPorts.allocate(1)[0]
            let started = try startTargetListeners(port)
            listeners += started
            let deadline = Date().addingTimeInterval(3)
            while Date() < deadline {
                if started.allSatisfy({ $0.state == .ready }) { return port }
                usleep(20_000)
            }
        }
        throw EngineManager.EngineError.startFailed("假的目標網站無法啟動")
    }

    private func startTargetListeners(_ port: Int) throws -> [NWListener] {
        try [NWParameters.tcp, .udp].map { parameters in
            parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: UInt16(port))!)
            let listener = try NWListener(using: parameters)
            let isTCP = parameters.defaultProtocolStack.transportProtocol is NWProtocolTCP.Options
            listener.newConnectionHandler = { connection in
                connection.start(queue: .global())
                if isTCP {
                    connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { _, _, _, _ in
                        let head = "HTTP/1.1 200 OK\r\nContent-Length: \(Self.body.count)\r\nConnection: close\r\n\r\n"
                        connection.send(content: Data(head.utf8) + Self.body, isComplete: true, completion: .contentProcessed { _ in })
                    }
                } else {
                    func echo() {
                        connection.receiveMessage { data, _, _, error in
                            guard let data, error == nil else { return }
                            connection.send(content: data, completion: .contentProcessed { _ in echo() })
                        }
                    }
                    echo()
                }
            }
            listener.start(queue: .global())
            return listener
        }
    }

    private func startServer(_ xray: URL, inbounds: [[String: Any]], target: Int) throws {
        let config: [String: Any] = [
            "log": ["loglevel": "warning"],
            "dns": ["hosts": ["only-via-relay.test": "127.0.0.1"]],
            "inbounds": inbounds,
            // 任何目的地都轉到假網站；只有節點鏈測試用的網域會真的解析
            // （Xray 預設禁止轉往私有位址，測試環境要明確放行）
            "outbounds": [["protocol": "freedom", "settings": ["redirect": "127.0.0.1:\(target)", "finalRules": [["action": "allow"]]]],
                          ["tag": "relay", "protocol": "freedom",
                           "settings": ["targetStrategy": "ForceIP", "finalRules": [["action": "allow"]]]]],
            "routing": ["rules": [["domain": ["full:only-via-relay.test"], "outboundTag": "relay"]]],
        ]
        try run(xray, ["run", "-c", "stdin:"], stdin: JSONSerialization.data(withJSONObject: config), readyPorts:
            inbounds.filter { inbound in
                let network = (inbound["streamSettings"] as? [String: Any])?["network"] as? String ?? "tcp"
                let alpn = (((inbound["streamSettings"] as? [String: Any])?["tlsSettings"] as? [String: Any])?["alpn"] as? [String]) ?? []
                return !["kcp", "hysteria", "masque"].contains(network) && alpn != ["h3"] && inbound["protocol"] as? String != "wireguard"
            }.compactMap { $0["port"] as? Int })
    }

    /// 用 App 的設定產生器啟動 sing-box 與 Xray，並為每個節點多開一個測試入口。
    private func startClient(_ bin: (singbox: URL, xray: URL), nodes: [ProxyNode]) throws -> [(port: Int, node: ProxyNode)] {
        let xrayNodes = nodes.filter(\.needsXray)
        let ports = try LoopbackPorts.allocate(xrayNodes.count + nodes.count + 3)
        let bridge = XrayBridge(ports: Dictionary(uniqueKeysWithValues: zip(xrayNodes.map(\.id), ports)),
                                egressPort: ports[xrayNodes.count], password: "bridge")
        let prepared = EngineManager.prepareXray(binary: bin.xray, nodes: xrayNodes, bridge: bridge, defaultFingerprint: "chrome")
        XCTAssertTrue(prepared.rejected.isEmpty, "\(prepared.rejected.values)")
        if let launch = prepared.launch {
            try run(launch.binary, ["run", "-c", "stdin:"], stdin: launch.config, readyPorts: Array(bridge.ports.values))
        }

        // 預設會用到的規則集在這個環境一定更新失敗；有內嵌的起始檔，核心仍要能啟動
        var settings = AppSettings()
        settings.adBlock = true
        settings.mixedPort = ports[xrayNodes.count + 1]
        settings.apiPort = ports[xrayNodes.count + 2]
        let result = SingBoxConfigBuilder.build(nodes: nodes, selectedID: nil, settings: settings, mode: .global, xray: bridge)
        var config = result.json
        var inbounds = config["inbounds"] as! [[String: Any]]
        var route = config["route"] as! [String: Any]
        let entry = Array(zip(ports.suffix(nodes.count), nodes)).map { (port: $0, node: $1) }
        let rules = entry.map { ["inbound": ["test-\($0.port)"], "outbound": result.tagByNodeID[$0.node.id]!] as [String: Any] }
        inbounds += entry.map { ["type": "mixed", "tag": "test-\($0.port)", "listen": "127.0.0.1", "listen_port": $0.port] }
        route["rules"] = rules + (route["rules"] as! [[String: Any]])
        config["inbounds"] = inbounds
        config["route"] = route

        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("config.json")
        try SingBoxConfigBuilder.jsonData(config).write(to: file)
        try run(bin.singbox, ["run", "-c", file.path, "-D", folder.path], stdin: nil, readyPorts: entry.map(\.port))
        return entry
    }

    private func run(_ binary: URL, _ arguments: [String], stdin: Data?, readyPorts: [Int]) throws {
        let process = Process()
        process.executableURL = binary
        process.arguments = arguments
        let log = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".log")
        FileManager.default.createFile(atPath: log.path, contents: nil)
        let handle = try FileHandle(forWritingTo: log)
        process.standardOutput = handle
        process.standardError = handle
        let input = Pipe()
        process.standardInput = input
        try process.run()
        processes.append(process)
        EngineManager.feed(input, stdin ?? Data())
        addTeardownBlock { [weak self] in
            if self?.testRun?.hasSucceeded == false, let text = try? String(contentsOf: log, encoding: .utf8) {
                print("--- \(binary.lastPathComponent)\n\(text.suffix(6000))")
            }
            try? FileManager.default.removeItem(at: log)
        }
        let deadline = Date().addingTimeInterval(15)
        for port in readyPorts {
            while !isListening(port) {
                guard process.isRunning, Date() < deadline else {
                    throw EngineManager.EngineError.startFailed("\(binary.lastPathComponent) 沒有在 \(port) 上啟動")
                }
                usleep(50_000)
            }
        }
    }

    private func isListening(_ port: Int) -> Bool {
        let fd = connectLoopback(SOCK_STREAM, port)
        guard fd >= 0 else { return false }
        close(fd)
        return true
    }

    private func connectLoopback(_ type: Int32, _ port: Int) -> Int32 {
        let fd = socket(AF_INET, type, 0)
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = UInt16(port).bigEndian
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var timeout = timeval(tv_sec: 8, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        var on: Int32 = 1   // 對方先關閉時回報錯誤，不要讓整個測試程序終止
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        let result = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard result == 0 else { close(fd); return -1 }
        return fd
    }

    // MARK: - 檢查

    /// 同時從每個入口下載 1 MiB 並送一個 UDP 封包；回傳每個入口的失敗原因（nil 代表成功）。
    private func probe(_ entry: [(port: Int, node: ProxyNode)]) -> [String?] {
        var results = [String?](repeating: nil, count: entry.count)
        let lock = NSLock()
        DispatchQueue.concurrentPerform(iterations: entry.count) { index in
            let port = entry[index].port
            // 192.0.2.1 是保留給文件的位址，不經過節點不可能有回應
            let (_, output) = EngineManager.runProcess(URL(fileURLWithPath: "/usr/bin/curl"), [
                "-s", "-m", "10", "--noproxy", "", "--socks5-hostname", "127.0.0.1:\(port)", "-o", "/dev/null",
                "-w", "%{http_code} %{size_download}", "http://192.0.2.1/"])
            var failure = output == "200 \(Self.body.count)" ? nil : "TCP 得到 \(output)"
            if failure == nil, udpEcho(port) == false { failure = "UDP 沒有回應" }
            lock.lock()
            results[index] = failure
            lock.unlock()
        }
        return results
    }

    /// 透過 SOCKS5 UDP 送出封包，確認收到相同內容。UDP 可能掉包，最多試三次。
    private func udpEcho(_ port: Int) -> Bool {
        let control = connectLoopback(SOCK_STREAM, port)
        guard control >= 0 else { return false }
        defer { close(control) }
        var reply = [UInt8](repeating: 0, count: 64)
        _ = send(control, [5, 1, 0] as [UInt8], 3, 0)
        guard recv(control, &reply, 2, MSG_WAITALL) == 2 else { return false }
        _ = send(control, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0] as [UInt8], 10, 0)   // UDP ASSOCIATE
        guard recv(control, &reply, 10, MSG_WAITALL) == 10, reply[1] == 0 else { return false }
        let relay = connectLoopback(SOCK_DGRAM, Int(reply[8]) << 8 | Int(reply[9]))
        guard relay >= 0 else { return false }
        defer { close(relay) }
        var timeout = timeval(tv_sec: 3, tv_usec: 0)
        setsockopt(relay, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        let payload = (0..<600).map { UInt8(truncatingIfNeeded: $0) }
        let packet: [UInt8] = [0, 0, 0, 1, 192, 0, 2, 1, 0, 80] + payload
        for _ in 0..<3 {
            _ = send(relay, packet, packet.count, 0)
            var buffer = [UInt8](repeating: 0, count: 2048)
            let count = recv(relay, &buffer, buffer.count, 0)
            if count >= payload.count, Array(buffer[(count - payload.count)..<count]) == payload { return true }
        }
        return false
    }
}
