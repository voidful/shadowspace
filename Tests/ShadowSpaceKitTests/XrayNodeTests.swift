import XCTest
@testable import ShadowSpaceKit

/// 3x-ui v3 產生的分享連結：解析、交給哪個核心、轉成設定、再匯出成連結。
final class XrayNodeTests: XCTestCase {
    private let uuid = "9a4b2c33-1111-4222-8333-444455556666"

    private func parse(_ link: String, file: StaticString = #filePath, line: UInt = #line) throws -> ProxyNode {
        try XCTUnwrap(URIParser.parse(link), link, file: file, line: line)
    }

    private func vmess(_ fields: [String: Any]) throws -> ProxyNode {
        var json: [String: Any] = ["v": "2", "ps": "vm", "add": "a.example", "port": 443, "id": uuid, "scy": "auto"]
        json.merge(fields) { _, new in new }
        return try parse("vmess://" + (try JSONSerialization.data(withJSONObject: json)).base64EncodedString())
    }

    private func stream(_ node: ProxyNode) throws -> [String: Any] {
        try XCTUnwrap(XrayConfigBuilder.outbound(for: node, tag: "n", dialer: "egress")["streamSettings"] as? [String: Any])
    }

    /// 匯出的連結讀回來要是同一個節點（id 以外的欄位全部相同）。
    private func assertRoundTrip(_ node: ProxyNode, file: StaticString = #filePath, line: UInt = #line) throws {
        let link = try XCTUnwrap(NodeShare.uri(for: node), node.name, file: file, line: line)
        var again = try parse(link, file: file, line: line)
        again.id = node.id
        XCTAssertEqual(again, node, link, file: file, line: line)
    }

    // MARK: - 選擇核心

    /// 一般 REALITY / WS / gRPC 節點帶了 Xray 客戶端才用得到的附加參數時，仍由 sing-box 直接連線。
    func testPlainLinksStayOnSingBox() throws {
        for query in [
            "type=tcp&security=reality&pbk=K&sid=ab&sni=a.example&fp=chrome&flow=xtls-rprx-vision&spx=%2Fabc&encryption=none",
            "type=ws&path=%2Fw&host=h.example&security=tls&sni=a.example",
            "type=grpc&serviceName=g&security=tls&mode=gun",
            "type=httpupgrade&path=%2Fu&host=h.example&security=tls",
            "type=tcp&headerType=none&security=tls",
        ] {
            let node = try parse("vless://\(uuid)@a.example:443?\(query)#n")
            XCTAssertFalse(node.needsXray, query)
            XCTAssertNil(node.xray, query)
        }
    }

    func testXrayOnlyFeaturesAreDetected() throws {
        for query in [
            "type=xhttp&path=%2Fx&mode=auto&security=tls",
            "type=kcp&headerType=wechat-video&seed=s",
            "type=tcp&security=tls&encryption=mlkem768x25519plus.native.0rtt.KEY",
            "type=tcp&security=reality&pbk=K&pqv=VERIFY",
            "type=tcp&security=tls&ech=ECHCONFIG",
            "type=tcp&security=tls&pcs=abcd",
            "type=tcp&security=tls&vcn=z.example",
            "type=tcp&security=none&headerType=http&path=%2F&host=h.example",
            "type=ws&path=%2F&fm=%7B%22tcp%22%3A%5B%5D%7D",
            "type=grpc&serviceName=g&authority=au.example",
        ] {
            let node = try parse("vless://\(uuid)@a.example:443?\(query)#n")
            XCTAssertTrue(node.needsXray, query)
            XCTAssertFalse(NativeEngineAdapter.isSupported(node), query)
            try assertRoundTrip(node)
        }
    }

    // MARK: - 各協議

    func testXHTTPParameters() throws {
        let extra = #"{"xmux":{"maxConcurrency":"16-32"},"downloadSettings":{"address":"d.example","port":443,"sockopt":{"dialerProxy":"evil","mark":1}}}"#
        let encoded = try XCTUnwrap(extra.addingPercentEncoding(withAllowedCharacters: .alphanumerics))
        let node = try parse("vless://\(uuid)@a.example:443?type=xhttp&path=%2Fx&host=h.example&mode=packet-up"
            + "&security=reality&pbk=K&sid=ab&sni=s.example&fp=edge&x_padding_bytes=100-1000&scMaxBufferedPosts=30&extra=\(encoded)#x")
        XCTAssertEqual(node.network, "xhttp")
        XCTAssertEqual(node.transportLabel, "XHTTP")

        let stream = try stream(node)
        let xhttp = try XCTUnwrap(stream["xhttpSettings"] as? [String: Any])
        XCTAssertEqual(xhttp["path"] as? String, "/x")
        XCTAssertEqual(xhttp["host"] as? String, "h.example")
        XCTAssertEqual(xhttp["mode"] as? String, "packet-up")
        XCTAssertEqual(xhttp["xPaddingBytes"] as? String, "100-1000")
        XCTAssertEqual(xhttp["scMaxBufferedPosts"] as? Int, 30)
        XCTAssertEqual((xhttp["xmux"] as? [String: Any])?["maxConcurrency"] as? String, "16-32")
        // 連結不能指定撥號出口；上下行分離的下行也要走 sing-box
        let sockopt = ((xhttp["downloadSettings"] as? [String: Any])?["sockopt"]) as? [String: Any]
        XCTAssertEqual(sockopt?["dialerProxy"] as? String, "egress")
        XCTAssertEqual((stream["sockopt"] as? [String: Any])?["dialerProxy"] as? String, "egress")
        // 伺服器只接受帶後量子金鑰的指紋
        XCTAssertEqual((stream["realitySettings"] as? [String: Any])?["fingerprint"] as? String, "chrome")
        try assertRoundTrip(node)
    }

    func testVMessVariants() throws {
        let xhttp = try vmess(["net": "xhttp", "type": "stream-up", "path": "/x", "host": "h.example", "tls": "tls",
                               "sni": "s.example", "xPaddingBytes": "1-2", "xmux": ["maxConcurrency": "4"]])
        XCTAssertEqual(xhttp.xray?["mode"], "stream-up")
        XCTAssertEqual((try stream(xhttp)["xhttpSettings"] as? [String: Any])?["xPaddingBytes"] as? String, "1-2")

        let kcp = try vmess(["net": "kcp", "type": "wechat-video", "path": "seed!", "mtu": 1300])
        XCTAssertEqual(kcp.xray?["seed"], "seed!")
        XCTAssertEqual((try stream(kcp)["kcpSettings"] as? [String: Any])?["mtu"] as? Int, 1300)
        let masks = (try stream(kcp)["finalmask"] as? [String: Any])?["udp"] as? [[String: Any]]
        XCTAssertEqual(masks?.count, 2)

        let reality = try vmess(["net": "tcp", "type": "none", "tls": "reality", "pbk": "K", "sid": "ab", "sni": "s.example", "fp": "chrome"])
        XCTAssertFalse(reality.needsXray)
        XCTAssertEqual(reality.realityPublicKey, "K")

        let http = try vmess(["net": "tcp", "type": "http", "path": "/a,/b", "host": "h.example"])
        XCTAssertTrue(http.needsXray)

        for node in [xhttp, kcp, reality, http] { try assertRoundTrip(node) }
    }

    func testTrojanSecurityModes() throws {
        let reality = try parse("trojan://p%40ss@a.example:443?type=tcp&security=reality&pbk=K&sid=ab&sni=s.example&fp=chrome#t")
        XCTAssertEqual(reality.realityPublicKey, "K")
        XCTAssertFalse(reality.needsXray)
        XCTAssertFalse(NativeEngineAdapter.isSupported(reality))
        let plain = try parse("trojan://pw@a.example:80?type=ws&path=%2F&security=none#t")
        XCTAssertFalse(plain.tls)
        let classic = try parse("trojan://pw@a.example:443#t")
        XCTAssertTrue(classic.tls)
        for node in [reality, plain, classic] { try assertRoundTrip(node) }
    }

    func testShadowsocksWithTransport() throws {
        let userinfo = Data("aes-256-gcm:pw".utf8).base64EncodedString().replacingOccurrences(of: "=", with: "")
        let plain = try parse("ss://\(userinfo)@a.example:8388?type=tcp#ss")
        XCTAssertFalse(plain.needsXray)
        let ws = try parse("ss://\(userinfo)@a.example:443?type=ws&path=%2Fw&security=tls&sni=s.example#ss")
        XCTAssertTrue(ws.needsXray)
        XCTAssertEqual(try stream(ws)["network"] as? String, "ws")
        let obfs = try parse("ss://\(userinfo)@a.example:80?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dh.example#ss")
        XCTAssertTrue(obfs.needsXray)
        XCTAssertNotNil(try stream(obfs)["tcpSettings"])
        for node in [plain, ws, obfs] { try assertRoundTrip(node) }
    }

    func testHysteria2GeckoAndPortHopping() throws {
        let link = "hysteria2://pw@a.example:443?sni=s.example&insecure=1&obfs=gecko&obfs-password=op"
            + "&minPacketSize=600&maxPacketSize=1100&mport=20000-30000,40000#h"
        let node = try parse(link)
        XCTAssertFalse(node.needsXray)
        let outbound = SingBoxConfigBuilder.outbound(for: node, tag: "h")
        XCTAssertEqual(outbound["server_ports"] as? [String], ["20000:30000", "40000:40000"])
        let obfs = try XCTUnwrap(outbound["obfs"] as? [String: Any])
        XCTAssertEqual(obfs["type"] as? String, "gecko")
        XCTAssertEqual(obfs["min_packet_size"] as? Int, 600)
        XCTAssertEqual(obfs["max_packet_size"] as? Int, 1100)
        try assertRoundTrip(node)

        XCTAssertEqual(try parse("hy2://pw@a.example:443,20000-30000?insecure=1#h").hopPorts, "443,20000-30000")

        let pinned = try parse(link.replacingOccurrences(of: "#h", with: "&pinSHA256=AB%3ACD#h"))
        XCTAssertTrue(pinned.needsXray)
        let udp = (try stream(pinned)["finalmask"] as? [String: Any])?["udp"] as? [[String: Any]]
        XCTAssertEqual(udp?.map { $0["type"] as? String }, ["salamander", "udphop"])
        try assertRoundTrip(pinned)
    }

    func testTUICRelayMode() throws {
        let node = try parse("tuic://\(uuid):pw@a.example:443?congestion_control=bbr&udp_relay_mode=quic&alpn=h3&sni=s.example#t")
        XCTAssertEqual(SingBoxConfigBuilder.outbound(for: node, tag: "t")["udp_relay_mode"] as? String, "quic")
        try assertRoundTrip(node)
    }

    func testWireGuardLink() throws {
        // 金鑰是 base64，可能含「/」與「+」
        let key = "ab/cd+ef0123456789012345678901234567890123A="
        let encoded = try XCTUnwrap(key.addingPercentEncoding(withAllowedCharacters: .alphanumerics))
        for userinfo in [encoded, key] {
            let node = try parse("wireguard://\(userinfo)@a.example:51820?publickey=\(encoded)&address=10.0.0.2,fd00::2&mtu=1400&reserved=1,2,3&presharedkey=\(encoded)#wg")
            XCTAssertEqual(node.wgPrivateKey, key)
            XCTAssertEqual(node.server, "a.example")
            XCTAssertEqual(node.wgPeerPublicKey, key)
            XCTAssertEqual(node.wgLocalAddress, ["10.0.0.2/32", "fd00::2/128"])
            XCTAssertEqual(node.wgReserved, [1, 2, 3])
            XCTAssertFalse(node.needsXray)
            try assertRoundTrip(node)
        }
        let masked = try parse("wireguard://\(encoded)@a.example:51820?publickey=\(encoded)&address=10.0.0.2%2F32&fm=%7B%22udp%22%3A%5B%7B%22type%22%3A%22noise%22%7D%5D%7D#wg")
        XCTAssertTrue(masked.needsXray)
        try assertRoundTrip(masked)
    }

    func testMASQUELink() throws {
        let node = try parse("masque://a.example:443?type=masque&path=%2Fm&headers=%7B%22Authorization%22%3A%22Basic%20eDp5%22%7D&sni=s.example&pcs=abcd#m")
        XCTAssertTrue(node.needsXray)
        let settings = try XCTUnwrap(try stream(node)["masqueSettings"] as? [String: Any])
        XCTAssertEqual(settings["path"] as? String, "/m")
        XCTAssertEqual((settings["headers"] as? [String: Any])?["Authorization"] as? String, "Basic eDp5")
        try assertRoundTrip(node)
    }

    /// 只有 Telegram 或 AmneziaVPN 能用的連結要回報為無法辨識，不可變成錯誤的節點。
    func testUnsupportedLinksAreReported() {
        let result = URIParser.classify("vpn://abcdef\ntg://proxy?server=a.example&port=443&secret=00")
        XCTAssertTrue(result.nodes.isEmpty)
        XCTAssertEqual(result.unparsedLines.count, 2)
    }

    // MARK: - 設定產生

    func testHostLocalKeysAreStrippedFromLinkJSON() {
        let json = #"{"a":{"DialerProxy":"x","certificateFile":"/etc/passwd","ok":[{"keyFile":"k","v":1}]},"masterKeyLog":"/tmp/k"}"#
        let clean = XrayConfigBuilder.jsonObject(json)
        XCTAssertEqual(clean as NSDictionary?, ["a": ["ok": [["v": 1]]]])
        XCTAssertNil(XrayConfigBuilder.jsonObject(String(repeating: #"{"a":"#, count: 40) + "1" + String(repeating: "}", count: 40)))
        XCTAssertNil(XrayConfigBuilder.jsonObject("[1]"))
    }

    func testBridgeWiring() throws {
        var relay = ProxyNode(name: "relay", proto: .shadowsocks, server: "r.example", port: 8388)
        relay.method = "aes-256-gcm"
        relay.password = "pw"
        let direct = try parse("vless://\(uuid)@a.example:443?type=xhttp&path=%2F#direct")
        var chained = try parse("vless://\(uuid)@b.example:443?type=xhttp&path=%2F#chained")
        chained.dialerNodeID = relay.id
        let rejected = try parse("vless://\(uuid)@c.example:443?type=xhttp&path=%2F#rejected")

        var settings = AppSettings()
        settings.tunMode = true
        let bridge = XrayBridge(ports: [direct.id: 20001, chained.id: 20002], egressPort: 20000,
                                password: "pw", binaryPath: "/x/xray")
        let json = SingBoxConfigBuilder.build(nodes: [relay, direct, chained, rejected], selectedID: direct.id,
                                              settings: settings, mode: .rule, xray: bridge).json

        let outbounds = Dictionary(uniqueKeysWithValues: (json["outbounds"] as! [[String: Any]]).map { ($0["tag"] as! String, $0) })
        XCTAssertEqual(outbounds["direct"]?["server_port"] as? Int, 20001)
        XCTAssertEqual(outbounds["chained"]?["server_port"] as? Int, 20002)
        XCTAssertNil(outbounds["chained"]?["detour"])
        XCTAssertEqual(outbounds["rejected"]?["server_port"] as? Int, 1)

        // Xray 對外連線的規則要排在拒絕 QUIC、sniff 與所有分流規則之前（Xray 節點自己可能就用 UDP 443）
        let rules = try XCTUnwrap((json["route"] as? [String: Any])?["rules"] as? [[String: Any]])
        XCTAssertEqual(rules[0]["auth_user"] as? [String], [chained.id.uuidString])
        XCTAssertEqual(rules[0]["outbound"] as? String, "relay")
        XCTAssertEqual(rules[1...2].map { $0["inbound"] as? [String] }, [["xray-egress"], ["xray-egress"]])
        XCTAssertEqual(rules[1]["action"] as? String, "resolve")   // 節點位址查不到時要能沿用上次的結果
        XCTAssertNil(rules[1]["disable_optimistic_cache"])
        XCTAssertEqual(rules[2]["outbound"] as? String, "DIRECT")
        XCTAssertEqual(rules[3]["process_path"] as? [String], ["/x/xray"])
        XCTAssertEqual(rules[4...5].map { $0["action"] as? String }, ["reject", "sniff"])
        // 直連的網站則一定要用新查到的位址
        let resolver = outbounds["DIRECT"]?["domain_resolver"] as? [String: Any]
        XCTAssertEqual(resolver?["disable_optimistic_cache"] as? Bool, true)

        let egress = try XCTUnwrap((json["inbounds"] as? [[String: Any]])?.first { $0["tag"] as? String == "xray-egress" })
        XCTAssertEqual(egress["listen"] as? String, "127.0.0.1")
        XCTAssertEqual((egress["users"] as? [[String: String]])?.count, 2)

        // Xray 端：每個節點一個入口，且只接到自己的出口
        let xray = XrayConfigBuilder.build(nodes: [direct, chained], bridge: bridge, defaultFingerprint: "chrome")
        let routing = (xray["routing"] as? [String: Any])?["rules"] as? [[String: Any]]
        XCTAssertEqual(routing?.count, 2)
        XCTAssertEqual((xray["outbounds"] as? [[String: Any]])?.first?["protocol"] as? String, "blackhole")
    }

    func testNoXrayNodesLeavesConfigUntouched() {
        let node = ProxyNode(name: "n", proto: .socks, server: "a.example", port: 1080)
        let json = SingBoxConfigBuilder.build(nodes: [node], selectedID: nil, settings: AppSettings(), mode: .rule).json
        XCTAssertEqual((json["inbounds"] as? [[String: Any]])?.count, 1)
        let rules = (json["route"] as? [String: Any])?["rules"] as? [[String: Any]]
        XCTAssertEqual(rules?.first?["action"] as? String, "sniff")
    }

    // MARK: - 核心管理

    func testParseCoreVersion() {
        XCTAssertEqual(EngineManager.parseVersion("sing-box version 1.14.11\n\nEnvironment: go1.25"), "1.14.11")
        XCTAssertEqual(EngineManager.parseVersion("Xray 26.12.22 (Xray, Penetrates Everything.) cb0b20e (go1.27.5 darwin/arm64)\n"), "26.12.22")
        XCTAssertNil(EngineManager.parseVersion(""))
    }

    func testLoopbackPortsAreDistinctAndFree() throws {
        let ports = try LoopbackPorts.allocate(20)
        XCTAssertEqual(Set(ports).count, 20)
        XCTAssertEqual(Set(try LoopbackPorts.allocate(20)).count, 20)
    }

    func testBusyPortIsNotFree() throws {
        let port = try LoopbackPorts.allocate(1)[0]
        XCTAssertTrue(LoopbackPorts.isFree(port))
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(fd) }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = UInt16(port).bigEndian
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        XCTAssertEqual(bound, 0)
        XCTAssertEqual(listen(fd, 1), 0)
        XCTAssertFalse(LoopbackPorts.isFree(port))
        XCTAssertFalse(LoopbackPorts.isFree(70_000))
    }
}
