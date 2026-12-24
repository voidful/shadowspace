import XCTest
@testable import ShadowSpaceKit

/// 用真正的核心確認：所在網路的 DNS 不可靠（掉包、回假位址、完全被擋）時，連線能維持或很快恢復；
/// 一個壞節點也不會拖垮其他節點。需要 `make engine` 下載的核心；沒有就略過。
final class UnreliableNetworkTests: XCTestCase {
    private let singbox = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .appendingPathComponent("../../vendor/sing-box").standardizedFileURL
    private var folder: URL!
    private var dns: LocalDNS!
    private var ports: (node: Int, site: Int, proxy: Int, api: Int) = (0, 0, 0, 0)
    private var processes: [Process] = []

    override func setUp() async throws {
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: singbox.path), "請先執行 make engine")
        folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        setenv("CFFIXED_USER_HOME", folder.path, 1)   // 不要寫進使用者的 App 資料夾
        let free = try LoopbackPorts.allocate(5)
        ports = (free[0], free[1], free[2], free[3])
        dns = try LocalDNS(port: free[4])
        // 代替家裡的伺服器。site.test 只有它知道在哪裡，所以打得開就證明有經過節點
        try launch([
            "log": ["disabled": true],
            "dns": ["servers": [["type": "hosts", "tag": "hosts", "predefined": ["site.test": "127.0.0.1"]]]],
            "inbounds": [["type": "socks", "listen": "127.0.0.1", "listen_port": ports.node]],
            "outbounds": [["type": "direct"]],
            "route": ["default_domain_resolver": "hosts"],
            "experimental": ["clash_api": ["external_controller": "127.0.0.1:\(ports.site)"]],   // 當作網站
        ])
        let ready = await ClashAPIClient(port: ports.site, secret: "").waitReady(timeout: 20)
        XCTAssertTrue(ready)
    }

    override func tearDown() {
        processes.forEach { $0.terminate() }
        dns?.stop()
        unsetenv("CFFIXED_USER_HOME")
        if let folder { try? FileManager.default.removeItem(at: folder) }
    }

    /// 查過一次之後，DNS 掉包或被擋都不影響連線，重新啟動核心也一樣。
    func testKeepsWorkingWhenDNSStopsAnswering() async throws {
        var client = try await connect()
        XCTAssertTrue(siteOpens())
        dns.behaviour = .silent
        sleep(2)   // 等查到的位址過期
        XCTAssertTrue(siteOpens(), "DNS 沒有回應時斷線")

        client.terminate()
        client.waitUntilExit()
        client = try await connect()
        XCTAssertTrue(siteOpens(), "DNS 沒有回應時無法重新連線")
    }

    /// 登入旅館 Wi-Fi 之前查到的假位址，登入後要自己恢復。
    func testRecoversFromFakeAddress() async throws {
        dns.behaviour = .lying
        _ = try await connect()
        XCTAssertFalse(siteOpens())
        dns.behaviour = .honest
        for _ in 0..<10 where !siteOpens() { sleep(1) }
        XCTAssertTrue(siteOpens(), "一直使用登入前的假位址")
    }

    /// 直連等於沒開 VPN：查詢交給系統的 DNS（旅館登入頁常常只有它查得到），不是設定裡的直連 DNS。
    func testDirectModeUsesSystemDNS() async throws {
        _ = try await connect(mode: .direct)
        _ = EngineManager.runProcess(URL(fileURLWithPath: "/usr/bin/curl"), curl("http://login-page.test/"))
        XCTAssertFalse(dns.asked.contains("login-page.test"))
    }

    /// 核心只認得設定裡出現過的模式；從全域切到規則曾經沒有作用。
    func testEveryModeCanBeSelected() async throws {
        _ = try await connect()
        let api = ClashAPIClient(port: ports.api, secret: "secret")
        for mode in ProxyMode.allCases {
            await api.setMode(mode.clashMode)
            let current = EngineManager.runProcess(URL(fileURLWithPath: "/usr/bin/curl"), [
                "-s", "--noproxy", "*", "-H", "Authorization: Bearer secret", "http://127.0.0.1:\(ports.api)/configs"]).1
            XCTAssertTrue(current.contains("\"mode\":\"\(mode.clashMode)\""), "\(mode)：\(current)")
        }
    }

    /// 匯入的備用節點格式不對時，只停用它，其他節點照常使用。
    func testBadNodesAreDisabledAlone() throws {
        var good = ProxyNode(name: "home", proto: .trojan, server: "home.test", port: 443)
        good.password = "pw"
        good.tls = true
        var badFlow = ProxyNode(name: "bad flow", proto: .vless, server: "a.test", port: 443)
        badFlow.uuid = UUID().uuidString
        badFlow.flow = "xtls-rprx-vision-udp443"
        var badCipher = ProxyNode(name: "bad cipher", proto: .shadowsocks, server: "b.test", port: 443)
        badCipher.method = "chacha20"
        badCipher.password = "pw"
        var badKey = ProxyNode(name: "bad key", proto: .wireguard, server: "192.0.2.1", port: 51820)
        badKey.wgPrivateKey = "not a key"
        var badPort = good
        badPort.id = UUID()
        badPort.name = "bad port"
        badPort.port = 70000
        var shortKey = badKey   // 格式正確、長度不對：check 會通過，啟動時才讓整個核心結束
        shortKey.id = UUID()
        shortKey.name = "short key"
        shortKey.wgPrivateKey = Data(count: 32).base64EncodedString()
        shortKey.wgPeerPublicKey = Data(count: 20).base64EncodedString()
        var goodKey = shortKey
        goodKey.id = UUID()
        goodKey.name = "good key"
        goodKey.wgPeerPublicKey = Data(count: 32).base64EncodedString()
        var badCertificate = good   // 錯誤訊息有好幾行
        badCertificate.id = UUID()
        badCertificate.name = "bad certificate"
        badCertificate.tlsCertificate = ["not a certificate"]
        let nodes = [badFlow, good, badCipher, badKey, shortKey, goodKey, badPort, badCertificate]

        let result = SingBoxConfigBuilder.build(nodes: nodes, selectedID: good.id, settings: AppSettings(), mode: .global)
        var config = result.json
        let rejected = try EngineManager.disableUnsupportedNodes(in: &config, nodeTags: Set(result.tagByNodeID.values), binary: singbox)
        XCTAssertEqual(Set(rejected.keys), ["bad flow", "bad cipher", "bad key", "short key", "bad port", "bad certificate"])
        XCTAssertEqual(rejected["bad flow"], "unsupported flow: xtls-rprx-vision-udp443")

        // 停用的節點保留名稱，群組才不會指到不存在的節點；而且一定連不上，不會變成直連
        let outbounds = try XCTUnwrap(config["outbounds"] as? [[String: Any]])
        for tag in rejected.keys {
            XCTAssertEqual(outbounds.filter { $0["tag"] as? String == tag }.map { $0["server_port"] as? Int }, [1])
        }
        // 不是節點造成的錯誤仍要回報
        config["inbounds"] = [["type": "no-such-type"]]
        XCTAssertThrowsError(try EngineManager.disableUnsupportedNodes(in: &config, nodeTags: ["home"], binary: singbox))
    }

    // MARK: - 啟動

    /// 用 App 的設定產生器啟動核心，節點位址要靠測試用的 DNS 查詢。
    private func connect(mode: ProxyMode = .global) async throws -> Process {
        var settings = AppSettings()
        settings.adBlock = false
        settings.chinaDirect = false
        settings.localDNS = "127.0.0.1"
        settings.mixedPort = ports.proxy
        settings.apiPort = ports.api
        settings.apiSecret = "secret"
        let node = ProxyNode(name: "home", proto: .socks, server: "home.test", port: ports.node)
        var config = SingBoxConfigBuilder.build(nodes: [node], selectedID: node.id, settings: settings, mode: mode).json

        // 測試用的 DNS 不在 53 埠；查到的位址只信 1 秒，省得真的等 30 秒
        var dnsConfig = config["dns"] as! [String: Any]
        dnsConfig["servers"] = (dnsConfig["servers"] as! [[String: Any]]).map { server in
            server["tag"] as? String == "dns-direct" ? server.merging(["server_port": dns.port]) { $1 } : server
        }
        config["dns"] = dnsConfig
        var route = config["route"] as! [String: Any]
        route["default_domain_resolver"] = (route["default_domain_resolver"] as! [String: Any]).merging(["rewrite_ttl": 1]) { $1 }
        config["route"] = route

        let process = try launch(config)
        let ready = await ClashAPIClient(port: ports.api, secret: "secret").waitReady(timeout: 20)
        XCTAssertTrue(ready)
        return process
    }

    @discardableResult
    private func launch(_ config: [String: Any]) throws -> Process {
        let process = Process(), input = Pipe()
        process.executableURL = singbox
        process.arguments = ["run", "-c", "stdin", "-D", folder.path]
        process.standardInput = input
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        EngineManager.feed(input, try SingBoxConfigBuilder.jsonData(config))
        processes.append(process)
        return process
    }

    /// 4 秒內打得開才算：比 DNS 的逾時（5 秒）短，表示沒有卡在等 DNS。
    private func siteOpens() -> Bool {
        EngineManager.runProcess(URL(fileURLWithPath: "/usr/bin/curl"), curl("http://site.test:\(ports.site)/version")).1 == "200"
    }

    private func curl(_ url: String) -> [String] {
        ["-s", "-m", "4", "-o", "/dev/null", "-w", "%{http_code}", "--noproxy", "", "-x", "http://127.0.0.1:\(ports.proxy)", url]
    }
}

/// 代替所在網路的 DNS：可以正常回答、回假位址，或完全不回。
private final class LocalDNS: @unchecked Sendable {
    enum Behaviour { case honest, lying, silent }

    let port: Int
    private let fd: Int32
    private let lock = NSLock()
    private var _behaviour = Behaviour.honest
    private var _asked: Set<String> = []

    var behaviour: Behaviour {
        get { lock.withLock { _behaviour } }
        set { lock.withLock { _behaviour = newValue } }
    }
    var asked: Set<String> { lock.withLock { _asked } }

    init(port: Int) throws {
        self.port = port
        fd = socket(AF_INET, SOCK_DGRAM, 0)
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = UInt16(port).bigEndian
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        let size = socklen_t(MemoryLayout<sockaddr_in>.size)
        let bound = withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, size) } }
        guard bound == 0 else { throw POSIXError(.EADDRINUSE) }
        Thread.detachNewThread { [self] in while answerOne() {} }
    }

    func stop() { close(fd) }

    private func answerOne() -> Bool {
        var query = [UInt8](repeating: 0, count: 1500), peer = sockaddr(), size = socklen_t(MemoryLayout<sockaddr>.size)
        let count = recvfrom(fd, &query, query.count, 0, &peer, &size)
        guard count > 12 else { return false }
        var end = 12, labels: [String] = []
        while query[end] != 0 {
            labels.append(String(decoding: query[(end + 1)...(end + Int(query[end]))], as: UTF8.self))
            end += Int(query[end]) + 1
        }
        let isA = query[end + 2] == 1
        let behaviour = lock.withLock { _asked.insert(labels.joined(separator: ".")); return _behaviour }
        guard behaviour != .silent else { return true }
        var reply = Array(query[0..<2]) + [0x81, 0x80, 0, 1, 0, isA ? 1 : 0, 0, 0, 0, 0] + query[12..<(end + 5)]
        // 有效 10 分鐘；假位址用立刻就會失敗的廣播位址
        if isA { reply += [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 2, 0x58, 0, 4] + (behaviour == .honest ? [127, 0, 0, 1] : [255, 255, 255, 255]) }
        return sendto(fd, reply, reply.count, 0, &peer, size) > 0
    }
}
