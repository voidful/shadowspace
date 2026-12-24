import XCTest
@testable import ShadowSpaceKit

/// 以 root 實際建立 TUN，確認就算所在網路的 DNS 會回假答案（例如旅館 Wi-Fi），
/// 系統的網域查詢仍會走 VPN 取得正確位址，而且不論怎麼結束都會還原；也確認只有 TUN 才會遇到的其他狀況。
/// 測試會改動整台 Mac 的網路，所以只在 CI 的拋棄式環境執行（見 .github/workflows/tun.yml）。
final class TunDNSTests: XCTestCase {
    private enum Answer { case real, fake, none }

    private var folder: URL!
    private var service: String!
    private var processes: [Process] = []

    private let singbox = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .appendingPathComponent("../../vendor/sing-box").standardizedFileURL
    private var script: URL { folder.appendingPathComponent("run-engine.sh") }
    private var sentinel: URL { folder.appendingPathComponent("tun.sentinel") }
    private var log: URL { folder.appendingPathComponent("engine.log") }

    override func setUpWithError() throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["SHADOWSPACE_ROOT_TESTS"] == "1",
                          "會改動系統網路，只在 CI 執行")
        continueAfterFailure = false
        folder = FileManager.default.temporaryDirectory.appendingPathComponent("tun-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        service = try XCTUnwrap(SystemProxyManager.primaryServiceName())
        try startLyingDNS()
        root("/usr/sbin/networksetup", "-setdnsservers", service, "127.0.0.1")
        XCTAssertTrue(wait(10) { self.lookup() == .fake }, "假的 DNS 沒有生效")
    }

    override func tearDown() {
        guard folder != nil else { return }
        if testRun?.hasSucceeded == false {
            let text = (try? String(contentsOf: log, encoding: .utf8)) ?? ""
            print("--- engine.log\n\(text.suffix(5000))\n--- scutil --dns\n\(run("/usr/sbin/scutil", "--dns").prefix(2500))")
        }
        stopEngine()
        if service != nil { root("/usr/sbin/networksetup", "-setdnsservers", service, "Empty") }
        processes.forEach { $0.terminate() }
        root("/usr/bin/killall", "-HUP", "mDNSResponder")
        try? FileManager.default.removeItem(at: folder)
    }

    // MARK: - 測試

    /// sing-box 本身不會接管系統 DNS。這項測試若失敗，代表核心已經會處理，可以拿掉 helperScript 的 scutil。
    func testCoreAloneStillGetsFakeAnswers() throws {
        try start(EngineManager.helperScript.replacingOccurrences(of: "/usr/sbin/scutil", with: "/bin/cat"))
        XCTAssertTrue(wait(15) { self.tunIsUp })
        sleep(2)
        XCTAssertEqual(lookup(), .fake)
    }

    func testLookupsGoThroughTunnel() throws {
        try start()
        XCTAssertTrue(wait(20) { self.lookup() == .real }, "連線後仍收到假答案")
        XCTAssertTrue(siteOpens())

        let disturbances: [(String, () -> Void)] = [
            ("換網路", { self.root("/usr/sbin/networksetup", "-setdnsservers", self.service, "127.0.0.1", "192.0.2.53") }),
            ("其他程式移除設定", { self.root("/bin/sh", "-c", "echo 'remove \(Self.dnsKey)' | /usr/sbin/scutil") }),
            ("scutil 被終止", { self.root("/usr/bin/pkill", "-9", "-x", "scutil") }),
        ]
        for (name, disturb) in disturbances {
            disturb()
            sleep(4)
            for _ in 0..<5 { XCTAssertEqual(lookup(), .real, "\(name)後收到假答案") }
        }
    }

    func testDNSIsRestoredHoweverItEnds() throws {
        let endings: [(String, () -> Void)] = [
            ("App 要求停止", { try? FileManager.default.removeItem(at: self.sentinel) }),
            ("App 閃退", { kill(self.processes.last!.processIdentifier, SIGKILL) }),
            ("引擎閃退", { self.root("/usr/bin/pkill", "-9", "-f", "sing-box run -c \(self.folder.path)") }),
            ("看門狗被終止", { self.root("/usr/bin/pkill", "-9", "-f", self.script.path) }),
        ]
        for (name, end) in endings {
            try start()
            XCTAssertTrue(wait(20) { self.lookup() == .real }, "\(name)：連線後仍收到假答案")
            end()
            XCTAssertTrue(wait(6) { !self.dnsKeyExists && self.lookup() == .fake }, "\(name)：沒有還原 DNS")
            stopEngine()
            XCTAssertFalse(tunIsUp, name)
        }
    }

    /// 直連等於沒開 VPN：要問當地網路自己的 DNS，旅館的登入頁常常只有它查得到。
    func testDirectModeAsksTheLocalDNS() throws {
        try start(mode: .direct)
        XCTAssertTrue(wait(20) { self.tunIsUp && self.dnsKeyExists })
        sleep(2)
        for _ in 0..<5 { XCTAssertEqual(lookup(), .fake) }
    }

    /// 瀏覽器要立刻知道 QUIC 不能用，才會馬上改用 TCP，而不是等到逾時；其他 UDP 不受影響。
    func testQUICIsRefusedImmediately() throws {
        try start()
        XCTAssertTrue(wait(20) { self.lookup() == .real })
        XCTAssertEqual(udpError(port: 443), ECONNREFUSED)
        XCTAssertEqual(udpError(port: 4433), EAGAIN)
    }

    /// 防火牆「阻擋所有傳入連線」會擋掉 mixed 堆疊，App 偵測到時會改用 gvisor。
    /// 前半段若變成打得開，代表核心已經不受影響，可以拿掉這個處理。
    func testWorksWhenFirewallBlocksIncoming() throws {
        let firewall = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        XCTAssertFalse(EngineManager.firewallBlocksIncoming())
        root(firewall, "--setglobalstate", "on")
        root(firewall, "--setblockall", "on")
        defer {
            root(firewall, "--setblockall", "off")
            root(firewall, "--setglobalstate", "off")
        }
        XCTAssertTrue(EngineManager.firewallBlocksIncoming(), run(firewall, "--getblockall"))

        try start()
        XCTAssertTrue(wait(20) { self.tunIsUp && self.dnsKeyExists })
        sleep(2)
        XCTAssertFalse(siteOpens(), "mixed 堆疊沒有被防火牆擋下")
        stopEngine()

        try start(tunStack: "gvisor")
        XCTAssertTrue(wait(20) { self.lookup() == .real })
        XCTAssertTrue(siteOpens())
    }

    /// root 執行過的核心結束後，它用過的埠短時間內不給一般使用者的程式用；App 要判斷得出來，才會換一個埠。
    func testPortHeldByFormerRootEngineIsDetected() throws {
        let port = try start()
        XCTAssertTrue(wait(20) { self.lookup() == .real })
        run("/usr/bin/curl", "-s", "-m", "10", "-o", "/dev/null", "-x", "http://127.0.0.1:\(port)", "http://www.example.com/")
        stopEngine()
        let free = LoopbackPorts.isFree(port)
        try launch(singbox, ["run", "-c", "stdin"], stdin: JSONSerialization.data(withJSONObject: [
            "inbounds": [["type": "mixed", "listen": "127.0.0.1", "listen_port": port]], "outbounds": [["type": "direct"]],
        ] as [String: Any]))
        sleep(3)
        XCTAssertEqual(free, processes.last!.isRunning, "判斷結果與核心實際能不能啟動不一致")
        XCTAssertFalse(free, "沒有重現埠被占住的情況")
    }

    func testFailedStartNeverTouchesDNS() throws {
        try start(config: ["outbounds": [["type": "no-such-type"]]])
        for _ in 0..<15 {
            XCTAssertFalse(dnsKeyExists)
            usleep(200_000)
        }
        XCTAssertEqual(lookup(), .fake)
    }

    // MARK: - 啟動與收尾

    /// 代替旅館的 DNS：任何網域都回 203.0.113.0/24（文件專用、不會通的位址）。
    private func startLyingDNS() throws {
        try launch(singbox, ["run", "-c", "stdin"], stdin: JSONSerialization.data(withJSONObject: [
            "log": ["disabled": true],
            "dns": ["servers": [["type": "local", "tag": "local"],
                                ["type": "fakeip", "tag": "fake", "inet4_range": "203.0.113.0/24"]],
                    "rules": [["query_type": ["A"], "server": "fake"], ["query_type": ["AAAA"], "action": "predefined"]]],
            "inbounds": [["type": "direct", "listen": "0.0.0.0", "listen_port": 53]],
            "outbounds": [["type": "direct"]],
            "route": ["rules": [["action": "hijack-dns"]], "default_domain_resolver": "local"],
        ] as [String: Any]))
    }

    /// 回傳本機代理的埠。
    @discardableResult
    private func start(_ helper: String = EngineManager.helperScript, config: [String: Any]? = nil,
                       mode: ProxyMode = .global, tunStack: String = "mixed") throws -> Int {
        let ports = try LoopbackPorts.allocate(3)
        // 代替 VPN 伺服器：從實體網卡直接出去，不會繞回 TUN
        try launch(singbox, ["run", "-c", "stdin"], stdin: JSONSerialization.data(withJSONObject: [
            "log": ["disabled": true],
            "dns": ["servers": [["type": "local", "tag": "local"]]],
            "inbounds": [["type": "socks", "listen": "127.0.0.1", "listen_port": ports[0]]],
            "outbounds": [["type": "direct"]],
            "route": ["auto_detect_interface": true, "default_domain_resolver": "local"],
        ] as [String: Any]))

        var settings = AppSettings()
        settings.tunMode = true
        settings.mixedPort = ports[1]
        settings.apiPort = ports[2]
        let node = ProxyNode(name: "test", proto: .socks, server: "127.0.0.1", port: ports[0])
        let json = config ?? SingBoxConfigBuilder.build(nodes: [node], selectedID: node.id, settings: settings, mode: mode,
                                                        tunStack: tunStack).json
        let file = folder.appendingPathComponent("config.json")
        try SingBoxConfigBuilder.jsonData(json).write(to: file)

        try helper.write(to: script, atomically: true, encoding: .utf8)
        FileManager.default.createFile(atPath: log.path, contents: nil)
        FileManager.default.createFile(atPath: sentinel.path, contents: nil)
        // 代替 App 本體，讓看門狗監看
        try launch(URL(fileURLWithPath: "/bin/sleep"), ["600"], stdin: Data())
        root("/bin/sh", script.path, singbox.path, file.path, folder.path, sentinel.path, log.path,
             "\(processes.last!.processIdentifier)")
        return ports[1]
    }

    private func launch(_ binary: URL, _ arguments: [String], stdin: Data) throws {
        let process = Process(), input = Pipe()
        process.executableURL = binary
        process.arguments = arguments
        process.standardInput = input
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        EngineManager.feed(input, stdin)
        processes.append(process)
    }

    private func stopEngine() {
        try? FileManager.default.removeItem(at: sentinel)
        _ = wait(6) { !self.tunIsUp }
        root("/usr/bin/pkill", "-9", "-f", folder.path)
        _ = wait(3) { !self.tunIsUp }
    }

    // MARK: - 觀察系統狀態

    private static let dnsKey = "State:/Network/Service/ShadowSpace/DNS"

    private var tunIsUp: Bool { run("/sbin/ifconfig").contains("inet \(SingBoxConfigBuilder.tunAddress) ") }
    private var dnsKeyExists: Bool {
        EngineManager.runProcess(URL(fileURLWithPath: "/usr/sbin/scutil"), [], stdin: Data("show \(Self.dnsKey)\n".utf8))
            .1.contains("ServerAddresses")
    }

    /// 用系統的查詢方式問一個從沒問過、但一定存在的網域，避開快取。
    private func lookup() -> Answer {
        let name = "probe-\(UUID().uuidString.prefix(8).lowercased()).github.io"
        let output = run("/usr/bin/dscacheutil", "-q", "host", "-a", "name", name)
        guard output.contains("ip_address:") else { return .none }
        return output.contains("ip_address: 203.0.113.") ? .fake : .real
    }

    private func siteOpens() -> Bool {
        run("/usr/bin/curl", "-s", "-m", "15", "-o", "/dev/null", "-w", "%{http_code}", "https://www.example.com/") == "200"
    }

    /// 送 UDP 封包給一個不會回應的位址，回傳系統告知的錯誤；3 秒沒有消息則是 EAGAIN。
    private func udpError(port: UInt16) -> Int32 {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        defer { close(fd) }
        var address = sockaddr_in(), timeout = timeval(tv_sec: 3, tv_usec: 0), byte: UInt8 = 0
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr.s_addr = inet_addr("192.0.2.1")
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard connected == 0, send(fd, &byte, 1, 0) == 1, recv(fd, &byte, 1, 0) < 0 else { return 0 }
        return errno
    }

    private func wait(_ seconds: TimeInterval, until condition: () -> Bool) -> Bool {
        let deadline = Date().addingTimeInterval(seconds)
        while !condition() {
            guard Date() < deadline else { return false }
            usleep(200_000)
        }
        return true
    }

    @discardableResult
    private func run(_ path: String, _ arguments: String...) -> String {
        EngineManager.runProcess(URL(fileURLWithPath: path), arguments).1
    }

    private func root(_ arguments: String...) {
        EngineManager.runProcess(URL(fileURLWithPath: "/usr/bin/sudo"), ["-n"] + arguments)
    }
}
