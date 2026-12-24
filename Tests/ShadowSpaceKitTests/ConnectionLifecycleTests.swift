import XCTest
@testable import ShadowSpaceKit

/// 用真正的核心走一遍 App 的連線流程。App 的資料夾會導到暫存位置，不碰使用者的設定與執行中的核心；
/// 不開 TUN、不改系統代理。需要 `make engine` 下載的核心；沒有就略過。
@MainActor
final class ConnectionLifecycleTests: XCTestCase {
    private var home: URL!
    private var app: AppState!
    private var servers: [Process] = []
    private var listener: Int32 = -1

    override func setUp() async throws {
        home = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        setenv("CFFIXED_USER_HOME", home.path, 1)
        try XCTSkipUnless(EngineManager.supportDir.path.hasPrefix(home.path), "無法隔離 App 的資料夾")
        try XCTSkipUnless(EngineManager.findBinary() != nil, "請先執行 make engine")

        let ports = try LoopbackPorts.allocate(2)
        app = AppState()
        app.settings.engineKind = .singbox
        app.settings.tunMode = false
        app.settings.autoSystemProxy = false
        app.settings.adBlock = false
        app.settings.chinaDirect = false
        app.settings.mixedPort = ports[0]
        app.settings.apiPort = ports[1]
        app.mode = .global
    }

    override func tearDown() async throws {
        app?.cleanupOnTerminate()
        servers.forEach { $0.terminate() }
        if listener >= 0 { close(listener) }
        unsetenv("CFFIXED_USER_HOME")
        try? FileManager.default.removeItem(at: home)
    }

    /// 第一次啟動失敗後馬上重連：第一輪還在等核心回應，逾時後不可以把第二輪的核心關掉。
    func testRetryRightAfterFailedStartStaysConnected() async throws {
        app.nodes = [try startServer("home")]
        occupy(app.settings.mixedPort)
        let first = Task { await app.connect() }
        try await wait(20) { self.app.errorMessage != nil }
        XCTAssertEqual(app.connectionState, .disconnected)
        XCTAssertTrue(app.errorMessage!.contains("address already in use"), app.errorMessage!)   // 要看得到原因

        app.errorMessage = nil
        close(listener)
        listener = -1
        let second = Task { await app.connect() }
        try await Task.sleep(for: .milliseconds(50))
        usleep(15_500_000)   // 等使用者輸入管理員密碼時主執行緒會停住；第一輪就在這段時間逾時
        await second.value
        await first.value
        try await Task.sleep(for: .seconds(2))
        XCTAssertEqual(app.connectionState, .connected)
        XCTAssertNil(app.errorMessage)
        let now = await selectedInCore()
        XCTAssertEqual(now, "home", "核心已經被第一輪關掉")
    }

    /// 連線中核心突然結束：要告訴使用者流量已不經過 VPN，而且能直接重新連線。
    func testEngineCrashIsReported() async throws {
        app.nodes = [try startServer("home")]
        await app.connect()
        XCTAssertEqual(app.connectionState, .connected)
        EngineManager.runProcess(URL(fileURLWithPath: "/usr/bin/pkill"), ["-9", "-f", EngineManager.configURL.path])
        try await wait(20) { self.app.errorMessage != nil }
        XCTAssertEqual(app.connectionState, .disconnected)
        XCTAssertTrue(app.errorMessage!.contains("不經過 VPN"), app.errorMessage!)

        app.errorMessage = nil
        await app.connect()
        XCTAssertEqual(app.connectionState, .connected, app.errorMessage ?? "")
    }

    /// 核心在套用系統代理的途中停掉：不能變成「已連線」，斷線後也不能再冒出「連不到伺服器」。
    func testCrashWhileApplyingSystemProxy() async throws {
        SystemProxyManager.runProcess = { _, arguments in   // 假的 networksetup，不動真正的網路設定
            if arguments[0] == "-setwebproxy" {
                EngineManager.runProcess(URL(fileURLWithPath: "/usr/bin/pkill"), ["-9", "-f", EngineManager.configURL.path])
                usleep(1_000_000)   // 讓「核心停了」的通知在套用完成前送到
            }
            usleep(20_000)
            return (0, arguments[0] == "-listallnetworkservices" ? "An asterisk (*) denotes...\nFake\n"
                                                                 : "Enabled: Yes\nServer: 127.0.0.1\nPort: 1\n")
        }
        defer { SystemProxyManager.runProcess = EngineManager.runProcess }
        app.settings.autoSystemProxy = true
        let port = try LoopbackPorts.allocate(1)[0]   // 沒有人在聽
        app.nodes = [ProxyNode(name: "home", proto: .socks, server: "127.0.0.1", port: port)]
        var states: [ConnectionState] = []
        let watch = app.$connectionState.sink { states.append($0) }
        defer { watch.cancel() }

        await app.connect()
        try await wait(20) { self.app.errorMessage != nil }
        try await Task.sleep(for: .seconds(8))   // 兩次檢查失敗約需 5 秒
        XCTAssertFalse(states.contains(.connected), "\(states)")
        XCTAssertEqual(app.connectionState, .disconnected)
        XCTAssertFalse(app.serverUnreachable)
    }

    /// 核心啟動了但伺服器沒回應：要警告、不能斷線；切到直連或中斷後警告要消失。
    func testUnreachableServerIsReported() async throws {
        let port = try LoopbackPorts.allocate(1)[0]   // 沒有人在聽
        app.nodes = [ProxyNode(name: "home", proto: .socks, server: "127.0.0.1", port: port)]
        await app.connect()
        XCTAssertEqual(app.connectionState, .connected)
        try await wait(30) { self.app.serverUnreachable }
        XCTAssertEqual(app.connectionState, .connected)
        XCTAssertNotEqual(app.statusTitle, ConnectionState.connected.label)

        app.setMode(.direct)
        try await wait(10) { !self.app.serverUnreachable }
        app.setMode(.global)
        try await wait(30) { self.app.serverUnreachable }
        await app.disconnect()
        XCTAssertFalse(app.serverUnreachable)
        try await Task.sleep(for: .seconds(1))
        XCTAssertFalse(app.serverUnreachable)
    }

    /// 核心會記住上次用的節點；斷線後改選別的再連線，要以畫面上選的為準。
    func testChosenNodeWinsOverRememberedOne() async throws {
        let main = try startServer("home"), backup = try startServer("backup")
        app.nodes = [main, backup]
        app.selectedNodeID = main.id
        await app.connect()
        app.selectNode(backup.id)
        try await wait(10) { await self.selectedInCore() == "backup" }
        await app.disconnect()

        app.selectNode(main.id)
        await app.connect()
        let now = await selectedInCore()
        XCTAssertEqual(now, "home")

        // 連線後才加入的節點，核心還不認得：要告訴使用者，不能默默沒有作用
        let late = ProxyNode(name: "late", proto: .socks, server: "127.0.0.1", port: 1)
        app.nodes.append(late)
        app.toastMessage = nil
        app.selectNode(late.id)
        XCTAssertNotNil(app.toastMessage)
    }

    /// API 埠被占用時改用別的埠；格式不對的備用節點只會被略過。
    func testBusyAPIPortAndBadBackupNodeDoNotBlockConnecting() async throws {
        var bad = ProxyNode(name: "bad backup", proto: .vless, server: "a.test", port: 443)
        bad.uuid = UUID().uuidString
        bad.flow = "xtls-rprx-vision-udp443"
        let main = try startServer("home")
        app.nodes = [bad, main]
        app.selectedNodeID = main.id
        occupy(app.settings.apiPort)
        await app.connect()
        XCTAssertEqual(app.connectionState, .connected, app.errorMessage ?? "")
        let now = await selectedInCore()
        XCTAssertEqual(now, "home")
        XCTAssertTrue(app.logs.lines.contains { $0.text.contains("bad backup") })
        await app.disconnect()

        app.selectNode(bad.id)   // 選的就是壞節點：不能假裝連上
        await app.connect()
        XCTAssertEqual(app.connectionState, .disconnected)
        XCTAssertTrue(app.errorMessage?.contains("bad backup") == true)
    }

    /// 核心已經啟動、還沒回應時按取消，要當作取消，不是錯誤。
    func testCancelWhileStarting() async throws {
        app.nodes = [try startServer("home")]
        app.toggleConnection()
        try await wait(10) { FileManager.default.fileExists(atPath: EngineManager.configURL.path) }
        app.toggleConnection()
        try await wait(20) { self.app.connectionState == .disconnected }
        XCTAssertNil(app.errorMessage)
    }

    // MARK: - 輔助

    /// 在本機啟動一個 SOCKS 伺服器，回傳指向它的節點。
    private func startServer(_ name: String) throws -> ProxyNode {
        let port = try LoopbackPorts.allocate(1)[0]
        let process = Process(), input = Pipe()
        process.executableURL = EngineManager.findBinary()
        process.arguments = ["run", "-c", "stdin", "-D", home.path]
        process.standardInput = input
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        servers.append(process)
        EngineManager.feed(input, try SingBoxConfigBuilder.jsonData([
            "log": ["disabled": true], "outbounds": [["type": "direct"]],
            "inbounds": [["type": "socks", "listen": "127.0.0.1", "listen_port": port]],
        ]))
        return ProxyNode(name: name, proto: .socks, server: "127.0.0.1", port: port)
    }

    private func occupy(_ port: Int) {
        listener = socket(AF_INET, SOCK_STREAM, 0)
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = UInt16(port).bigEndian
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(listener, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        XCTAssertEqual(bound, 0)
        XCTAssertEqual(listen(listener, 1), 0)
    }

    /// 執行中的核心實際選用的節點；核心沒有回應則是 nil。API 位址以寫給核心的設定為準。
    private func selectedInCore() async -> String? {
        guard let config = try? JSONSerialization.jsonObject(with: Data(contentsOf: EngineManager.configURL)) as? [String: Any],
              let api = (config["experimental"] as? [String: Any])?["clash_api"] as? [String: Any],
              let address = api["external_controller"] as? String, let secret = api["secret"] as? String else { return nil }
        var request = URLRequest(url: URL(string: "http://\(address)/proxies/PROXY")!)
        request.setValue("Bearer \(secret)", forHTTPHeaderField: "Authorization")
        guard let (data, _) = try? await URLSession.shared.data(for: request) else { return nil }
        return (try? JSONSerialization.jsonObject(with: data) as? [String: Any])?["now"] as? String
    }

    private func wait(_ seconds: TimeInterval, until condition: () async -> Bool,
                      file: StaticString = #filePath, line: UInt = #line) async throws {
        let deadline = Date().addingTimeInterval(seconds)
        while await !condition() {
            guard Date() < deadline else { return XCTFail("等候逾時", file: file, line: line) }
            try await Task.sleep(for: .milliseconds(10))
        }
    }
}
