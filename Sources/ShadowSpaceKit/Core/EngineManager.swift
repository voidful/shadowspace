import CryptoKit
import Foundation

/// App 使用的外部核心。sing-box 負責分流、DNS、TUN 與大部分協議；
/// Xray 只在有節點需要時啟動，替 sing-box 轉換它不支援的協議（見 XrayBridge）。
enum EngineCore: String, CaseIterable {
    case singbox = "sing-box"
    case xray

    /// 產生的設定用到 sing-box 1.14 的選項；更舊的版本視為沒有安裝，連線時會自動下載新版。
    func supports(_ version: String) -> Bool {
        self != .singbox || !UpdateChecker.isNewer("1.14.0", than: version)
    }
}

/// 管理核心子程序的生命週期，以及引擎二進位檔的尋找與下載。
/// 兩種執行路徑：
/// - 一般模式：直接以子程序執行（系統代理）
/// - TUN 模式：透過管理員授權以 root 執行；用「哨兵檔案 + 看門狗」控制停止，
///   中斷連線或 App 結束時不需要再次輸入密碼
final class EngineManager {

    enum EngineError: LocalizedError {
        case binaryNotFound
        case xrayNotFound
        case checkFailed(String)
        case startFailed(String)
        case downloadFailed(String)
        case authCancelled

        var errorDescription: String? {
            switch self {
            case .binaryNotFound:
                return "找不到 sing-box 核心引擎"
            case .xrayNotFound:
                return "這個節點需要 Xray 核心。請到「設定」按「更新引擎」下載後再連線。"
            case .checkFailed(let msg):
                return "設定檔驗證失敗：\(msg)"
            case .startFailed(let msg):
                return "引擎啟動失敗：\(msg)"
            case .downloadFailed(let msg):
                return "引擎下載失敗：\(msg)"
            case .authCancelled:
                return "已取消管理員授權。TUN 模式需要管理員權限才能建立虛擬網卡。"
            }
        }
    }

    enum RunMode {
        case none
        case process
        case privileged(pid: Int32)
    }

    /// ~/Library/Application Support/ShadowSpace
    static var supportDir: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let dir = base.appendingPathComponent("ShadowSpace", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    static var configURL: URL { supportDir.appendingPathComponent("config.json") }
    static var workDir: URL {
        let dir = supportDir.appendingPathComponent("engine", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }
    /// root 執行時使用獨立工作目錄，避免 root 寫入的快取檔讓一般模式無法存取
    static var privilegedWorkDir: URL {
        let dir = supportDir.appendingPathComponent("engine-root", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }
    static func installedBinaryURL(_ core: EngineCore = .singbox) -> URL {
        supportDir.appendingPathComponent("bin/\(core.rawValue)")
    }
    static var sentinelURL: URL { supportDir.appendingPathComponent("tun.sentinel") }
    static var privilegedLogURL: URL { privilegedWorkDir.appendingPathComponent("engine.log") }
    static var helperScriptURL: URL { supportDir.appendingPathComponent("run-engine.sh") }

    private var process: Process?
    private var xrayProcess: Process?
    private(set) var runMode: RunMode = .none
    /// 引擎輸出的 log 批次（從背景執行緒呼叫）。同一個 pipe/file chunk 合併通知，
    /// 避免高流量時為每一行建立 MainActor Task。
    var onLog: (([String]) -> Void)?
    /// 引擎意外退出時呼叫（從背景執行緒呼叫）
    var onUnexpectedExit: ((Int32) -> Void)?
    /// 執行中、且我們沒有要求停止的子程序。結束時若還在名單內，就是意外結束。
    private var liveProcesses: Set<ObjectIdentifier> = []
    private let liveLock = NSLock()
    private var watchTimer: DispatchSourceTimer?
    private var logTailTimer: DispatchSourceTimer?
    private var logTailOffset: UInt64 = 0
    private let logDeliveryQueue = DispatchQueue(label: "shadowspace.engine.log-delivery")
    private var pendingLogs: [String] = []
    private var logFlushScheduled = false
    private let watchQueue = DispatchQueue(label: "shadowspace.engine.watch")   // 存活監看與日誌追蹤共用

    var isRunning: Bool {
        switch runMode {
        case .none: return false
        case .process: return process?.isRunning ?? false
        case .privileged(let pid): return processAlive(pid)
        }
    }

    private func processAlive(_ pid: Int32) -> Bool {
        // root 程序無法直接 signal：EPERM 代表還活著，ESRCH 代表已結束
        kill(pid, 0) == 0 || errno == EPERM
    }

    // MARK: - 引擎二進位檔

    /// App 自己的核心：下載到支援目錄的，以及隨 App 內嵌的。
    private static func ownBinaries(_ core: EngineCore) -> [URL] {
        [installedBinaryURL(core), Bundle.main.resourceURL?.appendingPathComponent("bin/\(core.rawValue)")]
            .compactMap { $0 }
            .filter { FileManager.default.isExecutableFile(atPath: $0.path) }
    }

    /// App 自己的核心取版本最新者——以前下載過的舊核心不可蓋過 App 更新時一併附上的新核心；
    /// 都沒有時才找專案 vendor/ 與 Homebrew。
    static func findBinary(_ core: EngineCore = .singbox) -> URL? {
        let elsewhere = [
            FileManager.default.currentDirectoryPath + "/vendor/\(core.rawValue)",
            "/opt/homebrew/bin/\(core.rawValue)",
            "/usr/local/bin/\(core.rawValue)",
        ].map(URL.init(fileURLWithPath:)).filter { FileManager.default.isExecutableFile(atPath: $0.path) }
        for candidates in [ownBinaries(core), elsewhere] {
            let usable = candidates.compactMap { url in version(of: url).map { (url: url, version: $0) } }
                .filter { core.supports($0.version) }
            if let best = usable.max(by: { UpdateChecker.isNewer($1.version, than: $0.version) }) { return best.url }
        }
        return nil
    }

    static func version(_ core: EngineCore = .singbox) -> String? {
        findBinary(core).flatMap(version(of:))
    }

    private static let versionCacheLock = NSLock()
    private static var versionCache: [String: String] = [:]

    /// 執行 `<核心> version` 取版本號（例 "1.14.11"）。檔案沒變就用快取，避免每次連線都多跑子程序。
    private static func version(of binary: URL) -> String? {
        let attributes = try? FileManager.default.attributesOfItem(atPath: binary.path)
        let modified = (attributes?[.modificationDate] as? Date)?.timeIntervalSince1970 ?? 0
        let key = "\(binary.path)|\(attributes?[.size] ?? 0)|\(modified)"
        versionCacheLock.lock()
        let cached = versionCache[key]
        versionCacheLock.unlock()
        if let cached { return cached }

        let (status, output) = runProcess(binary, ["version"])
        guard status == 0, let value = parseVersion(output) else { return nil }
        versionCacheLock.lock()
        versionCache[key] = value
        versionCacheLock.unlock()
        return value
    }

    /// "sing-box version 1.14.11" 與 "Xray 26.12.22 (Xray, …)" 都取第一個數字開頭的字
    static func parseVersion(_ output: String) -> String? {
        output.split(whereSeparator: \.isNewline).first?
            .split(separator: " ").first { $0.first?.isNumber == true }.map(String.init)
    }

    /// 清掉先前殘留的引擎子程序（上次強制結束/閃退時可能留下的孤兒），避免新引擎啟動時埠衝突。
    /// 只殺 App 自己的核心，比對完整路徑，不動使用者其他用途的 sing-box / Xray。
    /// 註：TUN/特權模式的 root 引擎由「哨兵 + 看門狗」自行收掉（pkill 以一般權限殺不掉 root 程序）。
    static func killOrphans() {
        for binary in EngineCore.allCases.flatMap(ownBinaries) {
            runProcess(URL(fileURLWithPath: "/usr/bin/pkill"),
                       ["-f", "^" + NSRegularExpression.escapedPattern(for: binary.path)])
        }
    }

    // MARK: - 一般模式啟動

    func start(configData: Data, xray: XrayLaunch? = nil) throws {
        Self.killOrphans()   // 先清掉孤兒引擎，避免埠衝突導致「開不起來」
        let bin = try prepare(configData: configData)
        try startXray(xray)
        do {
            process = try launch(bin, ["run", "-c", Self.configURL.path, "-D", Self.workDir.path, "--disable-color"])
        } catch {
            stopXray()
            throw error
        }
        runMode = .process
    }

    /// 啟動子程序並把輸出接到日誌；意外結束時通知 onUnexpectedExit。
    private func launch(_ bin: URL, _ arguments: [String], stdin: Data? = nil, logPrefix: String = "") throws -> Process {
        let proc = Process()
        proc.executableURL = bin
        proc.arguments = arguments
        let input = stdin.map { _ in Pipe() }
        if let input { proc.standardInput = input }

        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe
        var buffer = Data()
        let outputEnded = DispatchSemaphore(value: 0)
        pipe.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            guard !data.isEmpty else {
                handle.readabilityHandler = nil
                outputEnded.signal()
                return
            }
            buffer.append(data)
            var lines: [String] = []
            while let nl = buffer.firstIndex(of: 0x0A) {
                let lineData = buffer.prefix(upTo: nl)
                buffer.removeSubrange(...nl)
                if let line = String(data: lineData, encoding: .utf8), !line.isEmpty {
                    lines.append(logPrefix + line)
                }
            }
            if !lines.isEmpty { self?.enqueueLogs(lines) }
        }
        setLive(proc, true)
        proc.terminationHandler = { [weak self] p in
            // 等最後的輸出讀完再停止讀取：結束的原因通常就在最後一行
            _ = outputEnded.wait(timeout: .now() + 2)
            pipe.fileHandleForReading.readabilityHandler = nil
            guard let self, self.setLive(p, false) else { return }
            self.reportUnexpectedExit(p.terminationStatus)
        }
        do {
            try proc.run()
        } catch {
            setLive(proc, false)
            throw EngineError.startFailed(error.localizedDescription)
        }
        Self.feed(input, stdin)
        return proc
    }

    /// 登記或移除子程序；回傳移除前是否在名單內。
    @discardableResult
    private func setLive(_ proc: Process, _ live: Bool) -> Bool {
        liveLock.lock()
        defer { liveLock.unlock() }
        if live { return liveProcesses.insert(ObjectIdentifier(proc)).inserted }
        return liveProcesses.remove(ObjectIdentifier(proc)) != nil
    }

    /// 把資料寫進子程序的 stdin 並關閉。子程序若提早結束，寫入會觸發 SIGPIPE 讓整個 App 終止，所以先關掉。
    static func feed(_ input: Pipe?, _ data: Data?) {
        guard let handle = input?.fileHandleForWriting, let data else { return }
        _ = fcntl(handle.fileDescriptor, F_SETNOSIGPIPE, 1)
        try? handle.write(contentsOf: data)
        try? handle.close()
    }

    // MARK: - Xray 協議轉接

    /// 已通過檢查、可以直接啟動的 Xray。設定含節點密鑰，只經 stdin 傳入，不寫到磁碟。
    struct XrayLaunch {
        let binary: URL
        let config: Data
    }

    /// 逐一剔除 Xray 不接受的節點，直到設定可以載入。
    /// Xray 只要有一個節點格式錯誤就會拒絕整份設定，不能讓一個壞節點拖垮其他節點。
    /// 回傳可用的設定（全數剔除時為 nil）與「節點 → 錯誤原因」。
    static func prepareXray(binary: URL, nodes: [ProxyNode], bridge: XrayBridge,
                            defaultFingerprint: String?) -> (launch: XrayLaunch?, rejected: [UUID: String]) {
        var remaining = nodes
        var rejected: [UUID: String] = [:]
        while !remaining.isEmpty {
            let config = XrayConfigBuilder.build(nodes: remaining, bridge: bridge, defaultFingerprint: defaultFingerprint)
            guard let data = try? JSONSerialization.data(withJSONObject: config, options: [.sortedKeys]) else { break }
            let (status, output) = runProcess(binary, ["run", "-test", "-c", "stdin:"], stdin: data)
            if status == 0 { return (XrayLaunch(binary: binary, config: data), rejected) }
            let reason = output.split(whereSeparator: \.isNewline).last.map(String.init) ?? "Xray 無法載入設定"
            guard let bad = remaining.first(where: { reason.contains(XrayConfigBuilder.outboundTag($0)) }) else {
                for node in remaining { rejected[node.id] = reason }
                break
            }
            rejected[bad.id] = reason
            remaining.removeAll { $0.id == bad.id }
        }
        return (nil, rejected)
    }

    private func startXray(_ xray: XrayLaunch?) throws {
        guard let xray else { return }
        xrayProcess = try launch(xray.binary, ["run", "-c", "stdin:"], stdin: xray.config, logPrefix: "[Xray] ")
    }

    private func stopXray() {
        guard let proc = xrayProcess else { return }
        xrayProcess = nil
        terminate(proc)
    }

    /// 先送 SIGTERM 讓核心優雅退出，3 秒內沒結束才強制終止。
    private func terminate(_ proc: Process) {
        setLive(proc, false)
        guard proc.isRunning else { return }
        proc.terminate()
        let deadline = Date().addingTimeInterval(3)
        while proc.isRunning && Date() < deadline { usleep(50_000) }
        if proc.isRunning { kill(proc.processIdentifier, SIGKILL) }
    }

    // MARK: - TUN 特權模式啟動

    func startPrivileged(configData: Data, xray: XrayLaunch? = nil) throws {
        Self.killOrphans()   // 清掉非特權的孤兒引擎（root 引擎由看門狗自收）
        let bin = try prepare(configData: configData)
        // Xray 只在本機轉換協議，不需要管理員權限
        try startXray(xray)
        do {
            try startPrivilegedSingBox(bin)
        } catch {
            stopXray()
            throw error
        }
    }

    private func startPrivilegedSingBox(_ bin: URL) throws {
        let work = Self.privilegedWorkDir
        let pidFile = work.appendingPathComponent("engine.pid")
        try? FileManager.default.removeItem(at: pidFile)
        try? FileManager.default.removeItem(at: Self.privilegedLogURL)
        FileManager.default.createFile(atPath: Self.privilegedLogURL.path, contents: nil)

        // 哨兵檔在 → 引擎活著；刪掉它 → root 看門狗 1 秒內把引擎收掉
        FileManager.default.createFile(atPath: Self.sentinelURL.path, contents: Data("run".utf8))
        try Self.helperScript.write(to: Self.helperScriptURL, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755],
                                              ofItemAtPath: Self.helperScriptURL.path)

        func shq(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }
        let cmd = [
            "/bin/sh", shq(Self.helperScriptURL.path), shq(bin.path), shq(Self.configURL.path),
            shq(work.path), shq(Self.sentinelURL.path), shq(Self.privilegedLogURL.path),
            "\(ProcessInfo.processInfo.processIdentifier)",
        ].joined(separator: " ")
        let escaped = cmd
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let script = "do shell script \"\(escaped)\" with administrator privileges"

        let (status, output) = Self.runProcess(URL(fileURLWithPath: "/usr/bin/osascript"), ["-e", script])
        guard status == 0 else {
            try? FileManager.default.removeItem(at: Self.sentinelURL)
            if output.contains("-128") || output.localizedCaseInsensitiveContains("cancel") {
                throw EngineError.authCancelled
            }
            throw EngineError.startFailed(output.trimmingCharacters(in: .whitespacesAndNewlines))
        }

        var pid: Int32 = 0
        for _ in 0..<30 {
            if let s = try? String(contentsOf: pidFile, encoding: .utf8),
               let p = Int32(s.trimmingCharacters(in: .whitespacesAndNewlines)) {
                pid = p
                break
            }
            usleep(100_000)
        }
        guard pid > 0 else {
            try? FileManager.default.removeItem(at: Self.sentinelURL)
            throw EngineError.startFailed("無法取得引擎 PID")
        }
        runMode = .privileged(pid: pid)
        startWatch(pid: pid)
        startLogTail()
    }

    /// 共用前置：找引擎、寫設定檔（設定須先通過 disableUnsupportedNodes 的檢查）
    private func prepare(configData: Data) throws -> URL {
        guard let bin = Self.findBinary() else { throw EngineError.binaryNotFound }
        try configData.write(to: Self.configURL)
        return bin
    }

    /// 逐一停用 sing-box 不接受的節點，直到設定可以載入。
    /// sing-box 只要有一個節點格式錯誤就會拒絕整份設定，不能讓一個壞節點拖垮其他節點。
    /// 回傳「節點 tag → 錯誤原因」；不是節點造成的錯誤直接丟出。
    static func disableUnsupportedNodes(in config: inout [String: Any], nodeTags: Set<String>,
                                        binary: URL) throws -> [String: String] {
        try RuleSetSeed.writeEmptyFiles()
        // 金鑰長度不對時 check 不會發現，啟動時才讓整個核心結束
        var rejected = SingBoxConfigBuilder.disableBrokenWireGuard(in: &config, nodeTags: nodeTags)
        while true {
            let data = try SingBoxConfigBuilder.jsonData(config)
            let (status, output) = runProcess(binary, ["check", "-c", "stdin", "--disable-color"], stdin: data)
            if status == 0 { return rejected }
            // 例：「FATAL[0000] initialize outbound[3]: unsupported flow: …」；後面可能還有附帶的內容（例如憑證）
            let lines = output.split(whereSeparator: \.isNewline)
            let message = (lines.last { $0.hasPrefix("FATAL") } ?? lines.last).map(String.init) ?? "sing-box 無法載入設定"
            guard let bad = SingBoxConfigBuilder.disableNode(blamedBy: message, in: &config, nodeTags: nodeTags),
                  rejected.updateValue(bad.reason, forKey: bad.tag) == nil else {
                throw EngineError.checkFailed(message)
            }
        }
    }

    /// 防火牆開著「阻擋所有傳入連線」。TUN 的 system / mixed 堆疊會讓連線以「傳入」的方式交給核心，會被它擋掉。
    static func firewallBlocksIncoming() -> Bool {
        // 開啟時是「… all non-essential incoming connections」，關閉時是「… disabled」
        runProcess(URL(fileURLWithPath: "/usr/libexec/ApplicationFirewall/socketfilterfw"), ["--getblockall"])
            .1.contains("non-essential")
    }

    // MARK: - 停止

    func stop() {
        stopWatch()
        stopLogTail()
        switch runMode {
        case .none:
            break
        case .process:
            if let proc = process { terminate(proc) }
            process = nil
        case .privileged(let pid):
            // 刪哨兵 → root 看門狗收掉引擎，不需再次授權
            try? FileManager.default.removeItem(at: Self.sentinelURL)
            let deadline = Date().addingTimeInterval(6)
            while processAlive(pid) && Date() < deadline {
                usleep(200_000)
            }
            if processAlive(pid) {
                enqueueLogs(["[warn] 引擎仍在執行（PID \(pid)），請手動結束 sing-box"])
            }
        }
        stopXray()
        runMode = .none
    }

    // MARK: - 特權模式：存活監看與日誌追蹤

    private func startWatch(pid: Int32) {
        let timer = DispatchSource.makeTimerSource(queue: watchQueue)
        timer.schedule(deadline: .now() + 2, repeating: 2)
        timer.setEventHandler { [weak self] in
            guard let self, !self.processAlive(pid) else { return }
            self.stopWatch()
            self.readLogTail()
            self.reportUnexpectedExit(-1)
        }
        timer.resume()
        watchTimer = timer
    }

    private func stopWatch() {
        watchTimer?.cancel()
        watchTimer = nil
    }

    private func startLogTail() {
        logTailOffset = 0
        let timer = DispatchSource.makeTimerSource(queue: watchQueue)
        timer.schedule(deadline: .now() + 0.5, repeating: 0.5)
        timer.setEventHandler { [weak self] in self?.readLogTail() }
        timer.resume()
        logTailTimer = timer
    }

    /// 讀取 root 引擎新寫入的日誌。只在 watchQueue 上呼叫。
    private func readLogTail() {
        guard let handle = try? FileHandle(forReadingFrom: Self.privilegedLogURL) else { return }
        defer { try? handle.close() }
        try? handle.seek(toOffset: logTailOffset)
        guard let data = try? handle.readToEnd(), !data.isEmpty else { return }
        logTailOffset += UInt64(data.count)
        guard let text = String(data: data, encoding: .utf8) else { return }
        enqueueLogs(text.split(whereSeparator: \.isNewline).map(String.init))
    }

    private func stopLogTail() {
        logTailTimer?.cancel()
        logTailTimer = nil
    }

    /// 最多每 100ms 將日誌交給 UI 一次。sing-box 在高流量下可能逐行喚醒 pipe；
    /// 若每行都建立 MainActor Task，主執行緒會被日誌更新淹沒。
    private func enqueueLogs(_ lines: [String]) {
        guard !lines.isEmpty else { return }
        logDeliveryQueue.async { [weak self] in
            guard let self else { return }
            self.pendingLogs.append(contentsOf: lines)
            guard !self.logFlushScheduled else { return }
            self.logFlushScheduled = true
            self.logDeliveryQueue.asyncAfter(deadline: .now() + .milliseconds(100)) { [weak self] in
                self?.deliverPendingLogs()
            }
        }
    }

    /// 只在 logDeliveryQueue 上呼叫。
    private func deliverPendingLogs() {
        let batch = pendingLogs
        pendingLogs.removeAll(keepingCapacity: true)
        logFlushScheduled = false
        if !batch.isEmpty { onLog?(batch) }
    }

    /// 先交出所有日誌再通知，收到通知時才看得到結束的原因。
    private func reportUnexpectedExit(_ status: Int32) {
        logDeliveryQueue.async { [weak self] in
            self?.deliverPendingLogs()
            self?.onUnexpectedExit?(status)
        }
    }

    /// root 端腳本：啟動引擎、寫 PID，看門狗盯著哨兵檔與 App 本體，
    /// 任一消失就收掉引擎（App 閃退也不會留下 root 程序）
    ///
    /// sing-box 的 macOS 命令列版不會接管系統 DNS，而系統 DNS 通常是區網裡的路由器，查詢會直接走區網、
    /// 繞過 TUN。所以 TUN 建立後要把系統 DNS 指到 TUN 內的位址。這筆設定以 temporary 寫入，
    /// scutil 一結束就由系統移除，閃退或被強制終止也不會留下失效的 DNS。
    static let helperScript = """
    #!/bin/sh
    BIN="$1"; CFG="$2"; DIR="$3"; SEN="$4"; LOG="$5"; APP="$6"
    mkdir -p "$DIR"
    "$BIN" run -c "$CFG" -D "$DIR" --disable-color >> "$LOG" 2>&1 &
    SB=$!
    echo "$SB" > "$DIR/engine.pid"
    wanted() { [ -f "$SEN" ] && kill -0 "$APP" 2>/dev/null && kill -0 "$SB" 2>/dev/null; }
    tunneled() { /sbin/route -n get \(SingBoxConfigBuilder.tunDNS) | /usr/bin/grep -q 'interface: utun'; }
    flush() { /usr/bin/dscacheutil -flushcache; /usr/bin/killall -HUP mDNSResponder; }
    add_dns() { echo 'add State:/Network/Service/ShadowSpace/DNS temporary'; }
    (
      while wanted; do sleep 1; done
      kill "$SB" 2>/dev/null
      sleep 1
      kill -9 "$SB" 2>/dev/null
    ) >/dev/null 2>&1 &
    (
      # 外層迴圈：scutil 萬一被終止，重新接管一次
      while wanted; do
        {
          while wanted && ! tunneled; do sleep 0.2; done
          echo 'd.init'
          echo 'd.add ServerAddresses * \(SingBoxConfigBuilder.tunDNS)'
          echo 'd.add SupplementalMatchDomains * ""'
          echo 'd.add SupplementalMatchDomainsNoSearch # 1'
          echo 'd.add SearchOrder # 1'
          # 清快取另外執行，而且不能接著 scutil 的輸入：它若卡住，DNS 就不會還原
          { sleep 1; flush; } >/dev/null &
          # 每秒補寫一次：已存在時只會失敗，被其他程式移除時會補回
          while wanted && add_dns; do sleep 1; done
        } | /usr/sbin/scutil
      done
      flush
    ) >/dev/null 2>&1 &
    exit 0
    """

    // MARK: - 共用：執行外部指令

    @discardableResult
    static func runProcess(_ url: URL, _ args: [String]) -> (Int32, String) {
        runProcess(url, args, stdin: nil)
    }

    static func runProcess(_ url: URL, _ args: [String], stdin: Data?) -> (Int32, String) {
        let proc = Process()
        proc.executableURL = url
        proc.arguments = args
        let input = stdin.map { _ in Pipe() }
        if let input { proc.standardInput = input }
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe
        do {
            try proc.run()
        } catch {
            return (-1, error.localizedDescription)
        }
        feed(input, stdin)
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()
        return (proc.terminationStatus, String(data: data, encoding: .utf8) ?? "")
    }
}

// MARK: - 規則集起始檔

/// sing-box 在沒有快取、又下載不到規則集時會拒絕啟動，所以每個規則集都要附一個本機起始檔。
enum RuleSetSeed {
    /// 常用規則集隨 App 內嵌（見 scripts/fetch-engines.sh）；其餘先用空白規則集，連線後 sing-box 會立刻更新。
    static func path(tag: String, format: String) -> String {
        [Bundle.main.resourceURL?.path, FileManager.default.currentDirectoryPath + "/vendor"]
            .compactMap { $0.map { "\($0)/rules/\(tag).srs" } }
            .first { format == "binary" && FileManager.default.fileExists(atPath: $0) }
            ?? emptyFile(format).path
    }

    private static func emptyFile(_ format: String) -> URL {
        EngineManager.supportDir.appendingPathComponent(format == "binary" ? "empty.srs" : "empty.json")
    }

    static func writeEmptyFiles() throws {
        // sing-box rule-set compile 對空白規則集的輸出
        try Data(base64Encoded: "U1JTAXjaYgAEAAD//wABAAE=")!.write(to: emptyFile("binary"))
        try Data(#"{"version":1,"rules":[]}"#.utf8).write(to: emptyFile("source"))
    }
}

// MARK: - 本機連接埠

enum LoopbackPorts {
    /// 向系統要 count 個目前沒人用的本機連接埠（TCP 與 UDP 都可用，SOCKS 兩者都需要）。
    /// 全部占住後才一起釋放，確保彼此不重複。
    static func allocate(_ count: Int) throws -> [Int] {
        var sockets: [Int32] = []
        defer { sockets.forEach { close($0) } }
        var ports: [Int] = []
        for _ in 0..<(count + 32) where ports.count < count {   // 多試幾次：TCP 可用但 UDP 被占的埠要跳過
            let (tcp, port) = bindLoopback(SOCK_STREAM, port: 0)
            guard tcp >= 0 else { break }
            sockets.append(tcp)
            let (udp, _) = bindLoopback(SOCK_DGRAM, port: port)
            guard udp >= 0 else { continue }
            sockets.append(udp)
            ports.append(Int(port))
        }
        guard ports.count == count else {
            throw EngineManager.EngineError.startFailed("無法取得足夠的本機連接埠")
        }
        return ports
    }

    /// 核心能不能在這個 TCP 埠上監聽。TUN 模式的核心以 root 執行，它用過的埠在結束後約一分鐘內，
    /// 一般使用者的程式都不能使用；其他程式占用時也一樣。
    static func isFree(_ port: Int) -> Bool {
        guard let port = UInt16(exactly: port), port > 0 else { return false }
        let (fd, _) = bindLoopback(SOCK_STREAM, port: port, reuseAddress: true)   // 核心監聽時也會設定
        guard fd >= 0 else { return false }
        close(fd)
        return true
    }

    private static func bindLoopback(_ type: Int32, port: UInt16, reuseAddress: Bool = false) -> (fd: Int32, port: UInt16) {
        let fd = socket(AF_INET, type, 0)
        guard fd >= 0 else { return (-1, 0) }
        if reuseAddress {
            var on: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, socklen_t(MemoryLayout<Int32>.size))
        }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr.s_addr = inet_addr("127.0.0.1")
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let ok = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, length) == 0 && getsockname(fd, $0, &length) == 0
            }
        }
        guard ok else { close(fd); return (-1, 0) }
        return (fd, UInt16(bigEndian: address.sin_port))
    }
}

// MARK: - 引擎下載安裝

/// 從 GitHub Releases 抓最新的官方核心，新手不用碰終端機。
enum EngineInstaller {

    private struct Source {
        let repo: String
        let assetSuffix: String
    }

    private static func source(_ core: EngineCore) -> Source {
        #if arch(arm64)
        let (singbox, xray) = ("arm64", "arm64-v8a")
        #else
        let (singbox, xray) = ("amd64", "64")
        #endif
        switch core {
        case .singbox: return Source(repo: "SagerNet/sing-box", assetSuffix: "darwin-\(singbox).tar.gz")
        case .xray: return Source(repo: "XTLS/Xray-core", assetSuffix: "macos-\(xray).zip")
        }
    }

    /// 安裝指定核心的最新版；App 已有相同或更新的版本就略過。回傳目前版本。
    @discardableResult
    static func installLatest(_ core: EngineCore = .singbox,
                              progress: @escaping @Sendable (String) -> Void) async throws -> String {
        let source = source(core)
        progress("正在查詢 \(core.rawValue) 最新版本…")
        var apiReq = URLRequest(url: URL(string: "https://api.github.com/repos/\(source.repo)/releases/latest")!)
        apiReq.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        let (apiData, apiResp) = try await URLSession.shared.data(for: apiReq)
        guard (apiResp as? HTTPURLResponse)?.statusCode == 200,
              let release = try? JSONSerialization.jsonObject(with: apiData) as? [String: Any],
              let tag = release["tag_name"] as? String,
              let assets = release["assets"] as? [[String: Any]] else {
            throw EngineManager.EngineError.downloadFailed("無法取得版本資訊（GitHub API）")
        }
        let latest = tag.hasPrefix("v") ? String(tag.dropFirst()) : tag
        if let current = EngineManager.version(core), !UpdateChecker.isNewer(latest, than: current) {
            return current
        }

        guard let asset = assets.first(where: { ($0["name"] as? String)?.hasSuffix(source.assetSuffix) == true }),
              let urlString = asset["browser_download_url"] as? String,
              let url = URL(string: urlString),
              let digest = asset["digest"] as? String, digest.hasPrefix("sha256:") else {
            throw EngineManager.EngineError.downloadFailed("找不到 \(core.rawValue) 的 macOS 版本或其校驗碼")
        }

        progress("正在下載 \(core.rawValue) \(tag)…")
        let (tmpFile, dlResp) = try await URLSession.shared.download(from: url)
        guard (dlResp as? HTTPURLResponse)?.statusCode == 200 else {
            throw EngineManager.EngineError.downloadFailed("下載失敗（HTTP \((dlResp as? HTTPURLResponse)?.statusCode ?? -1)）")
        }
        guard try sha256(of: tmpFile) == digest.dropFirst("sha256:".count) else {
            throw EngineManager.EngineError.downloadFailed("檔案校驗不符，已捨棄下載內容")
        }

        progress("正在解壓縮…")
        let extractDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("shadowspace-engine-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: extractDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: extractDir) }

        // macOS 的 tar（bsdtar）同時能解 .tar.gz 與 .zip
        let (tarStatus, tarOutput) = EngineManager.runProcess(
            URL(fileURLWithPath: "/usr/bin/tar"),
            ["-xf", tmpFile.path, "-C", extractDir.path]
        )
        guard tarStatus == 0 else {
            throw EngineManager.EngineError.downloadFailed("解壓縮失敗：\(tarOutput)")
        }

        guard let binURL = findFile(named: core.rawValue, under: extractDir) else {
            throw EngineManager.EngineError.downloadFailed("壓縮檔內找不到 \(core.rawValue) 執行檔")
        }

        let dest = EngineManager.installedBinaryURL(core)
        try FileManager.default.createDirectory(at: dest.deletingLastPathComponent(),
                                                withIntermediateDirectories: true)
        if FileManager.default.fileExists(atPath: dest.path) {
            try FileManager.default.removeItem(at: dest)
        }
        try FileManager.default.moveItem(at: binURL, to: dest)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: dest.path)
        // 清掉可能的 quarantine 屬性，避免 Gatekeeper 攔截
        EngineManager.runProcess(URL(fileURLWithPath: "/usr/bin/xattr"), ["-c", dest.path])

        progress("安裝完成")
        return EngineManager.version(core) ?? latest
    }

    private static func sha256(of file: URL) throws -> String {
        SHA256.hash(data: try Data(contentsOf: file, options: .mappedIfSafe))
            .map { String(format: "%02x", $0) }.joined()
    }

    private static func findFile(named name: String, under dir: URL) -> URL? {
        let enumerator = FileManager.default.enumerator(at: dir, includingPropertiesForKeys: nil)
        while let item = enumerator?.nextObject() as? URL {
            if item.lastPathComponent == name { return item }
        }
        return nil
    }
}
