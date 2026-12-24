import Network
import XCTest
@testable import ShadowSpaceKit

final class SubscriptionManagerTests: XCTestCase {

    /// 純函式判型：一般分享連結內容走 URIParser 後備路徑。
    func testParseContentFallsBackToShareLinks() {
        let userinfo = Data("aes-256-gcm:pw".utf8).base64EncodedString()
        let text = "ss://\(userinfo)@1.2.3.4:8388#a\ntrojan://pw@5.6.7.8:443#b"
        let nodes = SubscriptionManager.parseContent(text, data: Data(text.utf8))
        XCTAssertEqual(nodes.count, 2)
        XCTAssertEqual(nodes.first?.proto, .shadowsocks)
        XCTAssertEqual(nodes.last?.proto, .trojan)
    }

    /// 整段 base64 包裝的分享連結（機場常見）也能解。
    func testParseContentDecodesBase64Wrapped() {
        let plain = "trojan://pw@a.example.com:443#hk"
        let wrapped = Data(plain.utf8).base64EncodedString()
        let nodes = SubscriptionManager.parseContent(wrapped, data: Data(wrapped.utf8))
        XCTAssertEqual(nodes.count, 1)
        XCTAssertEqual(nodes.first?.server, "a.example.com")
    }

    // MARK: - content-disposition 檔名解析

    func testFilenamePrefersRFC5987PercentDecoded() {
        // filename*=UTF-8''香港機場（百分比編碼）
        let disposition = "attachment; filename*=UTF-8''%E9%A6%99%E6%B8%AF; filename=\"fallback\""
        XCTAssertEqual(SubscriptionManager.filename(fromContentDisposition: disposition), "香港")
    }

    func testFilenamePlainQuotedStripped() {
        XCTAssertEqual(
            SubscriptionManager.filename(fromContentDisposition: "attachment; filename=\"my sub\""),
            "my sub")
    }

    func testFilenameAbsentOrEmptyReturnsNil() {
        XCTAssertNil(SubscriptionManager.filename(fromContentDisposition: "attachment"))
        XCTAssertNil(SubscriptionManager.filename(fromContentDisposition: "attachment; filename=\"\""))
    }

    func testFilenameMalformedPercentEncodingFallsBackToNil() {
        // 非法 % 序列解碼失敗時回 nil（呼叫端落回主機名），不可回傳未解碼原字串。
        XCTAssertNil(SubscriptionManager.filename(fromContentDisposition: "attachment; filename*=UTF-8''%ZZ"))
    }

    // MARK: - 3x-ui 的裝置數限制與標頭

    /// 面板要求裝置識別碼時才補送，並讀取訂閱名稱與公告。
    func testDeviceLimitedSubscriptionSendsIDOnlyWhenAsked() async throws {
        let server = try StubServer { request in
            let hasID = request.contains("x-hwid:")
            let title = "base64:" + Data("家裡".utf8).base64EncodedString()
            return hasID
                ? "HTTP/1.1 200 OK\r\nX-Hwid-Active: true\r\nProfile-Title: \(title)\r\nAnnounce: hi\r\n\r\ntrojan://pw@a.example:443#n"
                : "HTTP/1.1 404 Not Found\r\nX-Hwid-Active: true\r\nX-Hwid-Not-Supported: true\r\n\r\n"
        }
        let result = try await SubscriptionManager.fetch(urlString: server.url, deviceID: "id")
        XCTAssertEqual(result.nodes.map(\.server), ["a.example"])
        XCTAssertEqual(result.suggestedName, "家裡")
        XCTAssertEqual(result.announcement, "hi")
        XCTAssertEqual(server.requests.count, 2)
        XCTAssertFalse(server.requests[0].contains("x-hwid:"))
    }

    func testOrdinarySubscriptionNeverSendsDeviceID() async throws {
        let server = try StubServer { _ in "HTTP/1.1 200 OK\r\n\r\ntrojan://pw@a.example:443#n" }
        _ = try await SubscriptionManager.fetch(urlString: server.url, deviceID: "id")
        XCTAssertEqual(server.requests.count, 1)
        XCTAssertFalse(server.requests[0].contains("x-hwid:"))
    }

    func testDeviceLimitReachedIsExplained() async throws {
        let server = try StubServer { _ in
            "HTTP/1.1 404 Not Found\r\nX-Hwid-Active: true\r\nX-Hwid-Max-Devices-Reached: true\r\n\r\n"
        }
        do {
            _ = try await SubscriptionManager.fetch(urlString: server.url, deviceID: "id")
            XCTFail("應該失敗")
        } catch {
            XCTAssertTrue(error.localizedDescription.contains("裝置數上限"), error.localizedDescription)
        }
    }

    /// 不同機場看到的識別碼不同，無法互相比對。
    func testDeviceIDDiffersPerHost() {
        let a = SubscriptionManager.deviceHeaders(deviceID: "id", host: "a.example")
        XCTAssertEqual(a, SubscriptionManager.deviceHeaders(deviceID: "id", host: "A.example"))
        XCTAssertNotEqual(a["X-HWID"], SubscriptionManager.deviceHeaders(deviceID: "id", host: "b.example")["X-HWID"])
        XCTAssertFalse(a.values.contains("id"))
    }
}

/// 只回固定內容的本機 HTTP 伺服器；requests 是收到的請求（標頭名稱一律小寫）。
private final class StubServer: @unchecked Sendable {
    private let listener: NWListener
    private let lock = NSLock()
    private var received: [String] = []
    var requests: [String] { lock.withLock { received } }
    var url: String { "http://127.0.0.1:\(listener.port!.rawValue)/sub" }

    init(respond: @escaping @Sendable (String) -> String) throws {
        // 連接埠由系統配發：先挑好再開啟的話，平行執行的測試會互搶
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        let listener = try NWListener(using: parameters)
        let settled = DispatchSemaphore(value: 0)
        listener.stateUpdateHandler = { state in
            switch state {
            case .ready, .failed, .cancelled: settled.signal()
            default: break
            }
        }
        self.listener = listener
        listener.newConnectionHandler = { [weak self] connection in
            connection.start(queue: .global())
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, _, _ in
                let request = String(decoding: data ?? Data(), as: UTF8.self).lowercased()
                self?.lock.withLock { self?.received.append(request) }
                connection.send(content: Data(respond(request).utf8), contentContext: .finalMessage, isComplete: true,
                                completion: .contentProcessed { _ in connection.cancel() })
            }
        }
        listener.start(queue: .global())
        settled.wait()
        guard case .ready = listener.state else { throw URLError(.cannotConnectToHost) }
    }

    deinit { listener.cancel() }
}
