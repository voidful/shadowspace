import XCTest
import CryptoKit
@testable import ShadowCore

/// 以記憶體內的迷你 TLS 1.3 伺服器驗證 NativeTLS13Client 握手後的讀取行為。
final class NativeTLS13ClientTests: XCTestCase {

    /// REALITY 伺服器握手後會送出長度 0 的應用資料 record 模仿真站；不可當成 EOF。
    func testEmptyApplicationDataIsNotEOF() async throws {
        let server = MiniTLS13Server(appData: [Data(), Data(), Data("hello".utf8)])
        let client = try await NativeTLS13Client.connect(under: server)
        let first = try await client.read()
        XCTAssertEqual(first, Data("hello".utf8))
    }
}

private extension NativeTLS13Client {
    static func connect(under: ByteStream) async throws -> NativeTLS13Client {
        let client = NativeTLS13Client(under: under, sni: "a.com", alpn: ["h2"], preset: .chromeX25519)
        try await client.handshake()
        return client
    }
}

/// 收到 ClientHello 後一次備妥整個伺服器 flight 與指定的應用資料；不驗證客戶端 Finished。
private final class MiniTLS13Server: ByteStream, @unchecked Sendable {
    private let appData: [Data]
    private var outgoing = Data()
    private var answered = false

    init(appData: [Data]) { self.appData = appData }

    func read() async throws -> Data { defer { outgoing = Data() }; return outgoing }
    func close() {}

    func write(_ data: Data) async throws {
        guard !answered else { return }
        answered = true
        try await answer(clientHello: Data(data.dropFirst(5)))   // 去掉 record 標頭
    }

    private func answer(clientHello: Data) async throws {
        let H = TLS13Hash.sha256
        let priv = Curve25519.KeyAgreement.PrivateKey()
        let share = try XCTUnwrap(keyShares(in: clientHello).first { $0.group == 0x001d })
        let ecdhe = try priv.sharedSecretFromKeyAgreement(with: .init(rawRepresentation: share.data))
            .withUnsafeBytes { Data($0) }

        var keyShare = ByteWriter(); keyShare.u16(0x001d); keyShare.u16Vec(priv.publicKey.rawRepresentation)
        var exts = ByteWriter()
        exts.u16(0x002b); exts.u16Vec(Data([0x03, 0x04]))
        exts.u16(0x0033); exts.u16Vec(keyShare.data)
        var hello = ByteWriter()
        hello.u16(0x0303); hello.raw(Data(repeating: 7, count: 32)); hello.u8Vec(Data(repeating: 0, count: 32))
        hello.u16(0x1301); hello.u8(0); hello.u16Vec(exts.data)
        let serverHello = message(0x02, hello.data)

        let sink = Sink()
        let records = TLS13RecordLayer(under: sink)
        try await records.writePlaintext(type: ContentType.handshake, body: serverHello)

        var transcript = TLS13Transcript(H)
        transcript.update(clientHello); transcript.update(serverHello)
        let zeros = TLS13KeySchedule.zeros(H)
        func derived(_ secret: Data) -> Data {
            TLS13KeySchedule.deriveSecret(H, secret: secret, label: "derived", transcriptHash: H.hash(Data()))
        }
        let early = TLS13KeySchedule.extract(H, salt: zeros, ikm: zeros)
        let handshake = TLS13KeySchedule.extract(H, salt: derived(early), ikm: ecdhe)
        let sHS = TLS13KeySchedule.deriveSecret(H, secret: handshake, label: "s hs traffic",
                                                transcriptHash: transcript.current())
        let hsKeys = TLS13KeySchedule.trafficKeyIV(H, secret: sHS, keyLength: 16)
        records.installWriteKey(cipher: .aes128gcm, key: hsKeys.0, iv: hsKeys.1)

        let encryptedExtensions = message(0x08, Data([0, 0]))
        transcript.update(encryptedExtensions)
        let finished = message(0x14, TLS13KeySchedule.verifyData(
            H, finishedKey: TLS13KeySchedule.finishedKey(H, secret: sHS), transcriptHash: transcript.current()))
        transcript.update(finished)
        try await records.writeEncrypted(content: encryptedExtensions + finished, type: ContentType.handshake)

        let master = TLS13KeySchedule.extract(H, salt: derived(handshake), ikm: zeros)
        let sAP = TLS13KeySchedule.deriveSecret(H, secret: master, label: "s ap traffic",
                                                transcriptHash: transcript.current())
        let apKeys = TLS13KeySchedule.trafficKeyIV(H, secret: sAP, keyLength: 16)
        records.installWriteKey(cipher: .aes128gcm, key: apKeys.0, iv: apKeys.1)
        for data in appData { try await records.writeEncrypted(content: data, type: ContentType.applicationData) }
        outgoing = sink.data
    }

    private func message(_ type: Int, _ body: Data) -> Data {
        var w = ByteWriter(); w.u8(type); w.u24(body.count); w.raw(body); return w.data
    }

    private final class Sink: ByteStream, @unchecked Sendable {
        var data = Data()
        func read() async throws -> Data { Data() }
        func write(_ d: Data) async throws { data.append(d) }
        func close() {}
    }
}
