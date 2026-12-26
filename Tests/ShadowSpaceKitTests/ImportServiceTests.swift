import XCTest
@testable import ShadowSpaceKit

final class ImportServiceTests: XCTestCase {

    func testManualImportKeepsOriginalOnPasswordOnlyChange() {
        var original = ProxyNode(name: "A", proto: .socks, server: "node.invalid", port: 1080)
        original.password = "fixture-original"
        var incoming = original
        incoming.id = UUID()
        incoming.password = "fixture-edited"
        let result = ImportService.mergeNodes([incoming], into: [original])
        XCTAssertEqual(result.nodes, [original])
        XCTAssertEqual(result.added, 0)
        XCTAssertTrue(result.upgraded.isEmpty)
    }

    func testManualImportKeepsFirstOfRepeatedNewNames() {
        let original = ProxyNode(name: "A", proto: .socks, server: "node.invalid", port: 1080)
        var renamed = original
        renamed.id = UUID()
        renamed.name = "B"
        var duplicate = renamed
        duplicate.id = UUID()
        let result = ImportService.mergeNodes([renamed, duplicate], into: [original])
        XCTAssertEqual(result.nodes, [original, renamed])
        XCTAssertEqual(result.added, 1)
        XCTAssertTrue(result.upgraded.isEmpty)
    }

    private func classify(_ s: String) -> ImportService.URLImport {
        ImportService.classifyURL(URL(string: s)!)
    }

    func testNonShadowspaceSchemeIsIgnoredSilently() {
        XCTAssertEqual(classify("https://example.com/sub"), .notOurs)
        XCTAssertEqual(classify("ss://abc@1.2.3.4:8388"), .notOurs)
    }

    func testQueryURLPayload() {
        XCTAssertEqual(
            classify("shadowspace://import?url=https://airport.example.com/sub"),
            .payload("https://airport.example.com/sub"))
    }

    func testQueryTextPayload() {
        XCTAssertEqual(
            classify("shadowspace://import?text=trojan://pw@a.com:443%23hk"),
            .payload("trojan://pw@a.com:443#hk"))
    }

    func testPathFallbackPayloadIsPercentDecoded() {
        // shadowspace://import/<百分比編碼內容>
        let encoded = "trojan://pw@a.com:443".addingPercentEncoding(
            withAllowedCharacters: .alphanumerics)!
        let result = classify("shadowspace://import/\(encoded)")
        XCTAssertEqual(result, .payload("trojan://pw@a.com:443"))
    }

    func testEmptyOurSchemeIsUnrecognized() {
        XCTAssertEqual(classify("shadowspace://import"), .unrecognized)
        XCTAssertEqual(classify("shadowspace://import/"), .unrecognized)
    }

    func testReimportVisionUpgradesMatchingManualNode() throws {
        let uri = "vless://9a4b2c33-1111-2222-3333-444455556666@example.com:443/?security=reality&pbk=PUBKEY123&sid=ab12"
        var old = try XCTUnwrap(URIParser.parse(uri + "#Example"))
        old.dialerNodeID = UUID()
        let vision = try XCTUnwrap(URIParser.parse(uri + "&flow=xtls-rprx-vision#Example"))

        let result = ImportService.mergeNodes([vision, vision], into: [old])

        XCTAssertEqual(result.added, 0)
        XCTAssertEqual(result.upgraded, [old.id])
        XCTAssertEqual(result.nodes.count, 1)
        XCTAssertEqual(result.nodes.first?.id, old.id)
        XCTAssertEqual(result.nodes.first?.dialerNodeID, old.dialerNodeID)
        XCTAssertEqual(result.nodes.first?.flow, "xtls-rprx-vision")
    }

    func testReimportVisionKeepsSubscriptionAndDistinctManualNodes() throws {
        var old = try XCTUnwrap(URIParser.parse("vless://9a4b2c33-1111-2222-3333-444455556666@example.com:443#Example"))
        var vision = old
        vision.id = UUID()
        vision.flow = "xtls-rprx-vision"
        var other = old
        other.id = UUID()
        other.uuid = "9a4b2c33-1111-2222-3333-444455557777"
        old.subscriptionID = UUID()

        let result = ImportService.mergeNodes([vision], into: [old, other])

        XCTAssertEqual(result.added, 1)
        XCTAssertTrue(result.upgraded.isEmpty)
        XCTAssertEqual(result.nodes, [old, other, vision])
    }

    /// 3x-ui 把剩餘流量寫進名稱、每次隨機挑 Short ID；更新訂閱後仍要認得是同一個節點。
    func testRefreshKeepsNodeIDsWhenRemarkAndShortIDChange() throws {
        func node(_ user: Int, _ sid: String, _ name: String) throws -> ProxyNode {
            try XCTUnwrap(URIParser.parse("vless://9a4b2c33-1111-2222-3333-44445555666\(user)@a.example:443?security=reality&pbk=K&sid=\(sid)#\(name)"))
        }
        var old = [try node(1, "aa", "alice-10GB"), try node(2, "aa", "bob-5GB")]
        old[1].dialerNodeID = UUID()
        let incoming = [try node(2, "bb", "bob-4GB"), try node(1, "cc", "alice-9GB"), try node(3, "aa", "carol")]

        let merged = ImportService.keepingIDs(of: old, in: incoming)

        XCTAssertEqual(merged.map(\.id), [old[1].id, old[0].id, incoming[2].id])
        XCTAssertEqual(merged.map(\.name), ["bob-4GB", "alice-9GB", "carol"])
        XCTAssertEqual(merged[0].dialerNodeID, old[1].dialerNodeID)
        XCTAssertEqual(merged[0].realityShortID, "bb")
    }

    /// 同一組帳號出現在多個節點（不同 SNI）時，同名的優先對應，不會互相交換。
    func testRefreshMatchesSameNameFirst() throws {
        let uri = "vless://9a4b2c33-1111-2222-3333-444455556666@a.example:443?security=tls"
        let old = [try XCTUnwrap(URIParser.parse(uri + "&sni=one#one")), try XCTUnwrap(URIParser.parse(uri + "&sni=two#two"))]
        let incoming = [try XCTUnwrap(URIParser.parse(uri + "&sni=two#two")), try XCTUnwrap(URIParser.parse(uri + "&sni=one#one"))]
        XCTAssertEqual(ImportService.keepingIDs(of: old, in: incoming).map(\.id), [old[1].id, old[0].id])
    }
}
