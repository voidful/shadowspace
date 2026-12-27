import XCTest
@testable import ShadowSpaceKit

final class BackupReviewTests: XCTestCase {
    private func review(_ state: PersistedState) throws -> BackupReview {
        try BackupReview(data: JSONEncoder().encode(state))
    }

    func testUnrelatedOrDamagedJSONCannotResetSavedData() {
        for text in ["", "null", "{}", "[]", "{\"other\":true}", "{\"nodes\":null}",
                     "{\"nodes\":[]}", "{\"nodes\":[],\"settings\":7}", "{\"nodes\":[{}]}"] {
            XCTAssertThrowsError(try BackupReview(data: Data(text.utf8)), text)
        }
    }

    func testEmptyExportIsStillAValidBackup() throws {
        let preview = try review(PersistedState())
        XCTAssertFalse(preview.hasMissingSections)
        XCTAssertEqual(preview.counts.nodes, 0)
        XCTAssertFalse(preview.canRestore(confirmed: false, connection: .disconnected))
    }

    func testOlderBackupWithOnlyNodesRequiresWarning() throws {
        let json = """
        {"nodes":[{"id":"506EFB73-EB8B-4ADB-9F96-832B81437801","name":"Example",
        "server":"example.invalid","proto":"socks","port":1080}]}
        """
        let preview = try BackupReview(data: Data(json.utf8))
        XCTAssertTrue(preview.hasMissingSections)
        XCTAssertEqual(preview.counts.nodes, 1)
        XCTAssertEqual(preview.counts.groups, 0)
    }

    func testOnlyCountsAndActivityFlagsReachTheSummary() throws {
        var state = PersistedState()
        state.groups = [ProxyGroup(name: "private-name")]
        state.rules = [UserRule(value: "private-rule"), UserRule()]
        state.settings.autoConnect = true
        state.settings.subAutoUpdateHours = 2
        state.settings.apiSecret = "private-field"
        state.subscriptions = [Subscription(name: "private-sub", url: "https://example.invalid/test")]
        let preview = try review(state)
        let summary = preview.counts
        XCTAssertEqual(summary.groups, 1)
        XCTAssertEqual(summary.rules, 2)
        XCTAssertTrue(summary.autoConnect)
        XCTAssertTrue(summary.scheduledUpdates)
        XCTAssertEqual(summary.subscriptions, 1)
        let display = String(describing: summary)
        XCTAssertFalse(display.contains("private-"))
        XCTAssertFalse(display.contains("example.invalid"))
        state.groups = []
        XCTAssertEqual(preview.replacement.groups.count, 1)
    }

    func testEqualCountsDoNotHideDifferentValuesOrOrder() throws {
        var saved = PersistedState()
        saved.nodes = [ProxyNode(name: "fixture", proto: .socks, server: "example.invalid", port: 1080)]
        saved.groups = [ProxyGroup(name: "first"), ProxyGroup(name: "second")]
        saved.rules = [UserRule(), UserRule()]
        saved.subscriptions = [Subscription(name: "fixture", url: "https://example.invalid")]
        let preview = try review(saved)
        let same = preview.differences(from: saved)
        XCTAssertEqual(same, BackupDifferences(nodes: false, subscriptions: false, groups: false,
                                              rules: false, settings: false, modeOrSelection: false))

        var current = saved
        current.nodes[0].password = "synthetic-credential"
        current.subscriptions[0].url += "/updated"
        current.groups.reverse()
        current.rules.reverse()
        current.settings.apiSecret = "synthetic-setting"
        XCTAssertEqual(preview.counts, BackupCounts(current))
        let changes = preview.differences(from: current)
        XCTAssertEqual(changes, BackupDifferences(nodes: true, subscriptions: true, groups: true,
                                                 rules: true, settings: true, modeOrSelection: false))
        XCTAssertTrue(Mirror(reflecting: changes).children.allSatisfy { $0.value is Bool })
    }

    func testPreferencesModeAndSelectionAreComparedWithoutExposingContent() throws {
        var saved = PersistedState()
        saved.settings.subAutoUpdateHours = 1
        let preview = try review(saved)
        var other = saved
        other.settings.subAutoUpdateHours = 24
        XCTAssertEqual(preview.counts, BackupCounts(other))
        XCTAssertTrue(preview.differences(from: other).settings)
        other = saved
        other.mode = .global
        XCTAssertTrue(preview.differences(from: other).modeOrSelection)
        other = saved
        other.selectedNodeID = UUID()
        XCTAssertTrue(preview.differences(from: other).modeOrSelection)
        XCTAssertFalse(preview.differences(from: other).settings)
    }

    func testDuplicateIdentifiersAreRejected() {
        var state = PersistedState()
        let group = ProxyGroup(name: "Example")
        state.groups = [group, group]
        XCTAssertThrowsError(try review(state))
    }

    func testRestoreNeedsConfirmationAndALiveDisconnectedState() throws {
        let preview = try review(PersistedState())
        for status in [ConnectionState.connecting, .stopping, .connected, .disconnected] {
            XCTAssertFalse(preview.canRestore(confirmed: false, connection: status))
            XCTAssertEqual(preview.canRestore(confirmed: true, connection: status), status == .disconnected)
        }
    }
}
