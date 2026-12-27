import Foundation

/// Only these values reach the preview. Names, raw JSON and credentials stay out of the view.
struct BackupCounts: Equatable {
    let nodes: Int
    let subscriptions: Int
    let groups: Int
    let rules: Int
    let autoConnect: Bool
    let scheduledUpdates: Bool

    init(_ snapshot: PersistedState) {
        nodes = snapshot.nodes.count
        subscriptions = snapshot.subscriptions.count
        groups = snapshot.groups.count
        rules = snapshot.rules.count
        autoConnect = snapshot.settings.autoConnect
        scheduledUpdates = snapshot.settings.subAutoUpdateHours > 0
    }
}

/// Compare the decoded values locally, including record order and identifiers.
/// Keep only change flags so neither snapshot has to enter the sheet.
struct BackupDifferences: Equatable {
    let nodes: Bool
    let subscriptions: Bool
    let groups: Bool
    let rules: Bool
    let settings: Bool
    let modeOrSelection: Bool
}

/// Decode once and keep that exact snapshot for a possible restore.
/// The more permissive on-disk migration decoder remains unchanged.
struct BackupReview: Identifiable, Decodable {
    let id: UUID
    let replacement: PersistedState
    let counts: BackupCounts
    let hasMissingSections: Bool

    enum ReviewError: Error {
        case missingBackupData, duplicateIdentifiers
    }

    private enum Section: String, CodingKey, CaseIterable {
        case nodes, subscriptions, settings, mode, rules, groups
    }

    init(data: Data) throws {
        self = try JSONDecoder().decode(Self.self, from: data)
    }

    init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: Section.self)
        var missing = Set<Section>()
        for key in Section.allCases {
            if !fields.contains(key) {
                missing.insert(key)
            } else if try fields.decodeNil(forKey: key) {
                throw ReviewError.missingBackupData
            }
        }
        guard !missing.contains(.nodes) else { throw ReviewError.missingBackupData }
        let snapshot = try PersistedState(from: decoder)
        // Older node-only backups are supported with a warning. A partial, empty
        // object must never be mistaken for an intentional export of an empty state.
        guard !snapshot.nodes.isEmpty || missing.subtracting([.groups]).isEmpty else {
            throw ReviewError.missingBackupData
        }
        func unique<T: Identifiable>(_ values: [T]) -> Bool {
            Set(values.map(\.id)).count == values.count
        }
        guard unique(snapshot.nodes), unique(snapshot.subscriptions),
              unique(snapshot.groups), unique(snapshot.rules) else {
            throw ReviewError.duplicateIdentifiers
        }
        id = UUID()
        replacement = snapshot
        counts = BackupCounts(snapshot)
        hasMissingSections = !missing.isEmpty
    }

    func differences(from current: PersistedState) -> BackupDifferences {
        BackupDifferences(
            nodes: current.nodes != replacement.nodes,
            subscriptions: current.subscriptions != replacement.subscriptions,
            groups: current.groups != replacement.groups,
            rules: current.rules != replacement.rules,
            settings: current.settings != replacement.settings,
            modeOrSelection: current.mode != replacement.mode || current.selectedNodeID != replacement.selectedNodeID
        )
    }

    func canRestore(confirmed: Bool, connection: ConnectionState) -> Bool {
        confirmed && connection == .disconnected
    }
}
