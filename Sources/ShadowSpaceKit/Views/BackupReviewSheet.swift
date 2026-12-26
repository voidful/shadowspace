import SwiftUI

/// This view has no access to the backup file or its contents beyond the summary.
struct BackupReviewSheet: View {
    let current: BackupCounts
    let incoming: BackupCounts
    let incomplete: Bool
    let connection: ConnectionState
    let restore: (Bool) -> Bool

    @Environment(\.dismiss) private var dismiss
    @State private var confirmed = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label("備份預覽", systemImage: "doc.text.magnifyingglass")
                .font(.title2.bold())
            Text("目前只在本機預覽，尚未寫入設定。預覽不會連線、更新訂閱或下載引擎。")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Grid(alignment: .leading, horizontalSpacing: 30, verticalSpacing: 8) {
                GridRow {
                    Text("項目")
                    Text("目前")
                    Text("還原後")
                }
                .font(.headline)
                Divider()
                numberRow("節點", current.nodes, incoming.nodes)
                numberRow("訂閱", current.subscriptions, incoming.subscriptions)
                numberRow("群組", current.groups, incoming.groups)
                numberRow("規則", current.rules, incoming.rules)
                flagRow("自動連線", current.autoConnect, incoming.autoConnect)
                flagRow("訂閱排程更新", current.scheduledUpdates, incoming.scheduledUpdates)
            }
            .padding()
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 10))
            VStack(alignment: .leading, spacing: 8) {
                Text("還原會取代全部設定、模式與選取項目。即使數量相同，內容也可能不同。建議先匯出目前的備份。")
                if incomplete {
                    Label("這份備份缺少部分欄位。缺少的資料會清空或回到預設值。", systemImage: "exclamationmark.triangle")
                }
                if connection != .disconnected {
                    Label("僅能預覽。若要還原，請先取消並自行中斷連線。", systemImage: "lock")
                } else {
                    Toggle("我了解還原會覆寫現有資料", isOn: $confirmed)
                        .toggleStyle(.checkbox)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                Button("取消") { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("覆寫並還原", role: .destructive) {
                    if restore(confirmed) { dismiss() }
                }
                .disabled(!confirmed || connection != .disconnected)
            }
        }
        .padding(24)
        .frame(width: 500)
        .onChange(of: connection) { _, _ in confirmed = false }
    }

    private func numberRow(_ name: LocalizedStringKey, _ before: Int, _ after: Int) -> some View {
        GridRow {
            Text(name)
            Text(before, format: .number).monospacedDigit()
            Text(after, format: .number).monospacedDigit()
        }
    }

    private func flagRow(_ name: LocalizedStringKey, _ before: Bool, _ after: Bool) -> some View {
        GridRow {
            Text(name)
            Text(before ? "已開啟" : "已關閉")
            Text(after ? "已開啟" : "已關閉")
        }
    }
}
