import SwiftUI

struct CommandResultRow: View {
    let server: Server
    let result: CommandResult?
    let running: Bool
    let busy: Bool
    let retry: () -> Void
    @State private var expanded = false

    @ViewBuilder private var status: some View {
        switch result?.outcome {
        case .exited(let code):
            Label(tr("Exit code") + " " + String(code),
                  systemImage: code == 0 ? "checkmark.circle.fill" : "xmark.circle.fill")
                .foregroundStyle(code == 0 ? Color.green : .red)
        case .failed: Text(tr("Failed")).foregroundStyle(.red)
        case .unknown: Text(tr("Result unknown")).foregroundStyle(.orange)
        case .cancelled: Text(tr("Cancelled")).foregroundStyle(.secondary)
        case nil: Text(tr(running ? "Running" : "Waiting")).foregroundStyle(.secondary)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline) {
                Text(verbatim: server.title).font(.headline).lineLimit(1)
                Spacer()
                status.font(.callout).layoutPriority(1)
            }
            Text(verbatim: server.address).font(.caption).foregroundStyle(.secondary)
                .textSelection(.enabled)
            if let result {
                switch result.outcome {
                case .failed(let detail), .unknown(.some(let detail)):
                    Text(verbatim: detail).font(.callout).textSelection(.enabled)
                default: EmptyView()
                }
                let bytes = result.stdout.count + result.stderr.count
                HStack {
                    if bytes > 0 {
                        outputButton(bytes: bytes, truncated: result.truncated)
                    }
                    if result.canRetry && !busy {
                        Button(tr("Retry"), action: retry).buttonStyle(.bordered)
                    }
                }
                if expanded && bytes > 0 {
                    RemoteOutput(result: result)
                }
            }
        }
        .padding(.vertical, 6)
    }

    private func outputButton(bytes: Int, truncated: Bool) -> some View {
        Button {
            expanded.toggle()
        } label: {
            HStack(spacing: 6) {
                Image(systemName: expanded ? "chevron.down" : "chevron.forward")
                    .font(.caption.bold()).frame(width: 10).foregroundStyle(Color.accentColor)
                Text(tr("Remote output")).foregroundStyle(Color.accentColor)
                Text(Int64(bytes), format: .byteCount(style: .file))
                    .font(.caption).foregroundStyle(.secondary)
                if truncated {
                    Text(tr("Output truncated")).font(.caption).foregroundStyle(.orange)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            #if os(iOS)
            .frame(minHeight: 44)
            #else
            .padding(.vertical, 4)
            #endif
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityHint(tr(expanded ? "Collapse output" : "Expand output"))
    }
}

private struct RemoteOutput: View {
    let result: CommandResult
    @State private var height: CGFloat = 44

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 8) {
                if !result.stdout.isEmpty {
                    Text(verbatim: String(decoding: result.stdout, as: UTF8.self))
                }
                if !result.stderr.isEmpty {
                    Text(verbatim: String(decoding: result.stderr, as: UTF8.self))
                        .foregroundStyle(.orange)
                }
            }
            .font(.callout.monospaced())
            .textSelection(.enabled)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(10)
            .onGeometryChange(for: CGFloat.self) { min(220, $0.size.height) } action: { height = $0 }
        }
        .scrollBounceBehavior(.basedOnSize)
        .frame(height: height)
        .background(.quaternary, in: RoundedRectangle(cornerRadius: 8))
    }
}
