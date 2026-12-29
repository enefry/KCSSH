import SwiftUI

struct ConnectionForm: View {
    @Binding var edits: ConnectionEdits
    let server: Server

    var body: some View {
        #if os(macOS)
        Section(tr("Jump server")) {
            TextField("Host", text: $edits.legacy.alias)
            if server.jumpID == nil {
                TextField("ProxyJump", text: $edits.legacy.proxyJump)
                TextField("ProxyCommand", text: $edits.legacy.proxyCommand)
                if server.legacyDigest != nil && !edits.legacy.hasProxy && !edits.loadedLegacy.hasProxy {
                    if !edits.clearMissingJump {
                        Text(ClientError.proxyUnavailable.localizedDescription).foregroundStyle(.red)
                        Button(tr("Direct")) { edits.clearMissingJump = true }
                    } else { Text(tr("Direct")) }
                } else if let hops = try? edits.legacy.jumpSpecs() {
                    if !hops.isEmpty {
                        Text(verbatim: (hops.map(\.host) + [server.host]).joined(separator: " → "))
                            .foregroundStyle(.secondary)
                    }
                } else {
                    Text(ClientError.proxyUnsupported.localizedDescription).foregroundStyle(.orange)
                }
            }
        }
        ProxyFields(title: tr("Default proxy"), draft: $edits.shared)
        #else
        if let endpoint = server.upstream {
            LabeledContent(tr("Default proxy"), value: "\(endpoint.host):\(endpoint.port)")
        }
        #endif
        ProxyFields(title: tr("This device only"), draft: $edits.local)
    }
}

private struct ProxyFields: View {
    let title: String
    @Binding var draft: ProxyDraft

    var body: some View {
        Section("SOCKS5 · " + title) {
            Toggle(tr("SOCKS5 proxy"), isOn: $draft.enabled)
            if draft.enabled {
                TextField(tr("Host"), text: $draft.host)
                TextField(tr("Port"), text: $draft.port)
                TextField(tr("Username"), text: $draft.username)
                if !draft.username.isEmpty {
                    SecureField(tr("Password"), text: $draft.password)
                    if draft.original?.passwordID != nil {
                        Text(tr("Leave blank to keep the saved password.")).font(.caption)
                    }
                }
            }
        }.onChange(of: draft.username) { _, new in if new.isEmpty { draft.password = "" } }
    }
}
