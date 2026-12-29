import SecretAgentKit
import SecretKit
import SwiftUI

@Observable @MainActor final class PolicySelection {
    var operation = PolicyOperation.login
    var search = "" { didSet { selected.removeAll() } }
    var selected = Set<ReviewScope>() {
        didSet {
            if oldValue != selected { removeExceptions = false; failure = nil }
        }
    }
    var expanded = Set<ReviewScope>()
    var mode = AuthorizationBatch.Mode.targets
    var decision: PolicyDecision? = .ask
    var removeExceptions = false
    var failure: String?

    func clear() {
        selected.removeAll()
        expanded.removeAll()
        removeExceptions = false
        search = ""
        failure = nil
    }
}

struct BatchAuthorizationBar: View {
    @Bindable var selection: PolicySelection
    let preview: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text(String(appLocalized: .batchSelected) + " · \(selection.selected.count)").fontWeight(.medium)
                Spacer()
                Button(.editCancelButton) { selection.selected.removeAll(); selection.removeExceptions = false }
                Button(.batchPreview, action: preview).buttonStyle(.borderedProminent)
            }
            HStack {
                Picker(.approvalRange, selection: $selection.mode) {
                    Text(.batchTargets).tag(AuthorizationBatch.Mode.targets)
                    Text(.batchDefaults).tag(AuthorizationBatch.Mode.keys)
                }.labelsHidden()
                Picker(.policyDuration, selection: $selection.decision) {
                    ForEach(PolicyDecision.allCases, id: \.self) { value in Text(value.title).tag(Optional(value)) }
                    Divider()
                    Text(.batchInherit).tag(PolicyDecision?.none)
                }.labelsHidden()
            }
            if selection.mode == .keys {
                Toggle(.batchRemoveExceptions, isOn: $selection.removeExceptions).toggleStyle(.checkbox)
                Text(.batchFuture).font(.caption).foregroundStyle(.secondary)
            } else {
                Text(.batchKnown).font(.caption).foregroundStyle(.secondary)
            }
            if let failure = selection.failure { Text(failure).foregroundStyle(.red) }
        }
        .padding(.horizontal, 22).padding(.vertical, 12)
        .frame(maxWidth: 850).frame(maxWidth: .infinity).background(.bar)
        .onChange(of: selection.mode) { selection.removeExceptions = false }
    }
}

struct BatchRuleReview: View {
    let runtime: Runtime
    let batch: AuthorizationBatch
    let dismiss: (Bool) -> Void
    @State private var selected: Set<UUID>
    @State private var saving = false
    @State private var failure: String?

    init(runtime: Runtime, batch: AuthorizationBatch, dismiss: @escaping (Bool) -> Void) {
        self.runtime = runtime
        self.batch = batch
        self.dismiss = dismiss
        _selected = State(initialValue: Set(batch.items.filter { !$0.liftsDenial }.map(\.id)))
    }

    var body: some View {
        WorkspaceForm {
            WorkspaceHeading(icon: "checklist", title: String(appLocalized: .batchPreview),
                             subtitle: batch.operation.title + " · " + scopeTitle)
            Section {
                Text(.manageSaveHelp)
                if batch.mode != .targets || batch.decision == nil { Text(.batchFuture).foregroundStyle(.secondary) }
                if batch.decision == .forever { Text(.policyForeverHelp).foregroundStyle(.orange) }
                if batch.skipped > 0 { Text(String(appLocalized: .batchSkipped) + " · \(batch.skipped)").foregroundStyle(.secondary) }
                if batch.items.isEmpty { Text(.manageNoChanges) }
            }
            ForEach(batch.items) { item in
                if let first = item.changes.first?.rule, let key = first.scope.key {
                    Section {
                        Toggle(isOn: Binding(get: { selected.contains(item.id) }, set: { value in
                            if value { selected.insert(item.id) } else { selected.remove(item.id) }
                        })) {
                            VStack(alignment: .leading, spacing: 4) {
                                Text((first.labels?.app ?? first.application.identifier) + " · " + runtime.keyTitle(key)).font(.headline)
                                Text(verbatim: first.application.title).font(.caption).foregroundStyle(.secondary)
                                Text(verbatim: key.fingerprint).font(.caption.monospaced()).foregroundStyle(.secondary)
                            }
                        }.toggleStyle(.checkbox)
                        if item.liftsDenial { Label(.batchLiftDeny, systemImage: "exclamationmark.triangle").foregroundStyle(.orange) }
                        ForEach(item.changes, id: \.rule.scope) { change in
                            VStack(alignment: .leading, spacing: 4) {
                                if case .exact(_, let target) = change.rule.scope {
                                    Text(verbatim: target.title).textSelection(.enabled)
                                } else { Text(.batchDefaults) }
                                let action = String(appLocalized: change.remove ? .policyRemove : (change.adding ? .historyAdded : .historyChanged))
                                Text(action + " · " + change.before.title + " → " + change.after.title).fontWeight(.medium)
                            }
                        }
                        if !item.preserved.isEmpty {
                            DisclosureGroup(String(appLocalized: .manageExcept) + " · \(item.preserved.count)") {
                                ForEach(item.preserved, id: \.scope) { rule in
                                    if case .exact(_, let target) = rule.scope { Text(verbatim: target.title + " · " + rule.decision.title) }
                                }
                            }
                        }
                    }
                }
            }
        }
        .safeAreaInset(edge: .bottom) {
            VStack(alignment: .leading) {
                if let failure { Text(failure).foregroundStyle(.red) }
                HStack {
                    let count = batch.items.filter { selected.contains($0.id) }.reduce(0) { $0 + $1.changes.count }
                    Text(String(appLocalized: .batchSelected) + " · \(count)")
                    Spacer()
                    Button(.editCancelButton) { dismiss(false) }.keyboardShortcut(.cancelAction)
                    Button(.verifySave) { save() }.disabled(selected.isEmpty).buttonStyle(.borderedProminent)
                }
            }.padding().background(.bar)
        }
        .disabled(saving)
    }

    private var scopeTitle: String {
        switch batch.mode {
        case .targets: String(appLocalized: .batchTargets)
        case .keys: String(appLocalized: .batchDefaults)
        case .consolidate: String(appLocalized: .batchClean)
        }
    }

    private func save() {
        saving = true
        failure = nil
        let ids = selected
        let ticket = runtime.navigation.editID
        Task {
            defer { saving = false }
            do {
                try await runtime.handler.apply(batch, selecting: ids) {
                    guard ticket == runtime.navigation.editID, runtime.navigation.editor != nil else { return [] }
                    return Set(runtime.managedKeys.map(\.id))
                }
                dismiss(true)
            } catch { failure = error.localizedDescription }
        }
    }
}
