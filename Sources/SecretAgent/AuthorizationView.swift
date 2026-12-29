import SwiftUI
import SecretAgentKit
import SecretKit

struct AuthorizationView: View {
    let runtime: Runtime
    let activity: Bool
    @State private var rebuilding = false
    @State private var failure: String?
    private var handler: AuthenticationHandler { runtime.handler }

    var body: some View {
        Group {
            if activity {
                ActivityHistory(runtime: runtime)
            } else {
                AuthorizationBrowser(runtime: runtime, catalog: handler.catalog) {
                    if handler.grantWarning { Text(.grantWarning).foregroundStyle(.orange) }
                    policySections
                }
            }
        }
        .confirmationDialog(String(appLocalized: .policyResetQuestion), isPresented: $rebuilding) {
            Button(.policyInitialize, role: .destructive) {
                Task {
                    do { try await handler.update(nil) }
                    catch { failure = String(appLocalized: .policySaveFailure) }
                }
            }
        }
        .task {
            while !Task.isCancelled {
                handler.expire()
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    @ViewBuilder private var policySections: some View {
        if handler.policyUnavailable {
            Section(.policyUnavailableTitle) {
                if let reason = handler.policyError { Text(reason).foregroundStyle(.orange) }
                Text(.policyResetWarning)
                HStack {
                    Button(.policyReload) { handler.retryPolicy() }
                    Button(.policyRebuild) { rebuilding = true }
                }
                if let failure { Text(failure).foregroundStyle(.red) }
            }
        }
    }

}

private struct ActivityHistory: View {
    let runtime: Runtime
    private var handler: AuthenticationHandler { runtime.handler }
    @State private var search = ""
    @State private var days = 90
    @State private var kind: ActivityKind?
    @State private var limit = 100
    @State private var page = ActivityPage()
    @State private var clearing = false
    @State private var failed = false
    @State private var loaded = false
    @State private var loading = false
    @State private var revision = 0
    @State private var lastSearch = ""

    private struct Query: Equatable {
        let revision: Int
        let days: Int
        let kind: ActivityKind?
        let search: String
        let limit: Int
        let paused: Bool
    }

    private var query: Query {
        Query(revision: revision, days: days, kind: kind, search: search, limit: limit, paused: handler.isPaused)
    }

    private var groups: [(date: Date, items: [ActivityItem])] {
        Dictionary(grouping: page.items) { Calendar.current.startOfDay(for: $0.date) }
            .map { ($0.key, $0.value) }.sorted { $0.date > $1.date }
    }

    var body: some View {
        Group {
            if let event = runtime.navigation.activityEvent {
                ActivityAuthorization(runtime: runtime, rule: event.rule).id(event.id)
            } else {
                WorkspaceForm {
                    WorkspaceHeading(icon: "clock.arrow.circlepath", title: String(appLocalized: .workspaceActivity), subtitle: String(appLocalized: .activitySubtitle))
                    contents
                }
            }
        }
        .task(id: query) { await reload() }
        .onChange(of: handler.historyRevision) {
            if !loading { revision = handler.historyRevision }
        }
    }

    @ViewBuilder private var contents: some View {
        Section(.activityStatistics) {
            Picker(.activityStatistics, selection: $days) {
                Text(.historyToday).tag(1)
                ForEach([7, 30, 90], id: \.self) { count in
                    Text(Duration.seconds(count * 86400).formatted(.units(allowed: [.days], width: .wide))).tag(count)
                }
            }.labelsHidden().pickerStyle(.segmented)
            HStack {
                Label(String(appLocalized: .activitySigned) + "  " + String(page.signatures), systemImage: "signature")
                Spacer()
                Label(String(appLocalized: .activityReused) + "  " + String(page.reused), systemImage: "arrow.triangle.2.circlepath")
                Spacer()
                Label(String(appLocalized: .activityUnapproved) + "  " + String(page.denied), systemImage: "hand.raised")
            }.monospacedDigit()
            DisclosureGroup(String(appLocalized: .historyCurrent)) {
                Text(.activityCounts(signed: handler.uses, prompts: handler.confirmations, reused: handler.reuses, sent: runtime.notifier.submitted))
                    .monospacedDigit()
            }
        }
        Section {
            HStack {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                TextField(String(appLocalized: .historySearch), text: $search, prompt: Text(.historySearch))
                    .labelsHidden().textFieldStyle(.roundedBorder)
                Picker(.historyAll, selection: $kind) {
                    Text(.historyAll).tag(nil as ActivityKind?)
                    ForEach(ActivityKind.allCases, id: \.self) { Text($0.title).tag(Optional($0)) }
                }.labelsHidden().fixedSize()
                Button(.historyClear, role: .destructive) { clearing = true }
                    .confirmationDialog(String(appLocalized: .historyClear), isPresented: $clearing) {
                        Button(.historyClear, role: .destructive) { handler.clearHistory() }
                    }
            }
            .onChange(of: search) { limit = 100 }
            .onChange(of: kind) { limit = 100 }
            .onChange(of: days) { limit = 100 }
            if failed || handler.historyWarning || page.damaged { Text(.historyWarning).foregroundStyle(.orange) }
            if loaded && page.items.isEmpty { Text(.historyEmpty).foregroundStyle(.secondary) }
        }
        ForEach(groups, id: \.date) { group in
            Section(group.date.formatted(date: .abbreviated, time: .omitted)) {
                ForEach(group.items) { item in
                    if let event = item.event {
                        Button { runtime.navigation.activityEvent = event } label: {
                            HStack {
                                RuleLabel(rule: event.rule, selectable: false)
                                Spacer()
                                VStack(alignment: .trailing) {
                                    Text(item.kind.title)
                                    Text(item.date, style: .time).foregroundStyle(.secondary)
                                }
                                Image(systemName: "chevron.right").foregroundStyle(.tertiary)
                            }.contentShape(Rectangle())
                        }.buttonStyle(.plain)
                        .help(event.rule.canSave ? String(appLocalized: .activitySetRule) : String(appLocalized: .manageDetail))
                    } else {
                        HStack {
                            Text(item.kind.title)
                            if let label = item.label { Text(verbatim: label).foregroundStyle(.secondary) }
                            Spacer()
                            Text(item.date, style: .time).foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
        if page.hasMore { Button(.historyMore) { limit += 100 } }
    }

    private func reload() async {
        // Let a read finish during bursts of signatures, then coalesce all
        // intervening writes into one refresh. Filter changes still cancel it.
        loading = true
        defer {
            if !Task.isCancelled {
                loading = false
                revision = handler.historyRevision
            }
        }
        guard !handler.isPaused else { page = ActivityPage(); return }
        do {
            if search != lastSearch && !search.isEmpty { try await Task.sleep(for: .milliseconds(180)) }
            lastSearch = search
            let calendar = Calendar.current
            let start = calendar.date(byAdding: .day, value: 1 - days, to: calendar.startOfDay(for: Date()))
            let result = try await handler.historyPage(since: days == 90 ? .distantPast : start ?? .now,
                                                       kind: kind, search: search, limit: limit)
            try Task.checkCancellation()
            page = result
            loaded = true
            failed = false
        } catch {
            if !Task.isCancelled { failed = true; page = ActivityPage() }
        }
    }
}

struct ActivityAuthorization: View {
    let runtime: Runtime
    let rule: AuthorizationRule
    private var navigation: WorkspaceNavigation { runtime.navigation }

    @ViewBuilder var body: some View {
        if !runtime.handler.policyUnavailable,
           let reference = rule.managementKey, runtime.managedKeys.contains(where: { $0.id == reference }),
           let draft = PolicyDraft(runtime.handler.catalog, activity: rule) {
            ManagedRuleEditor(runtime: runtime, draft: draft) { navigation.activityEvent = nil }
        } else {
            WorkspaceForm {
                Section {
                    RuleLabel(rule: rule)
                    if runtime.handler.policyUnavailable {
                        Text(.policyUnavailableTitle).foregroundStyle(.orange)
                    } else if !rule.canSave {
                        LabeledContent(String(appLocalized: .policyTitle),
                                       value: rule.denied ? String(appLocalized: .policyDeny) : String(appLocalized: .approvalOnceDuration))
                    }
                }
                if let key = rule.managementKey {
                    Section(.certificateDetailSha256PublicKeyFingerprintLabel) {
                        Text(verbatim: key.fingerprint).font(.caption.monospaced()).textSelection(.enabled)
                    }
                }
            }
            .safeAreaInset(edge: .bottom) {
                HStack {
                    Button(.manageDetail, systemImage: "checkmark.shield") {
                        navigation.activityEvent = nil
                        navigation.authorizationApp = rule.application
                        if let key = rule.managementKey, runtime.managedKeys.contains(where: { $0.id == key }) {
                            navigation.showAuthorizations(key)
                        } else {
                            navigation.authorizationTab = .application
                            navigation.page = .authorization
                        }
                    }
                    Spacer()
                    Button(.approvalDismiss) { navigation.activityEvent = nil }.keyboardShortcut(.cancelAction)
                }.padding().background(.bar)
            }
        }
    }
}

extension NoticeMode {
    var title: String {
        switch self {
        case .silent: String(appLocalized: .noticeSilent)
        case .every: String(appLocalized: .noticeEvery)
        case .first: String(appLocalized: .noticeFirst)
        case .summary: String(appLocalized: .noticeSummary)
        }
    }
}

struct RuleLabel: View {
    let rule: AuthorizationRule
    var selectable = true

    // A signed process path points at the executable. Use the enclosing app only
    // for the icon, never for matching the stored authorization.
    private var iconPath: String? {
        guard let path = rule.scope.executableChain.last, path.hasPrefix("/") else { return nil }
        if let suffix = path.range(of: ".app/Contents/", options: .backwards) {
            return String(path[..<suffix.lowerBound]) + ".app"
        }
        return path
    }

    var body: some View {
        HStack {
            if let iconPath {
                Image(nsImage: NSWorkspace.shared.icon(forFile: iconPath)).resizable().frame(width: 30, height: 30)
            }
            VStack(alignment: .leading, spacing: 3) {
                Text("\(rule.app) · \(rule.key) …\(rule.scope.fingerprint.suffix(10))").font(.headline)
                if selectable {
                    Text(rule.scope.operationTitle).font(.callout).textSelection(.enabled)
                } else {
                    Text(rule.scope.operationTitle).font(.callout)
                }
                Text(rule.scope.identity.last ?? "").font(.caption).foregroundStyle(.secondary)
                if let reason = rule.scope.restrictionReason {
                    Text(reason).font(.callout).foregroundStyle(.orange)
                }
            }
        }
    }
}
