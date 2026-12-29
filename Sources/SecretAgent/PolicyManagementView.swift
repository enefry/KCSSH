import SwiftUI
import SecretAgentKit
import SecretKit
import VaultKit
import UniformTypeIdentifiers

enum AuthorizationTab: Hashable { case application, key, global, groups, changes }

struct ManagedSecret: Identifiable {
    let id: PolicyKey
    let secret: AnySecret
    var label: String { secret.name + " · …" + id.fingerprint.suffix(10) }

    init?(_ secret: AnySecret) {
        guard let key = PolicyKey(secret: secret) else { return nil }
        id = key
        self.secret = secret
    }
}

extension Runtime {
    var managedKeys: [ManagedSecret] {
        let library = vault.secrets.map { AnySecret($0) }
        return (library + hardwareStores.flatMap(\.secrets)).compactMap(ManagedSecret.init)
            .sorted { $0.label.localizedStandardCompare($1.label) == .orderedAscending }
    }

    func keyTitle(_ key: PolicyKey) -> String {
        managedKeys.first { $0.id == key }?.label ?? key.fingerprint
    }

    func groupTitle(_ id: UUID) -> String {
        let group = handler.catalog.groups.first { $0.id == id }
        let label = group.map { vault.groupNames[$0.head] ?? String(appLocalized: .manageGroupLocked) }
        return (label ?? String(appLocalized: .manageGroupDeleted)) + " · " + id.uuidString.prefix(8)
    }

    func scopeTitle(_ scope: PolicyScope) -> String {
        switch scope {
        case .all: String(appLocalized: .approvalAll)
        case .group(let id, _): groupTitle(id)
        case .key(let key, _): keyTitle(key)
        case .exact(let key, let target): keyTitle(key) + " · " + target.title
        }
    }
}

extension SigningIdentity {
    var title: String { authority + ":" + identifier }
}

extension PolicyTarget {
    var title: String {
        switch self {
        case .login(let user, let host): "\(user) @ \(host)"
        case .signature(let namespace): "SSHSIG · " + namespace
        }
    }
}

extension PolicyOperation {
    var title: String { self == .login ? String(appLocalized: .approvalLogin) : String(appLocalized: .approvalSignature) }
}

private struct GrantUsage: View {
    let grant: AuthenticationHandler.Grant

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { timeline in
            if let seconds = grant.remaining {
                if seconds >= 3600 {
                    let end = timeline.date.addingTimeInterval(Double(seconds))
                    let until = String(appLocalized: .policyUntil(time: end.formatted(date: .abbreviated, time: .shortened)))
                    Text(until + " · " + String(appLocalized: .grantUses(uses: grant.uses)))
                } else {
                    Text(.grantUsage(seconds: seconds, uses: grant.uses))
                }
            } else {
                Text(PolicyDecision.forever.title + " · " + String(appLocalized: .grantUses(uses: grant.uses)))
            }
        }.monospacedDigit()
    }
}

extension ResolvedPolicy {
    var title: String {
        switch self {
        case .matched(let decision): decision.title
        case .chooseUpTo(let limit): String(appLocalized: .approvalFirst) + " ≤ " + limit.title
        case .unmatched: String(appLocalized: .manageNoRule)
        case .singleRequest: String(appLocalized: .approvalOnceDuration)
        case .unavailable: String(appLocalized: .policyUnavailableTitle)
        }
    }
}

struct HardwareRequirementLabel: View {
    let secret: AnySecret
    var title: String {
        switch secret.authenticationRequirement {
        case .biometryCurrent: String(appLocalized: .manageTouch)
        case .presenceRequired: String(appLocalized: .managePresence)
        case .notRequiredAfterFirstUnlock, .notRequiredWhileUnlocked: String(appLocalized: .manageNoPresence)
        case .unknown: String(appLocalized: .manageUnknown)
        }
    }
    var body: some View {
        Label(String(appLocalized: .manageHardware) + " · " + title, systemImage: "cpu")
            .font(.callout).foregroundStyle(.secondary)
    }
}

struct KeyAuthorizationLink: View {
    let runtime: Runtime
    let key: PolicyKey
    var body: some View {
        Section {
            Button(.manageDetail, systemImage: "checkmark.shield") { runtime.navigation.showAuthorizations(key) }
        }
    }
}

struct AuthorizationBrowser<Notices: View>: View {
    let runtime: Runtime
    let catalog: AuthorizationCatalog
    @ViewBuilder let notices: () -> Notices
    @State private var selecting = false
    @State private var failure: String?
    @State private var history: [AuthorizationRule] = []
    @State private var historyWarning = false
    @State private var loaded = false
    private var navigation: WorkspaceNavigation { runtime.navigation }
    private var selection: PolicySelection { navigation.policySelection }
    private var keys: [ManagedSecret] { runtime.managedKeys }
    private var grants: [AuthenticationHandler.Grant] { runtime.handler.activeGrants }
    private var recent: [AuthorizationRule] {
        runtime.handler.activity.compactMap(\.knownTarget) + grants.map(\.rule) + history
    }
    private var apps: [SigningIdentity] {
        catalog.applications.union(recent.compactMap(\.application)).sorted { $0.title < $1.title }
    }

    private func appName(_ app: SigningIdentity) -> String {
        catalog.rules.first { $0.application == app }?.labels?.app
            ?? recent.first { $0.application == app }?.app ?? app.identifier
    }

    private var byApp: Bool { navigation.authorizationTab == .application }

    private var rows: [AuthorizationRow] {
        let available = keys
        let requests = Dictionary(grouping: recent, by: \.managementKey)
        let query = selection.search.trimmingCharacters(in: .whitespacesAndNewlines)
        let pairs: [(SigningIdentity, ManagedSecret)]
        switch navigation.authorizationTab {
        case .application:
            guard let app = navigation.authorizationApp else { return [] }
            pairs = available.map { (app, $0) }
        case .key:
            guard let key = available.first(where: { $0.id == navigation.authorizationKey }) else { return [] }
            pairs = apps.sorted { $0 == navigation.authorizationApp && $1 != navigation.authorizationApp }.map { ($0, key) }
        default: return []
        }
        return pairs.compactMap { app, key in
            let name = appName(app)
            let row = catalog.row(application: app, name: name, key: key.id, keyName: key.secret.name,
                                  operation: selection.operation, recent: requests[key.id] ?? [])
            let fields = [name, app.title, key.label, key.id.fingerprint] + row.targets.map(\.title)
            return query.isEmpty || fields.contains(where: { $0.localizedCaseInsensitiveContains(query) }) ? row : nil
        }
    }

    var body: some View {
        let visible = rows
        let enabled = !runtime.handler.policyUnavailable && !runtime.handler.isPaused
        return WorkspaceForm {
            notices()
            if enabled {
                tabs
                switch navigation.authorizationTab {
                case .application, .key:
                    scopePicker
                    if byApp ? navigation.authorizationApp != nil : navigation.authorizationKey != nil {
                        table(visible)
                        if byApp, let app = navigation.authorizationApp { otherRules(app) }
                        active(grants.filter {
                            $0.rule.applicationRule?.scope.operation == selection.operation &&
                            (byApp ? $0.rule.application == navigation.authorizationApp : $0.rule.managementKey == navigation.authorizationKey)
                        })
                    }
                case .global: active(grants)
                case .groups: GroupsSection(runtime: runtime, catalog: catalog)
                case .changes: ReviewSection(runtime: runtime, catalog: catalog)
                }
            }
            Button(.activityShow, systemImage: "clock.arrow.circlepath") { navigation.page = .activity }
        }
        .safeAreaInset(edge: .bottom) {
            if enabled && !selection.selected.isEmpty {
                BatchAuthorizationBar(selection: selection) {
                    preview(visible.filter { selection.selected.contains($0.id) }, mode: selection.mode)
                }
            }
        }
        .onChange(of: visible.map(\.id)) { _, ids in selection.selected.formIntersection(ids) }
        .task(id: enabled) {
            history.removeAll()
            loaded = false
            guard enabled else { selection.clear(); return }
            do {
                let page = try await runtime.handler.historyPage(since: .distantPast, kind: nil, search: "", limit: 10_000)
                try Task.checkCancellation()
                history = try await page.knownTargets()
                historyWarning = page.damaged || page.hasMore
            } catch { if !Task.isCancelled { historyWarning = true } }
            if !Task.isCancelled { loaded = true }
        }
        .fileImporter(isPresented: $selecting, allowedContentTypes: [.applicationBundle]) { result in
            if case .success(let url) = result { add(url) }
        }
    }

    private var tabs: some View {
        @Bindable var navigation = navigation
        return Section {
            Picker(.manageLabel, selection: $navigation.authorizationTab) {
                Text(.manageByApp).tag(AuthorizationTab.application)
                Text(.manageByKey).tag(AuthorizationTab.key)
                Text(.manageGlobal).tag(AuthorizationTab.global)
                Text(.manageGroups).tag(AuthorizationTab.groups)
                Text(String(appLocalized: .managePending) + " \(catalog.pending.count)").tag(AuthorizationTab.changes)
            }.labelsHidden().pickerStyle(.segmented)
            if let failure { Text(failure).foregroundStyle(.red) }
        }
    }

    private func selectApplication() {
        if let app = navigation.authorizationApp, !loaded || apps.contains(app) { return }
        navigation.authorizationApp = apps.first
    }

    private var scopePicker: some View {
        @Bindable var navigation = navigation
        @Bindable var selection = selection
        return Section {
            HStack {
                if byApp {
                    Picker(.policyApp, selection: $navigation.authorizationApp) {
                        ForEach(apps, id: \.self) { app in
                            Text(appName(app) + " · " + app.title).tag(Optional(app))
                        }
                    }
                    .onChange(of: apps, initial: true) { _, _ in selectApplication() }
                    .onChange(of: loaded) { selectApplication() }
                } else {
                    Picker(.manageKey, selection: $navigation.authorizationKey) {
                        ForEach(keys) { item in Text(item.label).tag(Optional(item.id)) }
                    }
                    .onChange(of: keys.map(\.id), initial: true) { _, values in
                        if !values.contains(where: { $0 == navigation.authorizationKey }) { navigation.authorizationKey = values.first }
                    }
                }
                Button(.manageAdd, systemImage: "plus.app") { selecting = true }.labelStyle(.iconOnly).help(String(appLocalized: .manageAdd))
                if byApp, let app = navigation.authorizationApp {
                    Button(.managePreset) {
                        var draft = PolicyDraft(catalog, app: app, name: appName(app))
                        draft.operation = selection.operation
                        navigation.editor = .rule(draft)
                    }
                }
            }
            if !byApp, let item = keys.first(where: { $0.id == navigation.authorizationKey }) {
                Text(verbatim: item.id.fingerprint).font(.caption.monospaced()).textSelection(.enabled)
                if item.id.isHardware { HardwareRequirementLabel(secret: item.secret) }
            }
            HStack {
                Picker(.manageOperation, selection: $selection.operation) {
                    Text(.approvalLogin).tag(PolicyOperation.login)
                    Text(.approvalSignature).tag(PolicyOperation.signature)
                }.labelsHidden().pickerStyle(.segmented).fixedSize().onChange(of: selection.operation) { selection.clear() }
                TextField(String(appLocalized: .historySearch), text: $selection.search, prompt: Text(.historySearch))
                    .labelsHidden().textFieldStyle(.roundedBorder)
            }
            if historyWarning { Text(.historyWarning).foregroundStyle(.orange) }
            if selection.selected.isEmpty, let message = selection.failure { Text(message).foregroundStyle(.orange) }
        }
    }

    private func table(_ visible: [AuthorizationRow]) -> some View {
        let ids = Set(visible.map(\.id))
        let all = !ids.isEmpty && ids.isSubset(of: selection.selected)
        return Section {
            HStack {
                Toggle(.manageSelectAll, isOn: Binding(get: { all }, set: { selection.selected = $0 ? ids : [] }))
                    .toggleStyle(.checkbox).disabled(ids.isEmpty)
                Spacer()
                Button(.batchClean) {
                    preview(visible.filter { selection.selected.isEmpty || selection.selected.contains($0.id) }, mode: .consolidate)
                }.disabled(!visible.contains { !$0.exceptions.isEmpty })
            }
            if visible.isEmpty { Text(.manageEmpty).foregroundStyle(.secondary) }
            ForEach(visible) { row in
                AuthorizationLine(runtime: runtime, catalog: catalog, row: row, byApp: byApp,
                                  name: byApp ? row.keyName : row.appName)
            }
        } footer: {
            Text(.manageHelp)
        }
    }

    @ViewBuilder private func otherRules(_ app: SigningIdentity) -> some View {
        let available = Set(keys.map(\.id))
        let rules = catalog.rules.filter {
            $0.application == app && $0.scope.operation == selection.operation &&
            ($0.scope.key.map { !available.contains($0) } ?? true)
        }
        if !rules.isEmpty {
            Section(.policyRules) {
                ForEach(rules, id: \.scope) { rule in
                    PolicyRow(runtime: runtime, catalog: catalog, rule: rule, key: nil)
                }
            }
        }
    }

    private func preview(_ rows: [AuthorizationRow], mode: AuthorizationBatch.Mode) {
        selection.failure = nil
        do {
            let batch = try AuthorizationBatch(catalog: catalog, rows: rows, mode: mode,
                                               decision: mode == .consolidate ? nil : selection.decision,
                                               removeExceptions: mode == .keys && selection.removeExceptions)
            navigation.editor = .batchRules(batch)
        } catch { selection.failure = error.localizedDescription }
    }

    private func add(_ url: URL) {
        failure = nil
        let ticket = navigation.editID
        Task {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            do {
                let identity = try await Task.detached(priority: .userInitiated) {
                    try SigningIdentity.validatedApplication(at: url)
                }.value
                guard navigation.page == .authorization, navigation.editID == ticket, runtime.canNavigate else { return }
                let name = url.deletingPathExtension().lastPathComponent
                var draft = PolicyDraft(runtime.handler.catalog, app: identity, name: name,
                                        url: url, key: navigation.authorizationTab == .key ? navigation.authorizationKey : nil)
                draft.operation = selection.operation
                navigation.editor = .rule(draft)
            } catch { failure = error.localizedDescription }
        }
    }

    private func active(_ list: [AuthenticationHandler.Grant]) -> some View {
        Section(.policyActive) {
            if list.isEmpty { Text(.policyEmpty).foregroundStyle(.secondary) }
            ForEach(list.sorted { ($0.remaining ?? .max) < ($1.remaining ?? .max) }) { grant in
                HStack {
                    RuleLabel(rule: grant.rule)
                    Spacer()
                    VStack(alignment: .trailing) {
                        GrantUsage(grant: grant)
                        if grant.needsUnlock { Text(.grantPendingUnlock).font(.caption) }
                        if let last = grant.lastUse { Text(last, style: .time).foregroundStyle(.secondary) }
                    }
                    Button(.grantRevoke) { runtime.handler.revoke(grant.rule.scope) }
                }
                DisclosureGroup(String(appLocalized: .approvalSource)) {
                    ForEach(Array(grant.rule.scope.executableChain.enumerated()), id: \.offset) { _, path in
                        Text(verbatim: path).font(.caption).textSelection(.enabled)
                    }
                }
            }
        }
    }
}

private struct AuthorizationLine: View {
    let runtime: Runtime
    let catalog: AuthorizationCatalog
    let row: AuthorizationRow
    let byApp: Bool
    let name: String
    private var selection: PolicySelection { runtime.navigation.policySelection }
    private var app: SigningIdentity { row.id.application }
    private var key: PolicyKey { row.id.key }

    private func binding(_ path: ReferenceWritableKeyPath<PolicySelection, Set<ReviewScope>>) -> Binding<Bool> {
        Binding(get: { selection[keyPath: path].contains(row.id) }, set: { enabled in
            if enabled { selection[keyPath: path].insert(row.id) }
            else { selection[keyPath: path].remove(row.id) }
        })
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Toggle(name, isOn: binding(\.selected)).labelsHidden().toggleStyle(.checkbox)
            DisclosureGroup(isExpanded: binding(\.expanded)) {
                details
            } label: {
                HStack {
                    VStack(alignment: .leading, spacing: 3) {
                        Text(verbatim: name).font(.headline).lineLimit(1).truncationMode(.middle).help(name)
                        Text(verbatim: byApp ? "…" + key.fingerprint.suffix(10) : app.title)
                            .font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    }.frame(maxWidth: .infinity, alignment: .leading)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(row.policy.policy.title).fontWeight(.medium)
                        Text(verbatim: source).font(.caption).foregroundStyle(row.policy.limited ? Color.orange : .secondary)
                            .lineLimit(1).truncationMode(.middle).help(source)
                    }.frame(maxWidth: .infinity, alignment: .leading)
                    VStack(alignment: .trailing, spacing: 3) {
                        Text(targetSummary).fontWeight(.medium).foregroundStyle(row.targets.isEmpty ? Color.secondary : .primary)
                        Text(String(appLocalized: .manageExact) + " · \(row.exceptions.count)").font(.caption).foregroundStyle(.secondary)
                    }
                }.contentShape(Rectangle())
                .onTapGesture { binding(\.expanded).wrappedValue.toggle() }
            }
        }
    }

    private var source: String {
        if row.policy.limited { return String(appLocalized: .approvalRetained) }
        if row.policy.sources.isEmpty { return String(appLocalized: .batchDefaults) }
        if row.policy.sources.contains(where: { $0.scope.key != nil }) { return String(appLocalized: .manageDirect) }
        return String(appLocalized: .manageInherited) + " · " +
            row.policy.sources.map { runtime.scopeTitle($0.scope) }.sorted().joined(separator: " · ")
    }

    private var targetSummary: String {
        let titles = Set(row.targets.map { catalog.exact(app, key: key, target: $0).policy.title })
        if let first = titles.first, titles.count == 1 { return first }
        return String(appLocalized: .policyTarget) + " · \(row.targets.count)"
    }

    @ViewBuilder private var details: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text(verbatim: app.title).font(.caption).textSelection(.enabled)
            Text(verbatim: key.fingerprint).font(.caption.monospaced()).textSelection(.enabled)
            if row.policy.limited { Text(.approvalRetained).foregroundStyle(.orange) }
            HStack {
                if byApp {
                    Button(.manageByKey) { runtime.navigation.showAuthorizations(key) }
                } else {
                    Button(.manageByApp) {
                        runtime.navigation.authorizationApp = app
                        runtime.navigation.authorizationTab = .application
                    }
                }
                if catalog.rule(app, .key(key, row.id.operation)) == nil {
                    Button(.manageException) {
                        var draft = PolicyDraft(catalog, app: app, name: row.appName, key: key)
                        draft.operation = row.id.operation
                        if case .matched(let value) = row.policy.policy { draft.decision = value }
                        draft.notices = row.policy.notices ?? .summary
                        runtime.navigation.editor = .rule(draft)
                    }
                }
            }
            ForEach(catalog.applicable(to: key, application: app, operation: row.id.operation).filter {
                if case .exact = $0.scope { return false }
                return true
            }, id: \.scope) { rule in
                PolicyRow(runtime: runtime, catalog: catalog, rule: rule, key: key)
            }
            ForEach(row.targets, id: \.self) { target in
                let exact = catalog.exact(app, key: key, target: target)
                let saved = catalog.rule(app, .exact(key, target))
                Divider()
                Text(verbatim: target.title).font(.callout.monospaced()).textSelection(.enabled)
                HStack {
                    Text(saved == nil ? String(appLocalized: .manageInherited) : String(appLocalized: .manageExact))
                    Text(exact.policy.title).fontWeight(.medium)
                    if exact.limited { Text(.approvalRetained).foregroundStyle(.orange) }
                    Spacer()
                    Button(.secretListEditButton) {
                        if let saved { runtime.navigation.editor = .rule(PolicyDraft(catalog, rule: saved)) }
                        else {
                            var draft = PolicyDraft(catalog, app: app, name: row.appName, key: key)
                            draft.range = .exact
                            draft.operation = target.operation
                            switch target {
                            case .login(let user, let host): draft.username = user; draft.host = host
                            case .signature(let namespace): draft.namespace = namespace
                            }
                            if case .matched(let value) = exact.policy { draft.decision = value }
                            draft.notices = exact.notices ?? .summary
                            runtime.navigation.editor = .rule(draft)
                        }
                    }
                }
            }
        }.padding(.vertical, 6)
    }
}

private struct PolicyRow: View {
    let runtime: Runtime
    let catalog: AuthorizationCatalog
    let rule: ApplicationRule
    let key: PolicyKey?

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if case .exact(let reference, let target) = rule.scope {
                let actual = catalog.exact(rule.application, key: reference, target: target)
                Text(String(appLocalized: .manageExact) + " · " + actual.policy.title).font(.headline)
            } else if key != nil {
                Text(rule.scope.key == nil ? String(appLocalized: .manageInherited) : String(appLocalized: .manageDirect))
                    .font(.caption).foregroundStyle(.secondary)
            }
            Text(verbatim: runtime.scopeTitle(rule.scope)).textSelection(.enabled)
            HStack {
                Text(rule.decision.title + (rule.decision == .deny ? "" : " · " + rule.notices.title))
                    .foregroundStyle(.secondary)
                Spacer()
                if key != nil, rule.scope.key == nil {
                    Button(.manageOriginal) { edit(rule) }
                } else {
                    Button(.secretListEditButton) { edit(rule) }
                }
            }
        }
    }

    private func edit(_ item: ApplicationRule) {
        runtime.navigation.editor = .rule(PolicyDraft(catalog, rule: item))
    }
}

struct PolicyDraft {
    let catalog: AuthorizationCatalog
    let app: SigningIdentity
    let name: String
    let url: URL?
    let fixed: PolicyScope?
    private(set) var activity: AuthorizationRule?
    var operation: PolicyOperation = .login
    var range: ApprovalRange = .key
    var key: PolicyKey?
    var username = ""
    var host = ""
    var namespace = "git"
    var decision = PolicyDecision.ask
    var notices = NoticeMode.summary

    init(_ catalog: AuthorizationCatalog, app: SigningIdentity, name: String, url: URL? = nil, key: PolicyKey? = nil) {
        self.catalog = catalog
        self.app = app
        self.name = name
        self.url = url
        self.key = key
        fixed = nil
    }

    init(_ catalog: AuthorizationCatalog, rule: ApplicationRule) {
        self.catalog = catalog
        app = rule.application
        name = rule.labels?.app ?? app.identifier
        url = nil
        fixed = rule.scope
        operation = rule.scope.operation
        decision = rule.decision
        notices = rule.notices
        key = rule.scope.key
    }

    init?(_ catalog: AuthorizationCatalog, activity: AuthorizationRule) {
        guard activity.canSave, let rule = activity.applicationRule,
              case .exact(let key, let target) = rule.scope, target.isValid else { return nil }
        self.init(catalog, app: rule.application, name: activity.app, key: key)
        self.activity = activity
        operation = target.operation
        range = .exact
        switch target {
        case .login(let user, let fingerprint):
            username = user
            host = fingerprint
        case .signature(let value): namespace = value
        }
        selectPolicy()
    }

    // Start from the current policy, never a decision recorded at signing time.
    mutating func selectPolicy() {
        if let scope, let saved = catalog.rule(app, scope) {
            decision = saved.decision
            notices = saved.notices
        } else if activity != nil, range == .exact, let key {
            let current = catalog.exact(app, key: key, target: exactTarget)
            if case .matched(let value) = current.policy { decision = value }
            else { decision = .ask }
            notices = current.notices ?? .summary
        } else {
            decision = .ask
            notices = .summary
        }
    }

    var exactTarget: PolicyTarget {
        operation == .login ? .login(user: username, hostFingerprint: host) : .signature(namespace: namespace)
    }

    var invalidTarget: Bool {
        if case .exact(_, let target) = fixed { return !target.isValid }
        return fixed == nil && range == .exact && !exactTarget.isValid
    }

    var scope: PolicyScope? {
        if let fixed { return fixed }
        switch range {
        case .all: return .all(operation)
        case .group(let id): return .group(id, operation)
        case .key: return key.map { .key($0, operation) }
        case .exact:
            guard let key, exactTarget.isValid else { return nil }
            return .exact(key, exactTarget)
        }
    }
}

struct ManagedRuleEditor: View {
    let runtime: Runtime
    @State var draft: PolicyDraft
    let dismiss: () -> Void
    @State private var saving = false
    @State private var failure: String?
    @State private var deleting = false
    private var existing: ApplicationRule? { draft.scope.flatMap { draft.catalog.rule(draft.app, $0) } }
    private var removeTitle: LocalizedStringResource { .policyRemove }
    private var rangeTitle: String {
        if case .group(let id) = draft.range { return runtime.groupTitle(id) }
        return draft.range.displayName
    }

    var body: some View {
        WorkspaceForm {
            if let activity = draft.activity, let key = draft.key {
                activitySummary(activity, key: key)
            } else {
                WorkspaceHeading(icon: "checkmark.shield", title: String(appLocalized: .policyEdit), subtitle: draft.name)
                ruleDetails
            }
            policyControls
            if let scope = draft.scope, draft.activity == nil || draft.range != .exact { impact(scope) }
            if draft.invalidTarget {
                Text(draft.operation == .login ? String(appLocalized: .manageLoginFormat) : String(appLocalized: .manageNamespaceFormat))
                    .foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
            if let failure { Text(failure).foregroundStyle(.red) }
        }
        .onAppear {
            if draft.key == nil { draft.key = runtime.managedKeys.first?.id }
            if draft.fixed == nil, existing != nil { draft.selectPolicy() }
        }
        .onChange(of: draft.scope) { _, _ in
            guard draft.fixed == nil else { return }
            draft.selectPolicy()
        }
        .safeAreaInset(edge: .bottom) { actions }
        .confirmationDialog(String(appLocalized: .manageConfirmDelete), isPresented: $deleting) {
            Button(removeTitle, role: .destructive) { save(true) }
        }
        .interactiveDismissDisabled(saving)
        .disabled(saving)
    }

    @ViewBuilder private func activitySummary(_ activity: AuthorizationRule, key: PolicyKey) -> some View {
        let effective = runtime.handler.catalog.exact(draft.app, key: key, target: draft.exactTarget)
        Section(.policyEdit) {
            RuleLabel(rule: activity)
            LabeledContent(String(appLocalized: .manageEffective), value: effective.policy.title)
            if !effective.sources.isEmpty {
                LabeledContent(String(appLocalized: .approvalMatched),
                               value: effective.sources.map { runtime.scopeTitle($0.scope) }.sorted().joined(separator: " · "))
            }
            if effective.limited { Text(.approvalRetained).foregroundStyle(.orange) }
            if let grant = runtime.handler.grants[activity.scope], grant.uses > 0 {
                HStack {
                    GrantUsage(grant: grant)
                    Spacer()
                    Button(.grantRevoke, role: .destructive) { runtime.handler.revoke(activity.scope) }
                }
            }
        }
    }

    private var ruleDetails: some View {
        Section(.policyScope) {
            LabeledContent(String(appLocalized: .policyApp), value: draft.app.title).textSelection(.enabled)
            if draft.fixed == nil {
                controls
            } else if let scope = draft.scope {
                LabeledContent(String(appLocalized: .manageOperation), value: draft.operation.title)
                Text(verbatim: runtime.scopeTitle(scope)).textSelection(.enabled)
            }
            if let existing {
                LabeledContent(String(appLocalized: .policyOriginal), value: existing.decision.title + " · " + existing.notices.title)
            }
        }
    }

    private var policyControls: some View {
        Section(.policyTitle) {
            Picker(.policyDuration, selection: $draft.decision) {
                ForEach(PolicyDecision.allCases, id: \.self) { value in Text(value.title).tag(value) }
            }
            if draft.activity != nil {
                DisclosureGroup {
                    rangePicker
                    noticesPicker
                } label: {
                    LabeledContent(String(appLocalized: .createSecretAdvancedLabel), value: rangeTitle)
                }
                if draft.range != .exact, existing != nil {
                    Text(.approvalOverride).foregroundStyle(.orange)
                }
            } else {
                noticesPicker
            }
            if draft.decision == .forever {
                Text(.policyForeverHelp).foregroundStyle(.secondary)
            }
            Text(.manageSaveHelp).foregroundStyle(.secondary)
        }
    }

    @ViewBuilder private var noticesPicker: some View {
        if draft.decision != .deny {
            Picker(.noticeSuccess, selection: $draft.notices) {
                ForEach(NoticeMode.allCases, id: \.self) { Text($0.title).tag($0) }
            }
        }
    }

    private var actions: some View {
        HStack {
            if existing != nil { Button(removeTitle, role: .destructive) { deleting = true } }
            Spacer()
            Button(.editCancelButton) { dismiss() }.keyboardShortcut(.cancelAction)
            Button(.verifySave) { save(false) }.buttonStyle(.borderedProminent).disabled(draft.scope == nil || draft.invalidTarget)
        }.padding().background(.bar)
    }

    private var rangePicker: some View {
        Picker(.approvalRange, selection: $draft.range) {
            Text(.approvalExact).tag(ApprovalRange.exact)
            Text(.approvalKey).tag(ApprovalRange.key)
            ForEach(draft.catalog.groups.filter { group in
                group.fork == nil && (draft.activity == nil || draft.key.map(group.members.contains) == true)
            }) { group in
                Text(runtime.groupTitle(group.id)).tag(ApprovalRange.group(group.id))
            }
            Text(.approvalAll).tag(ApprovalRange.all)
        }
    }

    @ViewBuilder private var controls: some View {
        Picker(.manageOperation, selection: $draft.operation) {
            Text(.approvalLogin).tag(PolicyOperation.login)
            Text(.approvalSignature).tag(PolicyOperation.signature)
        }
        rangePicker
        if draft.range == .key || draft.range == .exact {
            if runtime.managedKeys.isEmpty { Text(.manageEmpty) }
            else {
                Picker(.manageKey, selection: $draft.key) {
                    ForEach(runtime.managedKeys) { item in Text(item.label).tag(Optional(item.id)) }
                }
            }
        }
        if draft.range == .exact {
            if draft.operation == .login {
                TextField(String(appLocalized: .manageUser), text: $draft.username)
                TextField(String(appLocalized: .manageHost), text: $draft.host, prompt: Text("SHA256:…"))
            } else { TextField(String(appLocalized: .manageNamespace), text: $draft.namespace) }
        }
    }

    private func impact(_ scope: PolicyScope) -> some View {
        Section(.manageImpact) {
            if case .all = scope { Text(.approvalAllHelp) }
            if case .group(let id, _) = scope {
                Text(.approvalGroupHelp)
                Text(verbatim: id.uuidString).textSelection(.enabled)
            }
            if let key = scope.key {
                Text(verbatim: key.fingerprint).font(.caption.monospaced()).textSelection(.enabled)
            }
            if case .group(let id, _) = scope, let group = draft.catalog.groups.first(where: { $0.id == id }) {
                let other = group.members.subtracting(runtime.managedKeys.map(\.id))
                MemberNames(runtime: runtime, keys: other)
            }
            ForEach(runtime.managedKeys.filter { draft.catalog.applies(scope, to: $0.id) }) { item in
                Text(verbatim: item.label)
                if item.id.isHardware { HardwareRequirementLabel(secret: item.secret) }
            }
        }
    }

    private func save(_ remove: Bool) {
        guard let scope = draft.scope else { return }
        let rule = ApplicationRule(application: draft.app, name: draft.name, scope: scope,
            keyName: runtime.managedKeys.first(where: { $0.id == scope.key })?.secret.name ?? scope.key?.storageKey ?? "",
            decision: draft.decision, notices: draft.notices)
        saving = true
        Task {
            let access = draft.url?.startAccessingSecurityScopedResource() == true
            defer {
                if access { draft.url?.stopAccessingSecurityScopedResource() }
                saving = false
            }
            do {
                try await runtime.handler.editRule(rule, in: draft.catalog, remove: remove, selectedApp: draft.url)
                if runtime.navigation.authorizationTab == .application { runtime.navigation.authorizationApp = draft.app }
                dismiss()
            } catch { failure = error.localizedDescription }
        }
    }
}
