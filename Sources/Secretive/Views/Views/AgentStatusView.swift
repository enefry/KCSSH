import SwiftUI
import SecretKit
import Common
import SettingsKit

struct AgentStatusView: View {
    let runtime: Runtime
    @Environment(\.settingsStore) private var settingsStore

    var body: some View {
        @Bindable var settingsStore = settingsStore
        Section("KCSSH Agent") {
            DisclosureGroup(runtime.startupError ?? String(appLocalized: .agentRunning)) {
                if let date = NSRunningApplication.current.launchDate {
                    LabeledContent(String(appLocalized: .agentDetailsRunningSinceTitle), value: date.formatted())
                }
                ConfigurationItemView(title: .agentDetailsSocketPathTitle, value: URL.socketPath,
                                      action: .copy(URL.socketPath))
                ConfigurationItemView(title: .agentDetailsLocationTitle, value: Bundle.main.bundlePath,
                                      action: .revealInFinder(Bundle.main.bundlePath))
            }
            #if !DEBUG
            if !ApplicationDirectoryController().isInApplicationsDirectory {
                Text(.appNotInApplicationsNoticeDetailDescription).foregroundStyle(.orange)
            }
            #endif
            ServerLinkButton(runtime: runtime)
            Toggle(.agentMatchedKeysOnly, isOn: $settingsStore.offerOnlyMatchedKeys)
            Text(.agentMatchedKeysOnlyHelp)
                .font(.callout).foregroundStyle(.secondary)
            HStack {
                Button(.agentLogin) { Task { await KCSSHLifecycle.manageLoginItem() } }
                Spacer()
                Button(.aboutMenuBarTitle) { runtime.navigation.page = .about }
            }
        }
    }
}
