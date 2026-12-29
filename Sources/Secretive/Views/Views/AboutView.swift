import SwiftUI

struct AboutView: View {
    var body: some View {
        AboutViewContent()
            .containerBackground(
                .thinMaterial, for: .window
            )
    }
}

struct AboutViewContent: View {

    @Environment(\.openURL) var openURL
    var body: some View {
        VStack(spacing: 10) {
            HStack {
                Image(nsImage: NSApplication.shared.applicationIconImage).resizable().frame(width: 110, height: 110)
                VStack(alignment: .leading) {
                    Text(verbatim: "KCSSH")
                        .font(.system(.largeTitle, weight: .bold))
                    Text("**\(Bundle.main.versionNumber)** (\(Bundle.main.buildNumber))")
                        .fixedSize(horizontal: true, vertical: false)
                    HStack {
                        if let repository = Bundle.main.repositoryURL {
                            Button(.aboutViewOnGithubButton) { openURL(repository) }.normalButton()
                        }
                        if let log = Bundle.main.buildLog {
                            Button(.aboutBuildLogButton) { openURL(log) }.normalButton()
                        }
                    }
                }
            }
            Text(.aboutThanks(contributorsLink: "https://github.com/maxgoedjen/secretive/graphs/contributors", sponsorsLink: "https://github.com/sponsors/maxgoedjen"))
                .font(.headline)
            Text(.aboutOpenSourceNotice)
                .font(.subheadline)
        }
        .padding(EdgeInsets(top: 10, leading: 30, bottom: 30, trailing: 30))
    }

}

extension Bundle {

    var repositoryURL: URL? {
        guard let slug = infoDictionary?["GitHubRepository"] as? String,
              slug.range(of: #"^[A-Za-z0-9-]+/[A-Za-z0-9_.-]+$"#, options: .regularExpression) != nil
        else { return nil }
        return URL(string: "https://github.com/\(slug)")
    }

    var buildLog: URL? {
        guard let raw = infoDictionary?["GitHubBuildLog"] as? String,
              let url = URL(string: raw), url.scheme == "https", url.host == "github.com" else { return nil }
        return url
    }

    var versionNumber: String {
        infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.0.0"
    }

    var buildNumber: String {
        infoDictionary?["CFBundleVersion"] as? String ?? "0.0"
    }

}

#Preview {
    AboutView()
        .frame(width: 500, height: 250)
}
