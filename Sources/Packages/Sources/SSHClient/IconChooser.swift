#if os(macOS)
import SwiftUI

struct IconPickerButton: View {
    @Binding var icon: ItemIcon?
    let fallback: String
    var commandIcons = false
    @State private var showingIcons = false

    var body: some View {
        Button { showingIcons = true } label: {
            HStack(spacing: 4) {
                CatalogIcon(icon: icon, fallback: fallback)
                Image(systemName: "chevron.down").font(.caption2).foregroundStyle(.secondary)
            }
        }
        .help(tr("Choose icon"))
        .accessibilityLabel(tr("Choose icon"))
        .popover(isPresented: $showingIcons) {
            IconChooser(icon: $icon, fallback: fallback, commandIcons: commandIcons)
                .controlSize(.regular).frame(width: 360).padding(16)
        }
    }
}

struct IconChooser: View {
    @Binding var icon: ItemIcon?
    let fallback: String
    var commandIcons = false
    @State private var search = ""
    @State private var catalog: SymbolCatalog?
    @FocusState private var searching: Bool

    static let actions = [
        (symbol: "arrow.clockwise.circle", title: "Restart"),
        (symbol: "arrow.down.circle", title: "System update"),
        (symbol: "trash", title: "Clear cache"),
        (symbol: "arrow.triangle.2.circlepath", title: "Rolling restart"),
        (symbol: "n.square.fill", title: "Restart Nginx"),
        (symbol: "shippingbox.fill", title: "Restart Docker")
    ]
    private let shortcuts = ["server.rack", "desktopcomputer", "laptopcomputer", "externaldrive", "cloud",
        "globe", "house", "network", "lock.shield", "key", "folder", "archivebox", "star",
        "bolt", "terminal", "chevron.left.forwardslash.chevron.right", "cpu", "memorychip",
        "wrench.and.screwdriver", "chart.bar", "arrow.clockwise", "square.stack.3d.up", "shippingbox", "leaf"]

    private func canonical(_ name: String) -> String {
        catalog?.canonical(name) ?? name
    }

    private func symbolButton(_ symbol: String, title: String? = nil) -> some View {
        let selected = (icon?.emoji ?? "").isEmpty && canonical(icon?.symbol ?? fallback) == canonical(symbol)
        return Button {
            icon = ItemIcon(symbol: symbol, tint: icon?.tint ?? "blue")
        } label: {
            HStack(spacing: 4) {
                Image(systemName: symbol).frame(width: 25).foregroundStyle(selected ? Color.accentColor : .primary)
                if let title { Text(title).multilineTextAlignment(.leading) }
            }
            .frame(maxWidth: .infinity, minHeight: 26, alignment: title == nil ? .center : .leading)
            .background(selected ? Color.accentColor.opacity(0.2) : .clear, in: RoundedRectangle(cornerRadius: 5))
            .contentShape(Rectangle())
        }.buttonStyle(.plain).help(title ?? symbol)
            .accessibilityLabel(title ?? symbol)
            .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private var searchField: some View {
        HStack {
            Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
            TextField(tr("Search SF Symbols"), text: $search)
                .textFieldStyle(.plain)
                .autocorrectionDisabled()
                .focused($searching)
            if !search.isEmpty {
                Button { search = ""; searching = true } label: {
                    Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary)
                }.buttonStyle(.plain).accessibilityLabel(tr("Clear search"))
            }
        }
        .padding(7)
        .background(.quaternary, in: RoundedRectangle(cornerRadius: 8))
    }

    private var browser: some View {
        let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
        let results = catalog?.matches(query) ?? []
        let actions = Self.actions.filter {
            query.isEmpty || tr($0.title).localizedCaseInsensitiveContains(query)
                || $0.title.localizedCaseInsensitiveContains(query)
        }
        let columns = [GridItem(.adaptive(minimum: 30), spacing: 5)]
        return ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                if commandIcons && !actions.isEmpty {
                    LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 4) {
                        ForEach(actions, id: \.symbol) { action in
                            symbolButton(action.symbol, title: tr(action.title))
                        }
                    }
                    Divider()
                }
                if query.isEmpty {
                    LazyVGrid(columns: columns, spacing: 5) {
                        ForEach(shortcuts, id: \.self) { name in symbolButton(name) }
                    }
                    Divider()
                }
                if catalog == nil {
                    ProgressView().controlSize(.small).frame(maxWidth: .infinity)
                } else if !results.isEmpty {
                    HStack {
                        Text(verbatim: "SF Symbols")
                        Spacer()
                        Text(results.count, format: .number)
                    }.font(.subheadline.weight(.medium)).foregroundStyle(.secondary)
                    LazyVGrid(columns: columns, spacing: 5) {
                        ForEach(results, id: \.self) { name in symbolButton(name) }
                    }
                } else if !commandIcons || actions.isEmpty {
                    Text(tr("No matching symbols")).foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity).padding(.top, 30)
                }
            }.padding(.trailing, 10)
        }
        .id(query)
        .frame(height: 298)
    }

    private var appearance: some View {
        VStack(spacing: 10) {
            HStack {
                CatalogIcon(icon: icon, fallback: fallback)
                TextField("Emoji", text: Binding(get: { icon?.emoji ?? "" }, set: { text in
                    var value = icon ?? ItemIcon(symbol: fallback)
                    value.emoji = text.isEmpty ? nil : String(text.prefix(1))
                    icon = value
                })).frame(width: 76)
                Spacer()
                Button(tr("Reset icon")) { icon = nil }
            }
            HStack {
                ForEach(CatalogIcon.colors.keys.sorted(), id: \.self) { key in
                    Button {
                        icon = ItemIcon(symbol: icon?.symbol ?? fallback, tint: key, emoji: icon?.emoji)
                    } label: {
                        Circle().fill(CatalogIcon.colors[key] ?? .blue).frame(width: 18, height: 18)
                            .overlay { if icon?.tint == key { Image(systemName: "checkmark").foregroundStyle(.white) } }
                    }.buttonStyle(.plain).accessibilityLabel(key)
                }
                Spacer()
            }
        }
    }

    var body: some View {
        VStack(spacing: 10) {
            searchField
            browser
            Divider()
            appearance
        }
        .onAppear { searching = true }
        .task {
            catalog = await Task.detached(priority: .userInitiated) { SymbolCatalog.shared }.value
        }
    }
}
#endif
