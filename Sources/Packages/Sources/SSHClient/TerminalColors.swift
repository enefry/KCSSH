import SwiftUI
import GhosttyTerminal
import GhosttyTheme

@MainActor @Observable
final class TerminalColors {
    static let shared = TerminalColors(defaults: .standard, controller: .shared)
    static let presets: [GhosttyThemeDefinition] = [
        .tokyoNight_Storm, .dracula, .catppuccin_Mocha, .nord, .gruvbox_Dark,
        .atom_One_Dark, .monokai_Pro, .iTerm2_Solarized_Dark, .afterglow,
        .gitHub_Light_Default, .catppuccin_Latte, .tokyoNight_Day, .rose_Pine_Dawn,
        .atom_One_Light, .iTerm2_Solarized_Light, .alabaster,
    ]

    private static let key = "KCSSH.terminalColorScheme"
    private let defaults: UserDefaults
    let controller: TerminalController
    private(set) var selection: GhosttyThemeDefinition?

    init(defaults: UserDefaults, controller: TerminalController) {
        self.defaults = defaults
        self.controller = controller
        let name = defaults.string(forKey: Self.key)
        let saved = Self.presets.first { $0.name == name }
        if apply(saved) { selection = saved }
    }

    // All tabs share the controller. Updating it keeps their surfaces and scrollback intact.
    private func apply(_ preset: GhosttyThemeDefinition?) -> Bool {
        let theme = preset?.toTerminalTheme() ?? .default
        return controller.theme == theme || controller.setTheme(theme)
    }

    func select(_ preset: GhosttyThemeDefinition?) {
        guard selection != preset, apply(preset) else { return }
        selection = preset
        defaults.set(preset?.name, forKey: Self.key)
    }
}

struct TerminalColorButton: View {
    @State private var showingColors = false

    var body: some View {
        Button { showingColors = true } label: {
            Label(tr("Terminal colors"), systemImage: "paintpalette")
        }
        .help(tr("Terminal colors"))
        .popover(isPresented: $showingColors) {
            TerminalColorPicker(colors: .shared)
                #if os(macOS)
                .frame(width: 390)
                #else
                .frame(idealWidth: 390, idealHeight: 590)
                #endif
        }
    }
}

struct TerminalColorPicker: View {
    let colors: TerminalColors
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var appearance
    @Environment(\.dynamicTypeSize) private var typeSize
    @State private var darkFilter: Bool?
    #if os(iOS)
    @State private var detent: PresentationDetent = .large
    #endif

    private var dark: Bool { darkFilter ?? colors.selection?.isDark ?? (appearance == .dark) }

    var body: some View {
        #if os(macOS)
        VStack(spacing: 16) {
            controls
            previews
        }
        .padding(18)
        #else
        NavigationStack {
            ScrollView {
                VStack(spacing: 18) {
                    controls
                    previews
                }
                .padding(.horizontal, 20)
                .padding(.top, 8)
                .padding(.bottom, 20)
            }
            .navigationTitle(tr("Terminal colors"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button(tr("Done"), systemImage: "checkmark") { dismiss() }
                }
            }
        }
        .presentationDetents([.medium, .large], selection: $detent)
        #endif
    }

    private var controls: some View {
        ViewThatFits(in: .horizontal) {
            HStack {
                automatic.fixedSize()
                Spacer(minLength: 12)
                filter
            }
            VStack(alignment: .leading, spacing: 12) {
                automatic
                filter
            }
        }
    }

    private var automatic: some View {
        let selected = colors.selection == nil
        return Button {
            colors.select(nil)
            darkFilter = nil
        } label: {
            Label(tr("Follow system appearance"), systemImage: selected ? "checkmark.circle.fill" : "circle.lefthalf.filled")
                .foregroundStyle(selected ? Color.accentColor : .primary)
                #if os(iOS)
                .frame(minHeight: 44)
                #endif
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private var filter: some View {
        Picker(tr("Terminal colors"), selection: Binding(get: { dark }, set: { darkFilter = $0 })) {
            Label(tr("Light themes"), systemImage: "sun.max.fill").tag(false)
            Label(tr("Dark themes"), systemImage: "moon.fill").tag(true)
        }
        .labelsHidden()
        .labelStyle(.iconOnly)
        .pickerStyle(.segmented)
        .frame(width: 100)
    }

    private var previews: some View {
        #if os(macOS)
        let count = 3
        #else
        let count = typeSize.isAccessibilitySize ? 1 : 2
        #endif
        let columns = Array(repeating: GridItem(.flexible(), spacing: 14, alignment: .top), count: count)
        return LazyVGrid(columns: columns, spacing: 16) {
            ForEach(TerminalColors.presets.filter { $0.isDark == dark }) { preset in
                let selected = colors.selection == preset
                Button {
                    colors.select(preset)
                } label: {
                    VStack(spacing: 7) {
                        TerminalSample(preset: preset, selected: selected)
                        Text(verbatim: preset.name.replacingOccurrences(of: "iTerm2 ", with: ""))
                            .font(.subheadline)
                            .multilineTextAlignment(.center)
                            .foregroundStyle(selected ? Color.accentColor : .primary)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel(Text(verbatim: preset.name))
                .accessibilityAddTraits(selected ? .isSelected : [])
            }
        }
    }
}

private struct TerminalSample: View {
    let preset: GhosttyThemeDefinition
    let selected: Bool

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 10, style: .continuous)
        VStack(alignment: .leading, spacing: 2) {
            HStack(spacing: 0) {
                Text(verbatim: "~/dev ").foregroundStyle(ansi(4))
                Text(verbatim: "❯ ").foregroundStyle(ansi(2))
                Text(verbatim: "ls")
            }
            HStack(spacing: 0) {
                Text(verbatim: "src  ").foregroundStyle(ansi(6))
                Text(verbatim: "app.js").foregroundStyle(ansi(5))
            }
            HStack(spacing: 4) {
                Text(verbatim: "❯").foregroundStyle(ansi(2))
                Rectangle().fill(color(preset.cursorColor ?? preset.foreground))
                    .frame(width: 6, height: 12)
            }
        }
        #if os(macOS)
        .font(.system(size: 12, weight: .medium, design: .monospaced))
        #else
        .font(.system(size: 14, weight: .medium, design: .monospaced))
        #endif
        .lineLimit(1)
        .minimumScaleFactor(0.75)
        .foregroundStyle(color(preset.foreground))
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(color(preset.background), in: shape)
        .overlay(shape.strokeBorder(.primary.opacity(0.12)))
        .overlay {
            if selected {
                shape.inset(by: -3).stroke(Color.accentColor, lineWidth: 2)
            }
        }
        .accessibilityHidden(true)
    }

    private func ansi(_ index: Int) -> Color {
        color(preset.palette[index] ?? preset.foreground)
    }

    private func color(_ hex: String) -> Color {
        guard let rgb = UInt32(hex, radix: 16) else { return .secondary }
        return Color(.sRGB, red: Double(rgb >> 16) / 255,
                     green: Double((rgb >> 8) & 255) / 255, blue: Double(rgb & 255) / 255)
    }
}
