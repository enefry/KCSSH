import SwiftUI

struct ServerRow: Identifiable, Equatable {
    enum Item: Equatable {
        case folder(ServerFolder?)
        case server(Server, ItemIcon?)
    }
    let id: String
    let item: Item
    let depth: Int
    var server: Server? {
        if case .server(let value, _) = item { return value }
        return nil
    }

    static func visible(_ layout: ServerLayout, _ servers: [Server], _ collapsed: Set<String>) -> [ServerRow] {
        var rows = [ServerRow]()
        let groups = Dictionary(grouping: layout.folders, by: \.parent)
        let ordered = layout.ordered(servers)
        let members = Dictionary(grouping: ordered) { layout.placement($0.id).folder }
        func append(_ folder: ServerFolder?, depth: Int) {
            let id = folder?.id.uuidString ?? "ungrouped"
            if folder != nil || !layout.folders.isEmpty {
                rows.append(ServerRow(id: id, item: .folder(folder), depth: depth))
                guard !collapsed.contains(id) else { return }
            }
            let level = layout.folders.isEmpty ? 0 : depth + 1
            for server in members[folder?.id] ?? [] {
                let icon = layout.placement(server.id).icon
                rows.append(ServerRow(id: server.id.uuidString, item: .server(server, icon), depth: level))
            }
            if let folder {
                for child in groups[folder.id] ?? [] { append(child, depth: level) }
            }
        }
        for folder in groups[nil] ?? [] { append(folder, depth: 0) }
        if members[nil] != nil || !layout.folders.isEmpty { append(nil, depth: 0) }
        return rows
    }
}

struct ServerLabel: View {
    let server: Server
    let icon: ItemIcon?
    var body: some View {
        let auth = server.authentication == .key ? "key" : "lock"
        HStack(spacing: 8) {
            CatalogIcon(icon: icon, fallback: auth)
            VStack(alignment: .leading, spacing: 3) {
                Text(verbatim: server.title).font(.headline)
                HStack(spacing: 3) {
                    if icon != nil { Image(systemName: auth) }
                    if server.tailscaleOnly { Image(systemName: "network").help(tr(server.tailMode.rawValue)) }
                    Text(verbatim: server.address).truncationMode(.middle)
                }.font(.caption).foregroundStyle(.secondary)
            }.lineLimit(1)
        }.padding(.vertical, 5)
    }
}

struct FolderLabel: View {
    let folder: ServerFolder?
    let collapsed: Bool
    var body: some View {
        HStack(spacing: 5) {
            Image(systemName: collapsed ? "chevron.right" : "chevron.down")
                .font(.caption).foregroundStyle(.secondary).frame(width: 10)
            CatalogIcon(icon: folder?.icon, fallback: "folder")
            Text(verbatim: folder?.name ?? tr("Ungrouped")).font(.headline).lineLimit(1)
        }.padding(.vertical, 5)
    }
}

#if os(macOS)
// Restrict marquee tracking to the whitespace. AppKit retains the original
// mouse-down view while the cursor crosses folders, menus and other rows.
private struct MarqueeArea: NSViewRepresentable {
    let change: (CGPoint, CGPoint, Bool) -> Void
    let finish: () -> Void
    let click: () -> Void

    func makeNSView(context: Context) -> TrackingView { TrackingView() }
    func updateNSView(_ view: TrackingView, context: Context) { view.area = self }

    final class TrackingView: NSView {
        var area: MarqueeArea?
        private var start: CGPoint?
        private var dragging = false
        override var isFlipped: Bool { true }
        override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
        override func mouseDown(with event: NSEvent) {
            start = convert(event.locationInWindow, from: nil)
            dragging = false
        }
        override func mouseDragged(with event: NSEvent) {
            guard let start else { return }
            autoscroll(with: event)
            let point = convert(event.locationInWindow, from: nil)
            guard dragging || hypot(point.x - start.x, point.y - start.y) >= 4 else { return }
            dragging = true
            area?.change(start, point, event.modifierFlags.contains(.command))
        }
        override func mouseUp(with event: NSEvent) {
            guard start != nil else { return }
            start = nil
            if dragging { area?.finish() }
            else { area?.click() }
            dragging = false
        }
    }
}

struct DesktopServerList<Actions: View>: View {
    let rows: [ServerRow]
    let collapsed: Set<String>
    @Binding var selection: Set<UUID>
    let connect: (Server) -> Void
    let toggle: (String) -> Void
    let move: (UUID, ServerRow) -> Void
    @ViewBuilder let actions: (ServerRow) -> Actions
    @State private var frames = [String: CGRect]()
    @State private var rectangle: CGRect?
    @State private var initial = Set<UUID>()
    @State private var anchor: UUID?

    private func click(_ server: Server) {
        let flags = NSEvent.modifierFlags
        if flags.contains(.shift), let anchor,
           let start = rows.firstIndex(where: { $0.server?.id == anchor }),
           let end = rows.firstIndex(where: { $0.server?.id == server.id }) {
            selection.formUnion(rows[min(start,end)...max(start,end)].compactMap { $0.server?.id })
        } else if flags.contains(.command) || flags.contains(.shift) || !selection.isEmpty {
            if !selection.insert(server.id).inserted { selection.remove(server.id) }
            anchor = server.id
        } else {
            connect(server)
        }
    }

    private func whitespace(_ click: @escaping () -> Void) -> some View {
        GeometryReader { geometry in
            let origin = geometry.frame(in: .named("sshRows")).origin
            MarqueeArea { start, end, extending in
                if rectangle == nil { initial = extending ? selection : [] }
                let rect = CGRect(x: origin.x + min(start.x, end.x), y: origin.y + min(start.y, end.y),
                                  width: max(1, abs(end.x - start.x)), height: max(1, abs(end.y - start.y)))
                rectangle = rect
                selection = initial.union(rows.compactMap { row in
                    guard frames[row.id]?.intersects(rect) == true else { return nil }
                    return row.server?.id
                })
            } finish: { rectangle = nil } click: { click() }
        }
    }

    @ViewBuilder private func rowContent(_ row: ServerRow) -> some View {
        switch row.item {
        case .server(let server, let icon):
            ServerLabel(server: server, icon: icon)
                .layoutPriority(1)
                .contentShape(Rectangle()).onTapGesture { click(server) }
                .draggable(server.id.uuidString)
            whitespace { click(server) }.frame(minWidth: 18)
        case .folder(let folder):
            let label = FolderLabel(folder: folder, collapsed: collapsed.contains(row.id))
                .layoutPriority(1)
                .contentShape(Rectangle()).onTapGesture { toggle(row.id) }
            if let folder { label.draggable(folder.id.uuidString) }
            else { label }
            whitespace { toggle(row.id) }.frame(minWidth: 12)
        }
    }

    var body: some View {
        GeometryReader { geometry in
            let used = rows.reduce(CGFloat.zero) { $0 + ($1.server == nil ? 33 : 51) }
            ScrollView {
                VStack(spacing: 1) {
                    ForEach(rows) { row in
                        HStack(spacing: 0) {
                            rowContent(row)
                            Menu { actions(row) } label: { Image(systemName: "ellipsis.circle") }
                                .menuStyle(.borderlessButton).fixedSize()
                        }
                        .padding(.leading, CGFloat(min(row.depth, 6)) * 11 + 6)
                        .padding(.trailing, 5)
                        .frame(height: row.server == nil ? 32 : 50)
                        .background(row.server.map { selection.contains($0.id) } == true
                                    ? Color.accentColor.opacity(0.22) : .clear, in: RoundedRectangle(cornerRadius: 7))
                        .contextMenu { actions(row) }
                        .onGeometryChange(for: CGRect.self) { $0.frame(in: .named("sshRows")) }
                            action: { frames[row.id] = $0 }
                        .dropDestination(for: String.self) { items, _ in
                            guard let first = items.first, let id = UUID(uuidString: first) else { return false }
                            move(id, row)
                            return true
                        }
                    }
                    whitespace { selection.removeAll() }.frame(height: max(22, geometry.size.height - used))
                }
                .padding(.horizontal, 5)
                .frame(minHeight: geometry.size.height, alignment: .top)
                .coordinateSpace(name: "sshRows")
                .overlay(alignment: .topLeading) {
                    if let rectangle {
                        Rectangle().fill(Color.accentColor.opacity(0.12))
                            .border(Color.accentColor)
                            .frame(width: rectangle.width, height: rectangle.height)
                            .offset(x: rectangle.minX, y: rectangle.minY).allowsHitTesting(false)
                    }
                }
            }
        }
    }
}
#else
import UIKit

// The native table owns touch arbitration, scrolling and the two-finger pan.
// SwiftUI menu buttons are hidden during selection so taps only toggle rows.
struct TouchServerList<Actions: View>: UIViewRepresentable {
    let rows: [ServerRow]
    let revision: Int
    let collapsed: Set<String>
    @Binding var selection: Set<UUID>
    @Binding var selecting: Bool
    let connect: (Server) -> Void
    let toggle: (String) -> Void
    @ViewBuilder let actions: (ServerRow) -> Actions

    func makeCoordinator() -> Coordinator { Coordinator(self) }
    func makeUIView(context: Context) -> UITableView {
        let view = UITableView(frame: .zero, style: .plain)
        view.allowsMultipleSelectionDuringEditing = true
        view.dataSource = context.coordinator
        view.delegate = context.coordinator
        view.backgroundColor = .clear
        view.separatorStyle = .none
        view.rowHeight = UITableView.automaticDimension
        view.estimatedRowHeight = 60
        return view
    }
    func updateUIView(_ table: UITableView, context: Context) {
        let coordinator = context.coordinator
        if coordinator.panning {
            coordinator.deferred = self
            return
        }
        let reload = coordinator.parent.revision != revision || coordinator.parent.rows != rows || coordinator.parent.collapsed != collapsed
            || coordinator.wasEditing != selecting
        coordinator.parent = self
        coordinator.wasEditing = selecting
        if table.isEditing != selecting { table.setEditing(selecting, animated: true) }
        if reload {
            table.reloadData()
            for (index, row) in rows.enumerated() where row.server.map({ selection.contains($0.id) }) == true {
                table.selectRow(at: IndexPath(row: index, section: 0), animated: false, scrollPosition: .none)
            }
        }
    }
    final class Coordinator: NSObject, UITableViewDataSource, UITableViewDelegate {
        var parent: TouchServerList
        var deferred: TouchServerList?
        var panning = false
        var wasEditing = false
        init(_ parent: TouchServerList) { self.parent = parent }
        func tableView(_ table: UITableView, numberOfRowsInSection section: Int) -> Int { parent.rows.count }
        func tableView(_ table: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
            let cell = table.dequeueReusableCell(withIdentifier: "row") ?? UITableViewCell(style: .default, reuseIdentifier: "row")
            let row = parent.rows[indexPath.row]
            let source = parent
            cell.backgroundColor = .clear
            cell.contentConfiguration = UIHostingConfiguration {
                HStack {
                    switch row.item {
                    case .folder(let folder):
                        FolderLabel(folder: folder, collapsed: source.collapsed.contains(row.id))
                    case .server(let server, let icon):
                        ServerLabel(server: server, icon: icon)
                    }
                    Spacer()
                    if !source.selecting {
                        Menu { source.actions(row) } label: { Image(systemName: "ellipsis.circle").padding(6) }
                    }
                }.padding(.leading, CGFloat(min(row.depth, 5)) * 10)
            }.margins(.vertical, 5)
            return cell
        }
        func tableView(_ table: UITableView, canEditRowAt indexPath: IndexPath) -> Bool {
            parent.rows[indexPath.row].server != nil
        }
        func tableView(_ table: UITableView, editingStyleForRowAt indexPath: IndexPath) -> UITableViewCell.EditingStyle {
            .none
        }
        func tableView(_ table: UITableView, shouldBeginMultipleSelectionInteractionAt indexPath: IndexPath) -> Bool {
            parent.rows[indexPath.row].server != nil
        }
        func tableView(_ table: UITableView, didBeginMultipleSelectionInteractionAt indexPath: IndexPath) {
            panning = true
            table.setEditing(true, animated: true)
            parent.selecting = true
            if let server = parent.rows[indexPath.row].server { parent.selection.insert(server.id) }
        }
        func tableViewDidEndMultipleSelectionInteraction(_ table: UITableView) {
            panning = false
            if let deferred { parent = deferred }
            deferred = nil
            wasEditing = parent.selecting
            table.reloadData()
            for (index, row) in parent.rows.enumerated() where row.server.map({ parent.selection.contains($0.id) }) == true {
                table.selectRow(at: IndexPath(row: index, section: 0), animated: false, scrollPosition: .none)
            }
        }
        func tableView(_ table: UITableView, willSelectRowAt path: IndexPath) -> IndexPath? {
            if panning && parent.rows[path.row].server == nil { return nil }
            return path
        }
        func tableView(_ table: UITableView, didSelectRowAt path: IndexPath) {
            let row = parent.rows[path.row]
            if let server = row.server, table.isEditing || panning || parent.selecting {
                parent.selection.insert(server.id)
                return
            }
            table.deselectRow(at: path, animated: false)
            if let server = row.server { parent.connect(server) }
            else { parent.toggle(row.id) }
        }
        func tableView(_ table: UITableView, didDeselectRowAt path: IndexPath) {
            if let server = parent.rows[path.row].server { parent.selection.remove(server.id) }
        }
    }
}
#endif
