import SwiftUI
import VaultCore

struct EntriesView: View {
    @EnvironmentObject private var model: VaultModel
    @State private var selection: Entry.ID?
    @State private var search = ""
    @State private var draft: Entry?
    @State private var showsActivity = false

    private var entries: [Entry] {
        search.isEmpty ? model.contents.entries : model.contents.entries.filter {
            ([$0.name, $0.notes] + $0.hosts + $0.fields.map(\.name)).contains { $0.localizedCaseInsensitiveContains(search) }
        }
    }

    var body: some View {
        NavigationSplitView {
            List(entries, selection: $selection) { entry in
                Label(entry.name, systemImage: entry.permission.symbol)
            }
            .searchable(text: $search, placement: .sidebar)
            .navigationSplitViewColumnWidth(min: 180, ideal: 220)
        } detail: {
            if let entry = model.contents.entries.first(where: { $0.id == selection }) {
                EntryDetail(entry: entry, edit: { draft = entry }).id(entry)
            } else if model.contents.entries.isEmpty {
                ContentUnavailableView {
                    Label("No keys yet", systemImage: "key")
                } description: {
                    Text("Add an API key or login, then choose how agents can use it.")
                } actions: {
                    Button("Add Entry") { draft = newEntry() }.buttonStyle(.borderedProminent)
                }
            } else {
                ContentUnavailableView("Select an entry", systemImage: "key")
            }
        }
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                Button("Add Entry", systemImage: "plus") { draft = newEntry() }.keyboardShortcut("n").help("Add an entry")
                Button("Activity", systemImage: "clock") { showsActivity = true }.help("What agents asked for")
                SettingsLink { Label("Settings", systemImage: "gearshape") }.help("Settings")
                Button("Lock Vault", systemImage: "lock") { model.lock() }.help("Lock the vault")
            }
        }
        .sheet(item: $draft) { draft in
            EntryEditor(entry: draft) { selection = $0.id }
        }
        .sheet(isPresented: $showsActivity) { ActivityView() }
    }

    private func newEntry() -> Entry { Entry(name: "", fields: [Field(name: "API_KEY", value: "")]) }
}

extension Permission {
    var symbol: String {
        switch self {
        case .ask: "hand.raised"
        case .always: "checkmark.circle"
        case .never: "nosign"
        }
    }
    var title: String {
        switch self {
        case .ask: "Ask each time"
        case .always: "Always allow"
        case .never: "Never"
        }
    }
}

struct EntryDetail: View {
    @EnvironmentObject private var model: VaultModel
    let entry: Entry
    let edit: () -> Void
    @State private var isRevealed = false
    @State private var copied: Field.ID?
    @State private var asksToDelete = false

    var body: some View {
        Form {
            Section {
                ForEach(entry.fields) { field in
                    LabeledContent {
                        HStack {
                            Text(isRevealed || !field.isSecret ? field.value : "••••••••")
                                .font(.body.monospaced()).textSelection(.enabled).lineLimit(isRevealed ? nil : 1)
                                .accessibilityLabel(isRevealed || !field.isSecret ? field.value : "Hidden value")
                            Button(copied == field.id ? "Copied" : "Copy", systemImage: copied == field.id ? "checkmark" : "doc.on.doc") { copy(field) }
                                .labelStyle(.iconOnly).buttonStyle(.borderless).help("Copy. It's cleared after 30 seconds.")
                        }
                    } label: { Text(field.name).font(.body.monospaced()) }
                }
                if !entry.notes.isEmpty { LabeledContent("Notes", value: entry.notes) }
            } header: {
                HStack {
                    Text(entry.name).font(.title2.bold())
                    Spacer()
                    Button(isRevealed ? "Hide" : "Show") {
                        Task { isRevealed = isRevealed ? false : await model.confirm("show the values in “\(entry.name)”") }
                    }
                    Button("Edit") { Task { if await model.confirm("edit “\(entry.name)”") { edit() } } }
                }
            }
            Section("Agents") {
                Picker("Permission", selection: change(\.permission, "change who can use “\(entry.name)”")) {
                    ForEach(Permission.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                if entry.permission != .never {
                    LabeledContent("Web requests to", value: entry.hosts.isEmpty ? "None. Edit to add a host." : entry.hosts.joined(separator: ", "))
                    Toggle(isOn: change(\.allowsCommands, "let commands use “\(entry.name)”")) {
                        Text("Allow in commands")
                        Text("Less protected: a command can read the values it's given.")
                    }
                }
            }
            Section { Button("Delete Entry…", role: .destructive) { asksToDelete = true } }
        }
        .formStyle(.grouped)
        .confirmationDialog("Delete “\(entry.name)”?", isPresented: $asksToDelete) {
            Button("Delete", role: .destructive) { model.delete(entry.id) }
        } message: { Text("This also removes it from the iCloud copy.") }
    }

    private func change<Value>(_ path: WritableKeyPath<Entry, Value>, _ reason: String) -> Binding<Value> {
        Binding(get: { entry[keyPath: path] }) { value in
            Task { if await model.confirm(reason) { model.update(entry.id) { $0[keyPath: path] = value } } }
        }
    }

    private func copy(_ field: Field) {
        Task {
            if field.isSecret, !isRevealed { guard await model.confirm("copy \(field.name)") else { return } }
            let board = NSPasteboard.general
            // Clipboard managers skip concealed items, and currentHostOnly keeps it off other devices.
            board.prepareForNewContents(with: .currentHostOnly)
            board.setString(field.value, forType: .string)
            board.setString("", forType: .init("org.nspasteboard.ConcealedType"))
            let count = board.changeCount
            copied = field.id
            try? await Task.sleep(for: .seconds(2))
            copied = nil
            try? await Task.sleep(for: .seconds(28))
            if board.changeCount == count { board.clearContents() }
        }
    }
}

struct EntryEditor: View {
    @EnvironmentObject private var model: VaultModel
    @Environment(\.dismiss) private var dismiss
    @State var entry: Entry
    let onSave: (Entry) -> Void
    @State private var hosts = ""
    @State private var isPasting = false
    @State private var pasted = ""

    private var name: String { entry.name.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var names: [String] { filledFields.map { FieldName.normalized($0.name) } }
    private var filledFields: [Field] { entry.fields.filter { !$0.name.isEmpty || !$0.value.isEmpty } }
    private var cleanHosts: [String] {
        hosts.split(whereSeparator: { ", \n".contains($0) }).map { host in
            // People paste whole URLs.
            var host = host.lowercased()
            if let scheme = host.range(of: "://") { host = String(host[scheme.upperBound...]) }
            return String(host.prefix { $0 != "/" })
        }.filter { !$0.isEmpty }
    }
    private var issue: String? {
        if name.isEmpty { return "Give the entry a name." }
        if model.contents.entries.contains(where: { $0.id != entry.id && $0.name.caseInsensitiveCompare(name) == .orderedSame }) { return "Another entry has this name." }
        if filledFields.isEmpty { return "Add at least one line." }
        if names.contains("") { return "Every line needs a name." }
        if Set(names).count < names.count { return "Two lines have the same name." }
        if cleanHosts.contains(where: { $0.range(of: #"^(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)+$"#, options: .regularExpression) == nil }) { return "Hosts look like api.example.com." }
        return nil
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section {
                    TextField("Name", text: $entry.name, prompt: Text("Instagram"))
                    TextField("Notes for agents", text: $entry.notes, prompt: Text("What it's for"), axis: .vertical)
                }
                Section {
                    ForEach($entry.fields) { $field in
                        HStack(alignment: .firstTextBaseline) {
                            TextField("Name", text: $field.name, prompt: Text("NAME")).labelsHidden().frame(width: 150)
                                .onSubmit { field.name = FieldName.normalized(field.name) }
                            TextField("Value", text: $field.value, prompt: Text("Value"), axis: .vertical).labelsHidden().lineLimit(1...4)
                            Toggle("Secret", isOn: $field.isSecret).toggleStyle(.checkbox).font(.body)
                                .help("Secret values are masked here and hidden from agents. Turn off for plain IDs.")
                            Button("Remove Line", systemImage: "minus.circle") { entry.fields.removeAll { $0.id == field.id } }
                                .labelStyle(.iconOnly).buttonStyle(.borderless)
                        }
                        .font(.body.monospaced()).textFieldStyle(.roundedBorder).autocorrectionDisabled()
                    }
                    HStack {
                        Button("Add Line", systemImage: "plus") { entry.fields.append(Field(name: "", value: "")) }
                        Button("Paste .env…") { isPasting = true }
                            .popover(isPresented: $isPasting) {
                                VStack(alignment: .trailing) {
                                    TextEditor(text: $pasted).font(.body.monospaced()).frame(width: 360, height: 160)
                                    Button("Add Lines") {
                                        entry.fields.removeAll { $0.value.isEmpty }
                                        entry.fields += DotEnv.parse(pasted)
                                        pasted = ""
                                        isPasting = false
                                    }.disabled(DotEnv.parse(pasted).isEmpty)
                                }.padding()
                            }
                    }
                } header: { Text("Lines") }
                Section {
                    TextField("Allowed hosts", text: $hosts, prompt: Text("api.example.com, *.example.com"))
                    Toggle(isOn: $entry.allowsBody) {
                        Text("Allow values in request bodies")
                        Text("Some sign-ins need this. The service receives the value as data and could store it.")
                    }
                } header: { Text("Web requests") } footer: {
                    Text("Agents can send these values only to the hosts you list, and never see them.").foregroundStyle(.secondary)
                }
            }
            .formStyle(.grouped)
            Divider()
            HStack {
                Text(issue ?? "").font(.callout).foregroundStyle(.secondary)
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save", action: save).keyboardShortcut(.defaultAction).disabled(issue != nil)
            }.padding()
        }
        .frame(width: 640, height: 520)
        .onAppear { hosts = entry.hosts.joined(separator: ", ") }
    }

    private func save() {
        var saved = entry
        saved.name = name
        saved.hosts = cleanHosts
        saved.fields = filledFields.map { field in
            var field = field
            field.name = FieldName.normalized(field.name)
            return field
        }
        if model.save(saved) {
            onSave(saved)
            dismiss()
        }
    }
}

struct ActivityView: View {
    @EnvironmentObject private var model: VaultModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 0) {
            if model.activity.isEmpty {
                ContentUnavailableView("No activity yet", systemImage: "clock", description: Text("Requests from agents show up here."))
            } else {
                Table(model.activity) {
                    TableColumn("When") { Text($0.date.formatted(date: .abbreviated, time: .shortened)) }.width(130)
                    TableColumn("Agent", value: \.agent).width(90)
                    TableColumn("Entry", value: \.entry).width(100)
                    TableColumn("Request") { Text($0.action.printable).help($0.action.printable) }
                    TableColumn("Result", value: \.outcome).width(60)
                }
            }
            Divider()
            HStack {
                Text("The last 200 requests, stored encrypted.").font(.callout).foregroundStyle(.secondary)
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }.padding()
        }
        .frame(width: 700, height: 420)
    }
}

extension String {
    /// Shows invisible and direction-changing characters, so a request can't disguise itself.
    var printable: String {
        String(String.UnicodeScalarView(unicodeScalars.map {
            switch $0.properties.generalCategory {
            case .control where $0 != "\n", .format, .privateUse, .unassigned, .surrogate: "\u{FFFD}"
            default: $0
            }
        }))
    }
}
