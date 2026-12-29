import SwiftUI
import VaultCore

/// Floats above other windows without taking the keyboard, so nothing being typed can answer it.
final class ApprovalPanel: NSPanel {
    init(model: VaultModel) {
        super.init(contentRect: .zero, styleMask: [.titled, .nonactivatingPanel, .fullSizeContentView], backing: .buffered, defer: false)
        title = "Agent request"
        titleVisibility = .hidden
        titlebarAppearsTransparent = true
        level = .floating
        collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        hidesOnDeactivate = false
        isReleasedWhenClosed = false
        contentViewController = NSHostingController(rootView: ApprovalView().environmentObject(model))
        center()
    }
    override var canBecomeKey: Bool { false }
}

struct ApprovalView: View {
    @EnvironmentObject private var model: VaultModel

    var body: some View {
        if let approval = model.approvals.first {
            let question = approval.question
            VStack(alignment: .leading, spacing: 12) {
                Text("\(question.agent) wants to use “\(question.entry.name)”").font(.headline)
                ScrollView {
                    Text(question.action.printable).font(.callout.monospaced()).textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading).padding(8)
                }
                .frame(height: 110).background(.quaternary, in: .rect(cornerRadius: 6))
                if let directory = question.directory {
                    Text("In \(directory.printable)").font(.callout).foregroundStyle(.secondary).lineLimit(2).truncationMode(.middle)
                }
                HStack {
                    Button("Deny") { approval.finish(.deny) }
                    Spacer()
                    Menu("More") {
                        Button("Allow for 1 hour") { answer(approval, .hour) }
                        Button("Always allow this entry") { answer(approval, .always) }
                    }.fixedSize()
                    Button("Allow Once") { answer(approval, .once) }
                }
                Text(model.approvals.count > 1 ? "\(model.approvals.count - 1) more waiting" : "Refused by itself after 50 seconds.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            .padding(20)
            .frame(width: 440)
            .id(approval.id)
        }
    }

    private func answer(_ approval: PendingApproval, _ answer: PendingApproval.Answer) {
        Task { if await model.confirm("let \(approval.question.agent) use “\(approval.question.entry.name)”") { approval.finish(answer) } }
    }
}
