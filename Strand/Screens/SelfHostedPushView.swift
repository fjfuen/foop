import SwiftUI
import StrandDesign
import WhoopStore

/// Settings for the Experimental self-hosted push (docs/PUSH_PROTOCOL.md): where to send, the access
/// token, a capability-only connection test, and a manual push. Default off.
struct SelfHostedPushView: View {
    @EnvironmentObject var model: AppModel
    @AppStorage(SelfHostedPushSettings.enabledKey) private var enabled = false
    @AppStorage(SelfHostedPushSettings.endpointKey) private var endpoint = ""
    @AppStorage(SelfHostedAlarmSettings.enabledKey) private var alarmSync = false
    @State private var token = ""
    @State private var hasToken = SelfHostedPushTokenStore.hasToken
    @State private var busy = false
    @State private var testResult: String?
    @State private var status = SelfHostedPushStatus.load()

    var body: some View {
        ScreenScaffold(
            title: "Self-hosted push",
            subtitle: "Send your daily scores, sleep sessions and workouts to a server you own, such as Home Assistant."
        ) {
            VStack(alignment: .leading, spacing: NoopMetrics.sectionGap) {
                switchCard
                endpointCard
                actionsCard
                alarmCard
            }
        }
        .onAppear {
            hasToken = SelfHostedPushTokenStore.hasToken
            status = SelfHostedPushStatus.load()
        }
    }

    private var switchCard: some View {
        StrandCard(padding: 20, tint: enabled ? StrandPalette.accent : nil) {
            VStack(alignment: .leading, spacing: NoopMetrics.rowSpacing) {
                Toggle(isOn: $enabled) {
                    Text("Push after each sync")
                        .font(StrandFont.body).foregroundStyle(StrandPalette.textPrimary)
                }
                .toggleStyle(.switch)
                .tint(StrandPalette.accent)
                Text("Experimental and off by default. NOOP sends the last 14 days of daily scores, sleep sessions and workouts, only what changed, one way to your endpoint. Nothing is read back (except the alarm, if you allow it below), and raw heart-rate samples are not sent.")
                    .font(StrandFont.caption).foregroundStyle(StrandPalette.textTertiary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var endpointCard: some View {
        StrandCard(padding: 20) {
            VStack(alignment: .leading, spacing: NoopMetrics.rowSpacing) {
                Text("Endpoint")
                    .font(StrandFont.headline).foregroundStyle(StrandPalette.textPrimary)
                TextField("https://your-home-assistant/api/noop_push", text: $endpoint)
                    .font(StrandFont.subhead)
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    #endif
                if let problem = endpointProblem {
                    Text(problem)
                        .font(StrandFont.caption).foregroundStyle(StrandPalette.statusWarning)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Text("Access token")
                    .font(StrandFont.headline).foregroundStyle(StrandPalette.textPrimary)
                    .padding(.top, 6)
                SecureField(hasToken ? "Saved. Enter a new one to replace it" : "Paste the token your receiver shows", text: $token)
                    .font(StrandFont.subhead)
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif
                    .onSubmit(saveToken)
                NoopButton("Save token", systemImage: "key.fill", kind: .secondary, action: saveToken)
                    .disabled(token.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                Text("The token is stored in the Keychain on this device only. Use https; plain http is accepted only to a private IP address on your network.")
                    .font(StrandFont.caption).foregroundStyle(StrandPalette.textTertiary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var actionsCard: some View {
        StrandCard(padding: 20) {
            VStack(alignment: .leading, spacing: NoopMetrics.rowSpacing) {
                NoopButton("Test connection", systemImage: "antenna.radiowaves.left.and.right", kind: .secondary) {
                    test()
                }
                .disabled(busy || endpointProblem != nil || !hasToken)
                if let testResult {
                    Text(testResult)
                        .font(StrandFont.caption).foregroundStyle(StrandPalette.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                NoopButton("Push now", systemImage: "arrow.up.circle.fill", kind: .primary) { pushNow() }
                    .disabled(busy || !enabled || endpointProblem != nil || !hasToken)
                if let status {
                    Text(statusLine(status))
                        .font(StrandFont.caption).foregroundStyle(StrandPalette.textTertiary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                NoopButton("Re-send everything", systemImage: "arrow.clockwise", kind: .tertiary) {
                    PushProgressFile.reset()
                    pushNow()
                }
                .disabled(busy || !enabled || endpointProblem != nil || !hasToken)
            }
        }
    }

    private var alarmCard: some View {
        StrandCard(padding: 20, tint: alarmSync ? StrandPalette.accent : nil) {
            VStack(alignment: .leading, spacing: NoopMetrics.rowSpacing) {
                Toggle(isOn: $alarmSync) {
                    Text("Let Home Assistant change the alarm")
                        .font(StrandFont.body).foregroundStyle(StrandPalette.textPrimary)
                }
                .toggleStyle(.switch)
                .tint(StrandPalette.accent)
                .disabled(!enabled)
                .onChangeCompat(of: alarmSync) { on in
                    SelfHostedAlarmSettings.reset()
                    if on { model.scheduleAlarmSync(after: 0) }
                }
                Text("Off by default. NOOP shares the strap alarm's on/off, time and days with your receiver and applies changes made there, checking in every few minutes while the strap is connected and whenever you open NOOP. If both sides change it before a check-in, the receiver's change wins. Days with their own wake time keep it.")
                    .font(StrandFont.caption).foregroundStyle(StrandPalette.textTertiary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var endpointProblem: String? {
        let trimmed = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        guard let url = SelfHostedPushSettings.normalizedEndpoint(trimmed) else { return String(localized: "Not a valid URL") }
        if case .rejected(let why) = PushEndpointPolicy.check(url) { return why }
        return nil
    }

    private func statusLine(_ s: SelfHostedPushStatus) -> String {
        let when = s.lastAttempt.map { $0.formatted(date: .abbreviated, time: .shortened) } ?? "—"
        return String(localized: "Last attempt \(when): \(s.message)")
    }

    private func saveToken() {
        let trimmed = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        hasToken = SelfHostedPushTokenStore.save(trimmed) && SelfHostedPushTokenStore.hasToken
        token = ""
    }

    private func test() {
        busy = true
        testResult = nil
        Task {
            let result = await SelfHostedPush.shared.testConnection()
            await MainActor.run {
                switch result {
                case .success(let caps):
                    let accepted = PushStreamSpec.replaceWindow.map(\.name).filter { caps.streams.contains($0) }
                    testResult = accepted.isEmpty
                        ? String(localized: "Connected, but the receiver accepts none of the streams NOOP sends.")
                        : String(localized: "Connected. The receiver accepts: \(accepted.joined(separator: ", ")).")
                case .failure(let e):
                    testResult = e.message
                }
                busy = false
            }
        }
    }

    private func pushNow() {
        busy = true
        Task {
            let store = await model.repo.storeHandle()
            let live = model.live
            if let store {
                _ = await SelfHostedPush.shared.run(store: store, log: { line in
                    await MainActor.run { live.append(log: line) }
                })
            }
            await MainActor.run {
                status = SelfHostedPushStatus.load()
                busy = false
            }
        }
    }
}
