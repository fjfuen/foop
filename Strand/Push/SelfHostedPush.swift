import Foundation
import Security
import GRDB
import WhoopStore

// Self-hosted push for Apple platforms (docs/PUSH_PROTOCOL.md, issue #1314): an Experimental, default-off,
// one-way export of the mutable replace-window streams (`dailyMetric`, `sleepSession`, `workout`) to an
// HTTP(S) endpoint the user owns and configures — for example the companion Home Assistant integration.
// NOOP never reads health data, settings or commands back. It runs after a completed strap sync and on
// demand from its settings screen, and a failure here never blocks offload, scoring or the UI.

/// User-facing settings. The endpoint and the switch live in UserDefaults; the bearer token in the Keychain.
enum SelfHostedPushSettings {
    static let enabledKey = "noop.selfHostedPush.enabled"
    static let endpointKey = "noop.selfHostedPush.endpoint"
    static let sourceIdKey = "noop.selfHostedPush.sourceId"
    static let statusKey = "noop.selfHostedPush.status"

    static var enabled: Bool { UserDefaults.standard.bool(forKey: enabledKey) }
    static var endpoint: String { UserDefaults.standard.string(forKey: endpointKey) ?? "" }

    /// A random installation UUID (lowercase canonical), created on first use and never transmitted
    /// anywhere except as the protocol's `sourceId`.
    static var sourceId: String {
        if let id = UserDefaults.standard.string(forKey: sourceIdKey), PushUUID.isCanonical(id) { return id }
        let id = UUID().uuidString.lowercased()
        UserDefaults.standard.set(id, forKey: sourceIdKey)
        return id
    }

    /// The endpoint with surrounding whitespace removed and a lowercase scheme/host, used to scope progress.
    static func normalizedEndpoint(_ raw: String) -> URL? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard var comps = URLComponents(string: trimmed) else { return nil }
        comps.scheme = comps.scheme?.lowercased()
        comps.host = comps.host?.lowercased()
        return comps.url
    }
}

/// Keychain storage for the bearer token (generic password, this-device-only, never in UserDefaults).
enum SelfHostedPushTokenStore {
    private static let service = "com.noop.selfHostedPush"
    private static let account = "bearer-token"

    private static var baseQuery: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: account]
    }

    @discardableResult
    static func save(_ token: String) -> Bool {
        SecItemDelete(baseQuery as CFDictionary)
        let trimmed = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return true }
        var attrs = baseQuery
        attrs[kSecValueData as String] = Data(trimmed.utf8)
        attrs[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(attrs as CFDictionary, nil) == errSecSuccess
    }

    static func load() -> String? {
        var query = baseQuery
        query[kSecReturnData as String] = kCFBooleanTrue
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data, let token = String(data: data, encoding: .utf8), !token.isEmpty
        else { return nil }
        return token
    }

    static var hasToken: Bool { load() != nil }
}

/// The last outcome, shown on the settings screen.
struct SelfHostedPushStatus: Codable, Equatable {
    var lastAttempt: Date?
    var lastSuccess: Date?
    var message: String

    static func load() -> SelfHostedPushStatus? {
        guard let data = UserDefaults.standard.data(forKey: SelfHostedPushSettings.statusKey) else { return nil }
        return try? JSONDecoder().decode(SelfHostedPushStatus.self, from: data)
    }

    func save() {
        if let data = try? JSONEncoder().encode(self) {
            UserDefaults.standard.set(data, forKey: SelfHostedPushSettings.statusKey)
        }
    }
}

enum SelfHostedPushError: Error, Equatable {
    case notConfigured(String)
    case endpoint(String)
    case transport(String)
    case http(Int, String)
    case protocolViolation(String)

    var message: String {
        switch self {
        case .notConfigured(let m), .endpoint(let m), .transport(let m), .protocolViolation(let m): return m
        case .http(let code, let m): return "HTTP \(code): \(m)"
        }
    }
}

/// Serialized sender. One run at a time; a trigger that arrives during a run is dropped (the next sync
/// or a manual push picks up whatever changed, because progress is per day and only advances on an
/// exact acknowledgement).
actor SelfHostedPush {
    static let shared = SelfHostedPush()

    private var running = false
    private let session: URLSession

    init() {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 30
        config.timeoutIntervalForResource = 90
        config.httpCookieStorage = nil
        config.urlCache = nil
        session = URLSession(configuration: config, delegate: RedirectBlocker(), delegateQueue: nil)
    }

    // MARK: Entry points

    /// Fetch and validate the receiver's capabilities only. Opens no health data.
    func testConnection() async -> Result<PushCapabilities, SelfHostedPushError> {
        do {
            let (url, token) = try configuredEndpoint()
            return .success(try await capabilities(url: url, token: token))
        } catch let e as SelfHostedPushError {
            return .failure(e)
        } catch {
            return .failure(.transport(error.localizedDescription))
        }
    }

    /// Push everything that changed in the 14-day horizon. No-op unless enabled and configured.
    @discardableResult
    func runIfEnabled(store: WhoopStore?, log: @escaping @Sendable (String) async -> Void) async -> SelfHostedPushStatus? {
        guard SelfHostedPushSettings.enabled, let store else { return nil }
        return await run(store: store, log: log)
    }

    func run(store: WhoopStore, log: @escaping @Sendable (String) async -> Void) async -> SelfHostedPushStatus? {
        guard !running else { return nil }
        running = true
        defer { running = false }
        var status = SelfHostedPushStatus.load() ?? SelfHostedPushStatus(message: "")
        status.lastAttempt = Date()
        do {
            let summary = try await push(store: store, log: log)
            status.lastSuccess = Date()
            status.message = summary
            await log("Self-hosted push: \(summary)")
        } catch let e as SelfHostedPushError {
            status.message = e.message
            await log("Self-hosted push: failed — \(e.message)")
        } catch {
            status.message = error.localizedDescription
            await log("Self-hosted push: failed — \(error.localizedDescription)")
        }
        status.save()
        return status
    }

    // MARK: Core

    private func configuredEndpoint() throws -> (URL, String) {
        guard let url = SelfHostedPushSettings.normalizedEndpoint(SelfHostedPushSettings.endpoint),
              !SelfHostedPushSettings.endpoint.trimmingCharacters(in: .whitespaces).isEmpty
        else { throw SelfHostedPushError.notConfigured("No endpoint URL set") }
        if case .rejected(let why) = PushEndpointPolicy.check(url) { throw SelfHostedPushError.endpoint(why) }
        guard let token = SelfHostedPushTokenStore.load() else {
            throw SelfHostedPushError.notConfigured("No access token set")
        }
        return (url, token)
    }

    private func push(store: WhoopStore, log: @escaping @Sendable (String) async -> Void) async throws -> String {
        let (url, token) = try configuredEndpoint()
        let caps = try await capabilities(url: url, token: token)
        let specs = PushStreamSpec.replaceWindow.filter { caps.streams.contains($0.name) }
        guard !specs.isEmpty else { return "receiver accepts none of dailyMetric, sleepSession, workout" }

        let sourceId = SelfHostedPushSettings.sourceId
        let namespace = PushSHA256.hex([sourceId, url.absoluteString, caps.protocolVersion,
                                        caps.receiverStateId].joined(separator: "\n"))
        var progress = PushProgressFile.load()
        var scopeHashes = progress.namespaces[namespace] ?? PushProgressFile.Namespace()
        let horizon = PushHorizon(now: Date(), timeZone: .current)

        // Snapshot every scope first (one read transaction), then talk to the network.
        let remembered = scopeHashes.devices
        let snapshot = try Self.readSnapshot(store.registryWriter, specs: specs, horizon: horizon, remembered: remembered)

        var sentWindows = 0
        var sentRecords = 0
        for deviceId in snapshot.keys.sorted() {
            scopeHashes.devices.insert(deviceId)
            for spec in specs {
                let records = snapshot[deviceId]?[spec.name] ?? []
                let scope = "\(deviceId)\n\(spec.name)"
                let current = PushWindowPlanner.dayHashes(records: records, horizon: horizon)
                let stored = scopeHashes.days[scope] ?? [:]
                guard let plan = PushWindowPlanner.plan(current: current, stored: stored, horizon: horizon) else { continue }
                let inWindow = records.filter { $0.day >= plan.firstDay && $0.day <= plan.lastDay }
                guard let batches = PushBatchBuilder.build(spec: spec, sourceId: sourceId, deviceId: deviceId,
                                                           plan: plan, horizon: horizon, records: inWindow) else {
                    throw SelfHostedPushError.protocolViolation("could not compute the window for \(spec.name)")
                }
                for batch in batches {
                    try await post(batch, url: url, token: token, stream: spec.name, deviceId: deviceId)
                }
                // Every part acknowledged: the window converged, so record its days as sent. Days outside
                // the horizon are dropped so the file stays bounded.
                var next = stored.filter { horizon.days.contains($0.key) }
                for day in horizon.days where day >= plan.firstDay && day <= plan.lastDay { next[day] = current[day] }
                scopeHashes.days[scope] = next
                progress.namespaces[namespace] = scopeHashes
                progress.save()
                sentWindows += 1
                sentRecords += inWindow.count
                await log("Self-hosted push: \(spec.name) \(deviceId) \(plan.firstDay)…\(plan.lastDay) "
                          + "\(inWindow.count) record(s) in \(batches.count) part(s) accepted")
            }
        }
        progress.namespaces[namespace] = scopeHashes
        progress.save()
        if sentWindows == 0 { return "up to date" }
        return "sent \(sentRecords) record(s) in \(sentWindows) window(s)"
    }

    /// Synchronous on purpose: a sync caller selects GRDB's synchronous `read`, whose result need not be
    /// Sendable (the records hold ordered tuples). Bounded to 14 days of three small tables.
    private nonisolated static func readSnapshot(_ writer: any DatabaseWriter, specs: [PushStreamSpec],
                                                 horizon: PushHorizon,
                                                 remembered: Set<String>) throws -> [String: [String: [PushRecord]]] {
        try writer.read { db in
            let ids = try PushSnapshotReader.deviceIds(db, horizon: horizon).union(remembered)
            var out: [String: [String: [PushRecord]]] = [:]
            for id in ids {
                var perStream: [String: [PushRecord]] = [:]
                for spec in specs {
                    perStream[spec.name] = try PushSnapshotReader.records(db, spec: spec, deviceId: id, horizon: horizon)
                }
                out[id] = perStream
            }
            return out
        }
    }

    private func capabilities(url: URL, token: String) async throws -> PushCapabilities {
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        request.setValue(PushBatchBuilder.protocolVersion, forHTTPHeaderField: "NOOP-Push-Accept-Version")
        let (data, response) = try await send(request)
        guard (200..<300).contains(response.statusCode) else {
            throw SelfHostedPushError.http(response.statusCode, Self.describe(response.statusCode))
        }
        do { return try PushResponses.parseCapabilities(data) } catch let PushProtocolError.invalidCapabilities(why) {
            throw SelfHostedPushError.protocolViolation("invalid capabilities: \(why)")
        }
    }

    private func post(_ batch: PushBatch, url: URL, token: String, stream: String, deviceId: String) async throws {
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/x-ndjson; charset=utf-8", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        request.httpBody = batch.body
        let (data, response) = try await send(request)
        guard (200..<300).contains(response.statusCode) else {
            // Only a validated machine-readable code is shown; raw response text never is (it can carry
            // endpoint details or credentials).
            let code = Self.errorCode(data).map { " (\($0))" } ?? ""
            throw SelfHostedPushError.http(response.statusCode, Self.describe(response.statusCode) + code)
        }
        do {
            try PushResponses.validateAcknowledgement(data, batch: batch, stream: stream, deviceId: deviceId)
        } catch let PushProtocolError.invalidAcknowledgement(why) {
            throw SelfHostedPushError.protocolViolation("acknowledgement mismatch (\(why))")
        }
    }

    private func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        do {
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse else { throw SelfHostedPushError.transport("no HTTP response") }
            return (data, http)
        } catch let e as SelfHostedPushError {
            throw e
        } catch {
            throw SelfHostedPushError.transport(error.localizedDescription)
        }
    }

    /// The `code` of a protocol error body, if it is 1–64 lowercase letters, digits or underscores
    /// starting with a letter.
    static func errorCode(_ data: Data) -> String? {
        guard data.count <= 4096,
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let code = obj["code"] as? String, (1...64).contains(code.count),
              let first = code.unicodeScalars.first, (0x61...0x7a).contains(first.value),
              code.unicodeScalars.allSatisfy({ (0x61...0x7a).contains($0.value) || (0x30...0x39).contains($0.value) || $0.value == 0x5f })
        else { return nil }
        return code
    }

    private static func describe(_ code: Int) -> String {
        switch code {
        case 300..<400: return "the endpoint redirected; redirects are never followed, enter the final URL"
        case 401, 403: return "the receiver rejected the access token"
        case 404, 405: return "no NOOP receiver at this URL"
        case 406: return "the receiver does not support protocol 1.0"
        case 409: return "the receiver reported a conflicting batch; it will be rebuilt after the next sync"
        case 413: return "a batch was too large for the receiver"
        case 422: return "the receiver rejected the data as invalid or unsupported"
        case 408, 429, 500..<600: return "the receiver is busy or unavailable; will retry after the next sync"
        default: return "unexpected response"
        }
    }
}

/// Refuses every redirect, so the bearer token is never forwarded to another URL.
private final class RedirectBlocker: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest) async -> URLRequest? { nil }
}

/// Local progress: per destination namespace, the last acknowledged per-day hash of every scope, plus
/// every device scope ever considered (so a device whose last row disappears still sends an empty window).
/// Stored in Application Support; never transmitted.
struct PushProgressFile: Codable {
    struct Namespace: Codable {
        var devices: Set<String> = []
        var days: [String: [String: String]] = [:]
    }
    var namespaces: [String: Namespace] = [:]

    private static var url: URL? {
        guard let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else { return nil }
        return base.appendingPathComponent("SelfHostedPush", isDirectory: true).appendingPathComponent("progress.json")
    }

    static func load() -> PushProgressFile {
        guard let url, let data = try? Data(contentsOf: url),
              let file = try? JSONDecoder().decode(PushProgressFile.self, from: data) else { return PushProgressFile() }
        return file
    }

    func save() {
        guard let url = Self.url, let data = try? JSONEncoder().encode(self) else { return }
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try? data.write(to: url, options: [.atomic])
    }

    /// Forget all progress (the next push re-sends the full 14-day baseline).
    static func reset() {
        guard let url else { return }
        try? FileManager.default.removeItem(at: url)
    }
}

// MARK: - Strap alarm sync (fork extension; opt-in, separate from the one-way protocol above)

/// Settings and bookkeeping for letting the receiver edit the strap alarm. Off by default and only
/// meaningful while self-hosted push is configured. The receiver keeps one revisioned alarm per phone;
/// the phone remembers the revision and alarm it last agreed on, so it can tell a local edit from a
/// remote one.
enum SelfHostedAlarmSettings {
    static let enabledKey = "noop.selfHostedPush.alarmSync"
    static let revisionKey = "noop.selfHostedPush.alarmRevision"
    static let lastSyncedKey = "noop.selfHostedPush.alarmLastSynced"

    static var enabled: Bool { UserDefaults.standard.bool(forKey: enabledKey) }

    static var revision: Int { UserDefaults.standard.integer(forKey: revisionKey) }

    static var lastSynced: SelfHostedAlarm? {
        guard let data = UserDefaults.standard.data(forKey: lastSyncedKey) else { return nil }
        return try? JSONDecoder().decode(SelfHostedAlarm.self, from: data)
    }

    static func record(revision: Int, alarm: SelfHostedAlarm) {
        UserDefaults.standard.set(revision, forKey: revisionKey)
        UserDefaults.standard.set(try? JSONEncoder().encode(alarm), forKey: lastSyncedKey)
    }

    /// Forget the agreed state, so the next check-in starts over (the receiver's copy wins if it has one).
    static func reset() {
        UserDefaults.standard.removeObject(forKey: revisionKey)
        UserDefaults.standard.removeObject(forKey: lastSyncedKey)
    }
}

/// The alarm as both sides exchange it. Weekdays are Calendar numbers (1 = Sunday); empty = every day,
/// and a full week is normalised to empty so the two spellings compare equal.
struct SelfHostedAlarm: Codable, Equatable {
    var enabled: Bool
    var minutes: Int
    var weekdays: [Int]

    init(enabled: Bool, minutes: Int, weekdays: Set<Int>) {
        let valid = weekdays.filter { (1...7).contains($0) }
        self.enabled = enabled
        self.minutes = minutes
        self.weekdays = valid.count == 7 ? [] : valid.sorted()
    }

    var isValid: Bool {
        (0..<24 * 60).contains(minutes) && weekdays.allSatisfy { (1...7).contains($0) }
    }
}

extension SelfHostedPush {
    /// One alarm check-in: send what the phone runs, get back what it should run and the revision.
    func syncAlarm(local: SelfHostedAlarm, baseRevision: Int, localChanged: Bool, nextFireTs: Int?,
                   overrides: [Int: Int]) async -> Result<(Int, SelfHostedAlarm), SelfHostedPushError> {
        do {
            let (base, token) = try configuredEndpoint()
            let url = base.appendingPathComponent("alarm")
            var body: [String: Any] = [
                "sourceId": SelfHostedPushSettings.sourceId,
                "baseRevision": baseRevision,
                "localChanged": localChanged,
                "alarm": ["enabled": local.enabled, "minutes": local.minutes, "weekdays": local.weekdays],
                "overrides": Dictionary(uniqueKeysWithValues: overrides
                    .filter { (1...7).contains($0.key) && (0..<24 * 60).contains($0.value) }
                    .map { (String($0.key), $0.value) }),
            ]
            body["nextFireTs"] = nextFireTs ?? NSNull()
            var request = URLRequest(url: url)
            request.httpMethod = "POST"
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.setValue("application/json", forHTTPHeaderField: "Accept")
            request.httpBody = try JSONSerialization.data(withJSONObject: body)
            let (data, response) = try await send(request)
            guard response.statusCode == 200 else {
                throw SelfHostedPushError.http(response.statusCode, Self.errorCode(data) ?? Self.describe(response.statusCode))
            }
            guard data.count <= 4096,
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let revision = obj["revision"] as? Int, revision >= 1,
                  let alarmObj = obj["alarm"] as? [String: Any],
                  let enabled = alarmObj["enabled"] as? Bool,
                  let minutes = alarmObj["minutes"] as? Int,
                  let weekdays = alarmObj["weekdays"] as? [Int]
            else { throw SelfHostedPushError.protocolViolation("alarm reply is not valid") }
            let remote = SelfHostedAlarm(enabled: enabled, minutes: minutes, weekdays: Set(weekdays))
            guard remote.isValid, weekdays.count == Set(weekdays).count else {
                throw SelfHostedPushError.protocolViolation("alarm reply is not valid")
            }
            return .success((revision, remote))
        } catch let e as SelfHostedPushError {
            return .failure(e)
        } catch {
            return .failure(.transport(error.localizedDescription))
        }
    }
}
