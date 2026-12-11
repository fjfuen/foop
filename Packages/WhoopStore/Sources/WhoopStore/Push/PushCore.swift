import Foundation

// Self-hosted push (docs/PUSH_PROTOCOL.md, protocol 1.0): the pure, platform-neutral half of the Apple
// sender. Everything here is deterministic and has no I/O, so it is covered by `swift test` without an
// app, a strap or a network. The Apple sender implements only the three mutable `replace_window` streams
// (`dailyMetric`, `sleepSession`, `workout`); the append streams are not sent from Apple platforms yet.

// MARK: - Ordered JSON

/// A JSON value with ordered object members, so the bytes on the wire are reproducible: the protocol
/// keys `batchId` and the daily elision hashes on exact encoded bytes.
public indirect enum PushJSON: Equatable {
    case null
    case bool(Bool)
    case int(Int64)
    case double(Double)
    case string(String)
    case object([(String, PushJSON)])
    case array([PushJSON])

    public static func == (lhs: PushJSON, rhs: PushJSON) -> Bool { lhs.encoded == rhs.encoded }

    /// Compact JSON (no insignificant whitespace). A non-finite double encodes as `null`; the snapshot
    /// reader never produces one for a finite-number field, and the receiver rejects it either way.
    public var encoded: String {
        var out = ""
        encode(into: &out)
        return out
    }

    func encode(into out: inout String) {
        switch self {
        case .null: out += "null"
        case .bool(let b): out += b ? "true" : "false"
        case .int(let i): out += String(i)
        case .double(let d):
            if !d.isFinite { out += "null"; return }
            // An integral double prints without a fraction so the same stored value yields the same
            // bytes on every platform ("60" rather than "60.0").
            if d == d.rounded(), abs(d) < 1e15 { out += String(Int64(d)) } else { out += "\(d)" }
        case .string(let s): Self.encodeString(s, into: &out)
        case .array(let items):
            out += "["
            for (i, v) in items.enumerated() {
                if i > 0 { out += "," }
                v.encode(into: &out)
            }
            out += "]"
        case .object(let members):
            out += "{"
            for (i, (k, v)) in members.enumerated() {
                if i > 0 { out += "," }
                Self.encodeString(k, into: &out)
                out += ":"
                v.encode(into: &out)
            }
            out += "}"
        }
    }

    static func encodeString(_ s: String, into out: inout String) {
        out += "\""
        for scalar in s.unicodeScalars {
            switch scalar {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            default:
                if scalar.value < 0x20 {
                    out += String(format: "\\u%04x", scalar.value)
                } else {
                    out.unicodeScalars.append(scalar)
                }
            }
        }
        out += "\""
    }
}

// MARK: - SHA-256

/// A small portable SHA-256 (FIPS 180-4). The packages build on Linux too, where CryptoKit is absent,
/// and adding a crypto dependency for three hashes is not worth a supply-chain entry.
public enum PushSHA256 {
    private static let k: [UInt32] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]

    public static func digest(_ data: [UInt8]) -> [UInt8] {
        var h: [UInt32] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                           0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
        var msg = data
        let bitLen = UInt64(data.count) &* 8
        msg.append(0x80)
        while msg.count % 64 != 56 { msg.append(0) }
        for i in (0..<8).reversed() { msg.append(UInt8(truncatingIfNeeded: bitLen >> (UInt64(i) * 8))) }
        var w = [UInt32](repeating: 0, count: 64)
        var chunk = 0
        while chunk < msg.count {
            for i in 0..<16 {
                let b = chunk + i * 4
                w[i] = UInt32(msg[b]) << 24 | UInt32(msg[b + 1]) << 16 | UInt32(msg[b + 2]) << 8 | UInt32(msg[b + 3])
            }
            for i in 16..<64 {
                let s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
                let s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
                w[i] = w[i - 16] &+ s0 &+ w[i - 7] &+ s1
            }
            var a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7]
            for i in 0..<64 {
                let s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
                let ch = (e & f) ^ (~e & g)
                let t1 = hh &+ s1 &+ ch &+ k[i] &+ w[i]
                let s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
                let maj = (a & b) ^ (a & c) ^ (b & c)
                let t2 = s0 &+ maj
                hh = g; g = f; f = e; e = d &+ t1; d = c; c = b; b = a; a = t1 &+ t2
            }
            h[0] = h[0] &+ a; h[1] = h[1] &+ b; h[2] = h[2] &+ c; h[3] = h[3] &+ d
            h[4] = h[4] &+ e; h[5] = h[5] &+ f; h[6] = h[6] &+ g; h[7] = h[7] &+ hh
            chunk += 64
        }
        var out: [UInt8] = []
        out.reserveCapacity(32)
        for v in h { for s in stride(from: 24, through: 0, by: -8) { out.append(UInt8(truncatingIfNeeded: v >> UInt32(s))) } }
        return out
    }

    public static func hex(_ s: String) -> String { hex(Array(s.utf8)) }

    public static func hex(_ bytes: [UInt8]) -> String {
        digest(bytes).map { String(format: "%02x", $0) }.joined()
    }

    private static func rotr(_ x: UInt32, _ n: UInt32) -> UInt32 { (x >> n) | (x << (32 - n)) }
}

/// A lowercase canonical UUID derived from a string, so a retry of identical content reuses the same
/// `replacementId` / `batchId` (the receiver treats a reused id with different content as a conflict).
public enum PushUUID {
    public static func derived(_ seed: String) -> String {
        var b = Array(PushSHA256.digest(Array(seed.utf8)).prefix(16))
        b[6] = (b[6] & 0x0f) | 0x80   // version 8 (custom, RFC 9562)
        b[8] = (b[8] & 0x3f) | 0x80   // RFC variant
        let h = b.map { String(format: "%02x", $0) }.joined()
        let s = Array(h)
        return String(s[0..<8]) + "-" + String(s[8..<12]) + "-" + String(s[12..<16]) + "-"
            + String(s[16..<20]) + "-" + String(s[20..<32])
    }

    /// True for a lowercase canonical 8-4-4-4-12 hex UUID.
    public static func isCanonical(_ s: String) -> Bool {
        let parts = s.split(separator: "-", omittingEmptySubsequences: false)
        guard parts.map(\.count) == [8, 4, 4, 4, 12] else { return false }
        return s.unicodeScalars.allSatisfy { c in
            c.value == 0x2d || (0x30...0x39).contains(c.value) || (0x61...0x66).contains(c.value)
        }
    }
}

// MARK: - Stream registry (replace-window subset)

public enum PushColumnKind: Sendable { case int, double, text, bool }

public struct PushColumn {
    public let name: String
    public let kind: PushColumnKind
    /// Required by the protocol (never null). A required column read as NULL makes the row unexportable.
    public let required: Bool
    /// Absent from the Apple schema; always sent as `null` (see "Apple compatibility" in the protocol).
    public let absentLocally: Bool

    init(_ name: String, _ kind: PushColumnKind, required: Bool = false, absentLocally: Bool = false) {
        self.name = name; self.kind = kind; self.required = required; self.absentLocally = absentLocally
    }
}

public enum PushSelector: Sendable { case day, startTs }

public struct PushStreamSpec {
    public let name: String
    public let table: String
    public let keys: [PushColumn]
    public let data: [PushColumn]
    public let selector: PushSelector

    /// The v1 replace-window streams the Apple sender emits, in a fixed order.
    public static let replaceWindow: [PushStreamSpec] = [dailyMetric, sleepSession, workout]

    /// All twelve names of the v1 registry; a capability document naming anything else is invalid.
    public static let v1RegistryNames: Set<String> = [
        "hrSample", "rrInterval", "event", "battery", "spo2Sample", "skinTempSample", "respSample",
        "gravitySample", "dailyMetric", "sleepSession", "workout", "journal",
    ]

    public static let dailyMetric = PushStreamSpec(
        name: "dailyMetric", table: "dailyMetric",
        keys: [PushColumn("day", .text, required: true)],
        data: [PushColumn("totalSleepMin", .double), PushColumn("efficiency", .double),
               PushColumn("deepMin", .double), PushColumn("remMin", .double), PushColumn("lightMin", .double),
               PushColumn("disturbances", .int), PushColumn("restingHr", .int), PushColumn("avgHrv", .double),
               PushColumn("recovery", .double), PushColumn("strain", .double), PushColumn("exerciseCount", .int),
               PushColumn("spo2Pct", .double), PushColumn("skinTempDevC", .double), PushColumn("respRateBpm", .double),
               PushColumn("steps", .int), PushColumn("activeKcalEst", .double), PushColumn("spo2Red", .int),
               PushColumn("spo2Ir", .int)],
        selector: .day)

    public static let sleepSession = PushStreamSpec(
        name: "sleepSession", table: "sleepSession",
        keys: [PushColumn("startTs", .int, required: true)],
        data: [PushColumn("endTs", .int, required: true), PushColumn("efficiency", .double),
               PushColumn("restingHr", .int), PushColumn("avgHrv", .double), PushColumn("stagesJSON", .text),
               PushColumn("userEdited", .bool, required: true), PushColumn("startTsAdjusted", .int),
               PushColumn("motionJSON", .text), PushColumn("sleepStateJSON", .text),
               PushColumn("stagingSparse", .int)],
        selector: .startTs)

    public static let workout = PushStreamSpec(
        name: "workout", table: "workout",
        keys: [PushColumn("startTs", .int, required: true), PushColumn("sport", .text, required: true)],
        data: [PushColumn("endTs", .int, required: true), PushColumn("source", .text, required: true),
               PushColumn("durationS", .double), PushColumn("energyKcal", .double), PushColumn("avgHr", .int),
               PushColumn("maxHr", .int), PushColumn("strain", .double), PushColumn("distanceM", .double),
               PushColumn("zonesJSON", .text), PushColumn("notes", .text),
               PushColumn("routePolyline", .text, absentLocally: true), PushColumn("steps", .int)],
        selector: .startTs)
}

/// One exported row: natural key members and data members, both in registry order.
public struct PushRecord: Equatable {
    public let key: [(String, PushJSON)]
    public let data: [(String, PushJSON)]
    /// The local calendar day (`YYYY-MM-DD`) the row belongs to for elision hashing and windowing.
    public let day: String

    public init(key: [(String, PushJSON)], data: [(String, PushJSON)], day: String) {
        self.key = key; self.data = data; self.day = day
    }

    public static func == (a: PushRecord, b: PushRecord) -> Bool { a.line == b.line && a.day == b.day }

    /// The record's NDJSON line, without the trailing LF.
    public var line: String {
        PushJSON.object([("type", .string("record")), ("key", .object(key)), ("data", .object(data))]).encoded
    }

    /// Natural-key order: integer components numerically, text by unsigned UTF-8 bytes (SQLite BINARY).
    public static func keyOrder(_ a: PushRecord, _ b: PushRecord) -> Bool {
        for ((_, x), (_, y)) in zip(a.key, b.key) {
            switch (x, y) {
            case let (.int(p), .int(q)) where p != q: return p < q
            case let (.string(p), .string(q)) where p != q:
                return Array(p.utf8).lexicographicallyPrecedes(Array(q.utf8))
            default: continue
            }
        }
        return false
    }
}

// MARK: - Window planning

/// The 14 local calendar days the mutable horizon covers (today plus the 13 before it), oldest first,
/// and their half-open bounds.
public struct PushHorizon: Sendable {
    public let days: [String]
    let calendar: Calendar

    public init(now: Date, timeZone: TimeZone) {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = timeZone
        calendar = cal
        let today = cal.startOfDay(for: now)
        days = (0..<14).reversed().compactMap { back in
            cal.date(byAdding: .day, value: -back, to: today).map { Self.dayString($0, cal) }
        }
    }

    public static func dayString(_ date: Date, _ cal: Calendar) -> String {
        let c = cal.dateComponents([.year, .month, .day], from: date)
        return String(format: "%04d-%02d-%02d", c.year ?? 0, c.month ?? 0, c.day ?? 0)
    }

    public func dayString(forUnixSeconds ts: Int64) -> String {
        Self.dayString(Date(timeIntervalSince1970: TimeInterval(ts)), calendar)
    }

    /// Local midnight of `day` in Unix seconds.
    public func midnight(_ day: String) -> Int64? {
        let p = day.split(separator: "-").compactMap { Int($0) }
        guard p.count == 3,
              let d = calendar.date(from: DateComponents(year: p[0], month: p[1], day: p[2])) else { return nil }
        return Int64(d.timeIntervalSince1970.rounded(.down))
    }

    /// The day after `day`, as a string.
    public func nextDay(_ day: String) -> String? {
        guard let m = midnight(day),
              let next = calendar.date(byAdding: .day, value: 1, to: Date(timeIntervalSince1970: TimeInterval(m)))
        else { return nil }
        return Self.dayString(next, calendar)
    }

    /// Unix-second bounds of the whole horizon: [midnight(first day), midnight(today + 1)).
    public var startTsBounds: (Int64, Int64)? {
        guard let first = days.first, let last = days.last, let end = nextDay(last),
              let a = midnight(first), let b = midnight(end) else { return nil }
        return (a, b)
    }
}

/// A planned replacement: the contiguous run of days `first...last` (inclusive) to send for one scope.
public struct PushWindowPlan: Equatable, Sendable {
    public let firstDay: String
    public let lastDay: String
}

public enum PushWindowPlanner {
    /// Canonical per-day hash of a day's records (sorted record lines joined by LF). An empty day hashes
    /// the empty string, so "was populated, is now empty" reads as a change.
    public static func dayHashes(records: [PushRecord], horizon: PushHorizon) -> [String: String] {
        var byDay: [String: [String]] = [:]
        for r in records.sorted(by: PushRecord.keyOrder) { byDay[r.day, default: []].append(r.line) }
        var out: [String: String] = [:]
        for day in horizon.days { out[day] = PushSHA256.hex((byDay[day] ?? []).joined(separator: "\n")) }
        return out
    }

    /// The smallest contiguous window covering every day whose hash differs from `stored` (a day with
    /// no stored hash counts as changed), or nil when nothing changed.
    public static func plan(current: [String: String], stored: [String: String], horizon: PushHorizon) -> PushWindowPlan? {
        let changed = horizon.days.filter { current[$0] != stored[$0] }
        guard let first = changed.first, let last = changed.last else { return nil }
        return PushWindowPlan(firstDay: first, lastDay: last)
    }
}

// MARK: - Batches

public struct PushBatch: Sendable {
    public let batchId: String
    public let replacementId: String
    public let part: Int
    public let parts: Int
    public let recordCount: Int
    /// The exact decoded NDJSON entity: header line, record lines, each LF-terminated.
    public let body: Data
}

public enum PushBatchBuilder {
    public static let protocolVersion = "1.0"
    public static let maxRecords = 5_000
    public static let maxBytes = 4_194_304

    /// Build every part of one authoritative replacement of `window` for `(sourceId, deviceId, spec)`.
    /// `records` must already be restricted to the window. Ids are derived from content, so a retry of
    /// the same replacement reproduces byte-identical requests.
    public static func build(spec: PushStreamSpec, sourceId: String, deviceId: String, plan: PushWindowPlan,
                             horizon: PushHorizon, records: [PushRecord]) -> [PushBatch]? {
        guard let end = horizon.nextDay(plan.lastDay) else { return nil }
        let windowStart: PushJSON
        let windowEnd: PushJSON
        let selector: String
        switch spec.selector {
        case .day:
            selector = "day"; windowStart = .string(plan.firstDay); windowEnd = .string(end)
        case .startTs:
            guard let a = horizon.midnight(plan.firstDay), let b = horizon.midnight(end) else { return nil }
            selector = "startTs"; windowStart = .int(a); windowEnd = .int(b)
        }
        let lines = records.sorted(by: PushRecord.keyOrder).map(\.line)
        let replacementId = PushUUID.derived(["replacement", sourceId, deviceId, spec.name, windowStart.encoded,
                                              windowEnd.encoded, PushSHA256.hex(lines.joined(separator: "\n"))]
            .joined(separator: "\n"))

        // Split into parts below both bounds. The header is at most a few hundred bytes; reserve 1 KiB.
        var chunks: [[String]] = []
        var current: [String] = []
        var bytes = 1024
        for line in lines {
            let n = line.utf8.count + 1
            if !current.isEmpty && (current.count >= maxRecords || bytes + n > maxBytes) {
                chunks.append(current); current = []; bytes = 1024
            }
            current.append(line); bytes += n
        }
        chunks.append(current)   // an empty window is one zero-record part

        let parts = chunks.count
        return chunks.enumerated().map { idx, chunk in
            let part = idx + 1
            let batchId = PushUUID.derived("batch\n\(replacementId)\n\(part)/\(parts)")
            let header = PushJSON.object([
                ("type", .string("batch")),
                ("protocolVersion", .string(protocolVersion)),
                ("batchId", .string(batchId)),
                ("sourceId", .string(sourceId)),
                ("deviceId", .string(deviceId)),
                ("stream", .string(spec.name)),
                ("delivery", .string("replace_window")),
                ("recordCount", .int(Int64(chunk.count))),
                ("startCursor", .null),
                ("endCursor", .null),
                ("window", .object([
                    ("replacementId", .string(replacementId)),
                    ("selector", .string(selector)),
                    ("startInclusive", windowStart),
                    ("endExclusive", windowEnd),
                    ("part", .int(Int64(part))),
                    ("parts", .int(Int64(parts))),
                ])),
            ]).encoded
            var text = header + "\n"
            for line in chunk { text += line + "\n" }
            return PushBatch(batchId: batchId, replacementId: replacementId, part: part, parts: parts,
                             recordCount: chunk.count, body: Data(text.utf8))
        }
    }
}

// MARK: - Capabilities, acknowledgements, endpoint policy

public struct PushCapabilities: Equatable, Sendable {
    public let protocolVersion: String
    public let receiverStateId: String
    public let streams: Set<String>
}

public enum PushProtocolError: Error, Equatable, Sendable {
    case invalidCapabilities(String)
    case invalidAcknowledgement(String)
}

public enum PushResponses {
    public static let maxCapabilityBytes = 16 * 1024

    public static func parseCapabilities(_ data: Data) throws -> PushCapabilities {
        guard data.count <= maxCapabilityBytes else { throw PushProtocolError.invalidCapabilities("response over 16 KiB") }
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw PushProtocolError.invalidCapabilities("not a JSON object")
        }
        guard obj["type"] as? String == "capabilities" else { throw PushProtocolError.invalidCapabilities("type is not capabilities") }
        guard let version = obj["protocolVersion"] as? String else { throw PushProtocolError.invalidCapabilities("missing protocolVersion") }
        guard version == PushBatchBuilder.protocolVersion else {
            throw PushProtocolError.invalidCapabilities("unsupported protocolVersion \(version)")
        }
        guard let state = obj["receiverStateId"] as? String, PushUUID.isCanonical(state) else {
            throw PushProtocolError.invalidCapabilities("receiverStateId is not a lowercase canonical UUID")
        }
        guard let list = obj["streams"] as? [Any] else { throw PushProtocolError.invalidCapabilities("missing streams") }
        let names = list.compactMap { $0 as? String }
        guard names.count == list.count else { throw PushProtocolError.invalidCapabilities("streams must be strings") }
        guard Set(names).count == names.count else { throw PushProtocolError.invalidCapabilities("duplicate stream") }
        if let unknown = names.first(where: { !PushStreamSpec.v1RegistryNames.contains($0) }) {
            throw PushProtocolError.invalidCapabilities("unknown stream \(unknown)")
        }
        return PushCapabilities(protocolVersion: version, receiverStateId: state, streams: Set(names))
    }

    /// Accept only an acknowledgement that matches the request exactly.
    public static func validateAcknowledgement(_ data: Data, batch: PushBatch, stream: String, deviceId: String) throws {
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw PushProtocolError.invalidAcknowledgement("not a JSON object")
        }
        func check(_ ok: Bool, _ what: String) throws { if !ok { throw PushProtocolError.invalidAcknowledgement(what) } }
        try check(obj["protocolVersion"] as? String == PushBatchBuilder.protocolVersion, "protocolVersion")
        try check(obj["batchId"] as? String == batch.batchId, "batchId")
        try check(obj["stream"] as? String == stream, "stream")
        try check(obj["deviceId"] as? String == deviceId, "deviceId")
        try check(obj.keys.contains("endCursor") && obj["endCursor"] is NSNull, "endCursor")
        let rows = (obj["acceptedRows"] as? Int) ?? (obj["acceptedRows"] as? NSNumber)?.intValue
        try check(rows == batch.recordCount, "acceptedRows")
        try check(obj["status"] as? String == "accepted", "status")
    }
}

public enum PushEndpointPolicy {
    public enum Verdict: Equatable, Sendable { case allowed, rejected(String) }

    /// HTTPS anywhere; plain HTTP only to a numeric loopback, RFC 1918, link-local or IPv6 ULA address.
    public static func check(_ url: URL) -> Verdict {
        guard let scheme = url.scheme?.lowercased(), let host = url.host, !host.isEmpty else {
            return .rejected("Enter a full URL, for example https://example.com/api/noop_push")
        }
        if url.user != nil || url.password != nil { return .rejected("Credentials in the URL are not allowed") }
        if url.fragment != nil { return .rejected("The URL must not contain a #fragment") }
        switch scheme {
        case "https": return .allowed
        case "http": return isPrivateLiteral(host) ? .allowed
            : .rejected("Plain http is only allowed to a private numeric IP address; use https")
        default: return .rejected("Only https (or http to a private IP address) is supported")
        }
    }

    static func isPrivateLiteral(_ rawHost: String) -> Bool {
        let host = rawHost.trimmingCharacters(in: CharacterSet(charactersIn: "[]")).lowercased()
        let octets = host.split(separator: ".", omittingEmptySubsequences: false)
        if octets.count == 4 {
            let v = octets.compactMap { s -> Int? in
                guard !s.isEmpty, s.count <= 3, s.allSatisfy(\.isNumber), let n = Int(s), n <= 255 else { return nil }
                return n
            }
            guard v.count == 4 else { return false }
            return v[0] == 127 || v[0] == 10 || (v[0] == 172 && (16...31).contains(v[1]))
                || (v[0] == 192 && v[1] == 168) || (v[0] == 169 && v[1] == 254)
        }
        guard host.contains(":"), host.allSatisfy({ $0.isHexDigit || $0 == ":" || $0 == "%" || $0.isLetter }) else { return false }
        let bare = host.split(separator: "%").first.map(String.init) ?? host
        if bare == "::1" { return true }
        let firstGroup = bare.split(separator: ":", omittingEmptySubsequences: false).first.map(String.init) ?? ""
        guard let g = UInt16(firstGroup, radix: 16) else { return false }
        return (g & 0xffc0) == 0xfe80 || (g & 0xfe00) == 0xfc00
    }
}
