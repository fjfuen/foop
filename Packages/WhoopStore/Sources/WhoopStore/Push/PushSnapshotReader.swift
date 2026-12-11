import Foundation
import GRDB

/// Reads the mutable horizon of the replace-window streams for the self-hosted push (docs/PUSH_PROTOCOL.md).
/// Every query names its columns from `PushStreamSpec`; nothing is exported by reflection or `SELECT *`.
public enum PushSnapshotReader {
    /// Every `deviceId` with at least one row of a replace-window stream inside the horizon.
    public static func deviceIds(_ db: Database, horizon: PushHorizon) throws -> Set<String> {
        guard let first = horizon.days.first, let last = horizon.days.last, let end = horizon.nextDay(last),
              let ts = horizon.startTsBounds else { return [] }
        var ids = Set<String>()
        for spec in PushStreamSpec.replaceWindow {
            let sql: String
            let args: StatementArguments
            switch spec.selector {
            case .day:
                sql = "SELECT DISTINCT deviceId FROM \(spec.table) WHERE day >= ? AND day < ?"
                args = [first, end]
            case .startTs:
                sql = "SELECT DISTINCT deviceId FROM \(spec.table) WHERE startTs >= ? AND startTs < ?"
                args = [ts.0, ts.1]
            }
            for id in try String.fetchAll(db, sql: sql, arguments: args) { ids.insert(id) }
        }
        return ids
    }

    /// The horizon's rows of one stream for one device, projected to the registry and sorted by natural
    /// key. A row whose protocol-required column is NULL is skipped (it cannot be represented on the wire).
    public static func records(_ db: Database, spec: PushStreamSpec, deviceId: String,
                               horizon: PushHorizon) throws -> [PushRecord] {
        guard let first = horizon.days.first, let last = horizon.days.last, let end = horizon.nextDay(last),
              let ts = horizon.startTsBounds else { return [] }
        let local = (spec.keys + spec.data).filter { !$0.absentLocally }
        let columns = local.map { "\"\($0.name)\"" }.joined(separator: ", ")
        let sql: String
        let args: StatementArguments
        switch spec.selector {
        case .day:
            sql = "SELECT \(columns) FROM \(spec.table) WHERE deviceId = ? AND day >= ? AND day < ?"
            args = [deviceId, first, end]
        case .startTs:
            sql = "SELECT \(columns) FROM \(spec.table) WHERE deviceId = ? AND startTs >= ? AND startTs < ?"
            args = [deviceId, ts.0, ts.1]
        }
        var out: [PushRecord] = []
        rows: for row in try Row.fetchAll(db, sql: sql, arguments: args) {
            func value(_ col: PushColumn) -> PushJSON {
                if col.absentLocally { return .null }
                return convert(row[col.name] as DatabaseValue, kind: col.kind)
            }
            var key: [(String, PushJSON)] = []
            var data: [(String, PushJSON)] = []
            for col in spec.keys {
                let v = value(col)
                if col.required, v == .null { continue rows }
                key.append((col.name, v))
            }
            for col in spec.data {
                let v = value(col)
                if col.required, v == .null { continue rows }
                data.append((col.name, v))
            }
            let day: String
            switch spec.selector {
            case .day:
                guard case .string(let d)? = key.first?.1 else { continue rows }
                day = d
            case .startTs:
                guard case .int(let t)? = key.first?.1 else { continue rows }
                day = horizon.dayString(forUnixSeconds: t)
            }
            out.append(PushRecord(key: key, data: data, day: day))
        }
        return out.sorted(by: PushRecord.keyOrder)
    }

    /// Map a stored SQLite value onto the registry's wire type.
    static func convert(_ dbValue: DatabaseValue, kind: PushColumnKind) -> PushJSON {
        switch dbValue.storage {
        case .null, .blob:
            return .null
        case .int64(let i):
            switch kind {
            case .int: return .int(i)
            case .double: return .double(Double(i))
            case .bool: return .bool(i != 0)
            case .text: return .string(String(i))
            }
        case .double(let d):
            switch kind {
            case .int: return d.isFinite && d == d.rounded() ? .int(Int64(d)) : .null
            case .double: return d.isFinite ? .double(d) : .null
            case .bool: return .bool(d != 0)
            case .text: return .string("\(d)")
            }
        case .string(let s):
            switch kind {
            case .text: return .string(s)
            case .int: return Int64(s).map { .int($0) } ?? .null
            case .double: return Double(s).flatMap { $0.isFinite ? .double($0) : nil } ?? .null
            case .bool: return .bool(s == "1" || s.lowercased() == "true")
            }
        }
    }
}
