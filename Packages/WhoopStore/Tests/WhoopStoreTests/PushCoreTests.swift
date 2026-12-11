import XCTest
import GRDB
@testable import WhoopStore

/// The Apple self-hosted push core (docs/PUSH_PROTOCOL.md). Expected hashes and ids were computed
/// independently with Python's hashlib, not by this implementation.
final class PushCoreTests: XCTestCase {

    // MARK: SHA-256 / derived ids

    func testSHA256KnownVectors() {
        XCTAssertEqual(PushSHA256.hex(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        XCTAssertEqual(PushSHA256.hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        XCTAssertEqual(PushSHA256.hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
                       "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
        XCTAssertEqual(PushSHA256.hex(String(repeating: "a", count: 1000)),
                       "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3")
    }

    func testDerivedUUIDIsStableAndCanonical() {
        XCTAssertEqual(PushUUID.derived("noop"), "f4d96024-7b7a-89c1-9f3d-cd5361b6dca9")
        XCTAssertTrue(PushUUID.isCanonical(PushUUID.derived("anything")))
        XCTAssertFalse(PushUUID.isCanonical("F4D96024-7B7A-89C1-9F3D-CD5361B6DCA9"))
        XCTAssertFalse(PushUUID.isCanonical("not-a-uuid"))
    }

    // MARK: JSON

    func testCompactOrderedJSON() {
        let v = PushJSON.object([("b", .int(1)), ("a", .double(38.96)), ("n", .null), ("t", .bool(true)),
                                 ("s", .string("q\"\\\n\u{1}é")), ("whole", .double(60))])
        XCTAssertEqual(v.encoded, #"{"b":1,"a":38.96,"n":null,"t":true,"s":"q\"\\\n\u0001é","whole":60}"#)
        XCTAssertEqual(PushJSON.double(.nan).encoded, "null")
    }

    // MARK: Horizon / planning

    private let chicago = TimeZone(identifier: "America/Chicago")!
    /// 2026-12-10 12:00 in Chicago.
    private var noon: Date { Date(timeIntervalSince1970: 1_796_925_600) }

    func testHorizonIsFourteenLocalDaysEndingToday() {
        let h = PushHorizon(now: noon, timeZone: chicago)
        XCTAssertEqual(h.days.count, 14)
        XCTAssertEqual(h.days.first, "2026-11-27")
        XCTAssertEqual(h.days.last, "2026-12-10")
        XCTAssertEqual(h.midnight("2026-12-10"), 1_796_882_400)   // 06:00Z
        XCTAssertEqual(h.nextDay("2026-12-10"), "2026-12-11")
        XCTAssertEqual(h.dayString(forUnixSeconds: 1_796_882_399), "2026-12-09")
    }

    private func sleep(_ start: Int64, end: Int64, eff: Double, h: PushHorizon) -> PushRecord {
        PushRecord(key: [("startTs", .int(start))],
                   data: [("endTs", .int(end)), ("efficiency", .double(eff))],
                   day: h.dayString(forUnixSeconds: start))
    }

    func testPlannerSendsFullBaselineThenOnlyChangedRun() {
        let h = PushHorizon(now: noon, timeZone: chicago)
        let a = sleep(1_796_869_000, end: 1_796_893_000, eff: 0.9, h: h)   // 12-09 evening
        let current = PushWindowPlanner.dayHashes(records: [a], horizon: h)
        XCTAssertEqual(PushWindowPlanner.plan(current: current, stored: [:], horizon: h),
                       PushWindowPlan(firstDay: "2026-11-27", lastDay: "2026-12-10"), "fresh destination = baseline")
        XCTAssertNil(PushWindowPlanner.plan(current: current, stored: current, horizon: h))
        let edited = PushWindowPlanner.dayHashes(records: [sleep(1_796_869_000, end: 1_796_893_000, eff: 0.8, h: h)],
                                                 horizon: h)
        XCTAssertEqual(PushWindowPlanner.plan(current: edited, stored: current, horizon: h),
                       PushWindowPlan(firstDay: "2026-12-09", lastDay: "2026-12-09"))
        let deleted = PushWindowPlanner.dayHashes(records: [], horizon: h)
        XCTAssertEqual(PushWindowPlanner.plan(current: deleted, stored: current, horizon: h),
                       PushWindowPlan(firstDay: "2026-12-09", lastDay: "2026-12-09"), "now-empty day is a change")
    }

    func testBatchHeaderAndRecordsForStartTsWindow() throws {
        let h = PushHorizon(now: noon, timeZone: chicago)
        let recs = [sleep(1_796_869_000, end: 1_796_893_000, eff: 0.9, h: h)]
        let batches = try XCTUnwrap(PushBatchBuilder.build(
            spec: .sleepSession, sourceId: "3a3486dd-5030-4e17-a00d-a781399890f9", deviceId: "dev-noop",
            plan: PushWindowPlan(firstDay: "2026-12-09", lastDay: "2026-12-09"), horizon: h, records: recs))
        XCTAssertEqual(batches.count, 1)
        let lines = String(decoding: batches[0].body, as: UTF8.self).split(separator: "\n", omittingEmptySubsequences: false)
        XCTAssertEqual(lines.count, 3, "header, one record, trailing LF")
        XCTAssertEqual(lines.last, "")
        let header = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(lines[0].utf8)) as? [String: Any])
        XCTAssertEqual(header["type"] as? String, "batch")
        XCTAssertEqual(header["delivery"] as? String, "replace_window")
        XCTAssertEqual(header["recordCount"] as? Int, 1)
        XCTAssertTrue(header["startCursor"] is NSNull)
        let window = try XCTUnwrap(header["window"] as? [String: Any])
        XCTAssertEqual(window["selector"] as? String, "startTs")
        XCTAssertEqual(window["startInclusive"] as? Int, 1_796_796_000)
        XCTAssertEqual(window["endExclusive"] as? Int, 1_796_882_400)
        XCTAssertEqual(window["part"] as? Int, 1)
        XCTAssertEqual(window["parts"] as? Int, 1)
        XCTAssertEqual(String(lines[1]), #"{"type":"record","key":{"startTs":1796869000},"data":{"endTs":1796893000,"efficiency":0.9}}"#)
        // Retrying the same content reproduces the same ids.
        let again = try XCTUnwrap(PushBatchBuilder.build(
            spec: .sleepSession, sourceId: "3a3486dd-5030-4e17-a00d-a781399890f9", deviceId: "dev-noop",
            plan: PushWindowPlan(firstDay: "2026-12-09", lastDay: "2026-12-09"), horizon: h, records: recs))
        XCTAssertEqual(again[0].batchId, batches[0].batchId)
        XCTAssertEqual(again[0].body, batches[0].body)
    }

    func testEmptyWindowIsOneZeroRecordPart() throws {
        let h = PushHorizon(now: noon, timeZone: chicago)
        let batches = try XCTUnwrap(PushBatchBuilder.build(
            spec: .dailyMetric, sourceId: "s", deviceId: "d",
            plan: PushWindowPlan(firstDay: "2026-12-01", lastDay: "2026-12-02"), horizon: h, records: []))
        XCTAssertEqual(batches.count, 1)
        XCTAssertEqual(batches[0].recordCount, 0)
        let header = String(decoding: batches[0].body, as: UTF8.self)
        XCTAssertTrue(header.contains(#""startInclusive":"2026-12-01","endExclusive":"2026-12-03""#))
    }

    func testLargeReplacementIsSplitIntoBoundedParts() throws {
        let h = PushHorizon(now: noon, timeZone: chicago)
        let recs = (0..<12_001).map { i in
            PushRecord(key: [("startTs", .int(1_796_800_000 + Int64(i))), ("sport", .string("run"))],
                       data: [("endTs", .int(1_796_900_000)), ("source", .string("noop"))], day: "2026-12-09")
        }
        let batches = try XCTUnwrap(PushBatchBuilder.build(
            spec: .workout, sourceId: "s", deviceId: "d",
            plan: PushWindowPlan(firstDay: "2026-12-09", lastDay: "2026-12-09"), horizon: h, records: recs))
        XCTAssertEqual(batches.map(\.recordCount), [5_000, 5_000, 2_001])
        XCTAssertEqual(Set(batches.map(\.replacementId)).count, 1)
        XCTAssertEqual(Set(batches.map(\.batchId)).count, 3)
        XCTAssertTrue(batches.allSatisfy { $0.parts == 3 })
    }

    func testKeyOrderIsNumericThenUTF8Bytes() {
        func w(_ ts: Int64, _ sport: String) -> PushRecord {
            PushRecord(key: [("startTs", .int(ts)), ("sport", .string(sport))], data: [], day: "x")
        }
        let sorted = [w(10, "b"), w(9, "z"), w(10, "B"), w(10, "a")].sorted(by: PushRecord.keyOrder)
        XCTAssertEqual(sorted.map(\.line), [w(9, "z"), w(10, "B"), w(10, "a"), w(10, "b")].map(\.line))
    }

    // MARK: Responses

    func testCapabilitiesValidation() throws {
        let ok = #"{"type":"capabilities","protocolVersion":"1.0","receiverStateId":"5fc7b9a0-8055-4e49-a308-3a290f98d81a","streams":["dailyMetric","workout"],"extra":1}"#
        let caps = try PushResponses.parseCapabilities(Data(ok.utf8))
        XCTAssertEqual(caps.streams, ["dailyMetric", "workout"])
        for bad in [
            #"{"type":"capabilities","protocolVersion":"2.0","receiverStateId":"5fc7b9a0-8055-4e49-a308-3a290f98d81a","streams":[]}"#,
            #"{"type":"capabilities","protocolVersion":"1.0","receiverStateId":"5FC7B9A0-8055-4E49-A308-3A290F98D81A","streams":[]}"#,
            #"{"type":"capabilities","protocolVersion":"1.0","receiverStateId":"5fc7b9a0-8055-4e49-a308-3a290f98d81a","streams":["bogus"]}"#,
            #"{"type":"capabilities","protocolVersion":"1.0","receiverStateId":"5fc7b9a0-8055-4e49-a308-3a290f98d81a","streams":["workout","workout"]}"#,
            #"{"protocolVersion":"1.0","receiverStateId":"5fc7b9a0-8055-4e49-a308-3a290f98d81a","streams":[]}"#,
            "[]",
        ] {
            XCTAssertThrowsError(try PushResponses.parseCapabilities(Data(bad.utf8)), bad)
        }
    }

    func testAcknowledgementMustMatchExactly() throws {
        let h = PushHorizon(now: noon, timeZone: chicago)
        let batch = try XCTUnwrap(PushBatchBuilder.build(
            spec: .dailyMetric, sourceId: "s", deviceId: "d",
            plan: PushWindowPlan(firstDay: "2026-12-10", lastDay: "2026-12-10"), horizon: h, records: []))[0]
        func ack(_ over: [String: Any]) -> Data {
            var o: [String: Any] = ["protocolVersion": "1.0", "batchId": batch.batchId, "stream": "dailyMetric",
                                    "deviceId": "d", "endCursor": NSNull(), "acceptedRows": 0, "status": "accepted"]
            for (k, v) in over { o[k] = v }
            return try! JSONSerialization.data(withJSONObject: o)
        }
        XCTAssertNoThrow(try PushResponses.validateAcknowledgement(ack([:]), batch: batch, stream: "dailyMetric", deviceId: "d"))
        for over: [String: Any] in [["batchId": "x"], ["acceptedRows": 1], ["status": "pending"], ["stream": "workout"],
                                    ["deviceId": "e"], ["protocolVersion": "1.1"], ["endCursor": ["rowId": 1]]] {
            XCTAssertThrowsError(try PushResponses.validateAcknowledgement(ack(over), batch: batch, stream: "dailyMetric", deviceId: "d"))
        }
    }

    func testEndpointPolicy() {
        func v(_ s: String) -> PushEndpointPolicy.Verdict { PushEndpointPolicy.check(URL(string: s)!) }
        XCTAssertEqual(v("https://ha.example.com/api/noop_push"), .allowed)
        XCTAssertEqual(v("http://192.168.1.20:8123/api/noop_push"), .allowed)
        XCTAssertEqual(v("http://10.0.0.5/api/noop_push"), .allowed)
        XCTAssertEqual(v("http://[fd12:3456::1]:8123/x"), .allowed)
        XCTAssertNotEqual(v("http://homeassistant.local:8123/api/noop_push"), .allowed)
        XCTAssertNotEqual(v("http://8.8.8.8/api"), .allowed)
        XCTAssertNotEqual(v("http://172.32.0.1/api"), .allowed)
        XCTAssertNotEqual(v("ftp://192.168.1.2/x"), .allowed)
        XCTAssertNotEqual(v("https://user:pw@ha.example.com/x"), .allowed)
    }

    // MARK: Snapshot reader against the real schema

    func testSnapshotReaderProjectsRegistryColumnsInKeyOrder() throws {
        let dbq = try DatabaseQueue()
        try WhoopStore.makeMigrator().migrate(dbq)
        let h = PushHorizon(now: noon, timeZone: chicago)
        try dbq.write { db in
            try db.execute(sql: "INSERT INTO dailyMetric (deviceId, day, recovery, restingHr, avgSdnn) VALUES ('w-noop', '2026-12-10', 61.5, 52, 9.9)")
            try db.execute(sql: "INSERT INTO dailyMetric (deviceId, day, recovery) VALUES ('w-noop', '2026-11-01', 10)")
            try db.execute(sql: "INSERT INTO sleepSession (deviceId, startTs, endTs, userEdited) VALUES ('w-noop', 1796869000, 1796893000, 0)")
            try db.execute(sql: "INSERT INTO workout (deviceId, startTs, endTs, sport, source) VALUES ('w-noop', 1796800000, 1796803600, 'run', 'noop')")
        }
        try dbq.read { db in
            XCTAssertEqual(try PushSnapshotReader.deviceIds(db, horizon: h), ["w-noop"])
            let daily = try PushSnapshotReader.records(db, spec: .dailyMetric, deviceId: "w-noop", horizon: h)
            XCTAssertEqual(daily.count, 1, "2026-11-01 is outside the 14-day horizon")
            XCTAssertEqual(daily[0].day, "2026-12-10")
            XCTAssertEqual(daily[0].data.map { $0.0 }, PushStreamSpec.dailyMetric.data.map(\.name),
                           "registry columns only; avgSdnn is local-only and not exported")
            XCTAssertTrue(daily[0].line.contains(#""restingHr":52"#))
            XCTAssertTrue(daily[0].line.contains(#""recovery":61.5"#))
            let sleep = try PushSnapshotReader.records(db, spec: .sleepSession, deviceId: "w-noop", horizon: h)
            XCTAssertTrue(sleep[0].line.contains(#""userEdited":false"#))
            XCTAssertEqual(sleep[0].day, "2026-12-09")
            let workout = try PushSnapshotReader.records(db, spec: .workout, deviceId: "w-noop", horizon: h)
            XCTAssertTrue(workout[0].line.contains(#""routePolyline":null"#), "absent locally, sent as null")
        }
    }
}
