package com.noop.ble

import com.noop.data.PairedDeviceRow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Which device a live link's samples belong to (#1881) — the ORACLE for the Swift twin
 * `SourceIdentityTests`, asserting the same inputs and the same answers on both platforms.
 *
 * The reported failure is the first case here: with an Oura ring active and a WHOOP merely paired, a
 * WHOOP connection filed 770 `stepSample` and 770 `gravitySample` rows under the ring's id. A ring has
 * no pedometer and no accelerometer, so 100% of those rows were misattributed — and because `hrSample`
 * is written by both paths under one id, contamination there cannot be separated after the fact.
 */
class SourceIdentityTest {

    private fun row(id: String, brand: String, peripheralId: String?, status: String = "paired") =
        PairedDeviceRow(
            id = id, brand = brand, model = "m", nickname = null, peripheralId = peripheralId,
            sourceKind = "liveBLE", capabilities = "hr", status = status, addedAt = 0L, lastSeenAt = 0L,
        )

    private val ring = row("oura-abc", "Oura", "AA:BB:CC:DD:EE:01")
    private val strap = row("whoop-123", "WHOOP", "AA:BB:CC:DD:EE:02")

    /** The reported bug: the ring is active, the STRAP connected, so the strap's id must win. */
    @Test
    fun `a strap connecting while a ring is active is attributed to the strap`() {
        assertEquals("whoop-123",
            SourceIdentity.resolve("AA:BB:CC:DD:EE:02", listOf(ring, strap), currentId = "oura-abc"))
    }

    /**
     * The legacy single-WHOOP path, and the reason this returns null rather than guessing: the seeded row
     * has not adopted an address yet. The coordinator adopts one on this same connect, so the NEXT connect
     * resolves — and until then the id stays exactly what it is today.
     */
    @Test
    fun `an unadopted row leaves the id alone`() {
        val legacy = row(WhoopBleClient.DEFAULT_DEVICE_ID, "WHOOP", null)
        assertNull(SourceIdentity.resolve("AA:BB:CC:DD:EE:02", listOf(legacy),
            currentId = WhoopBleClient.DEFAULT_DEVICE_ID))
    }

    /** No row carries this address — an unknown strap must never claim an existing device's id. */
    @Test
    fun `an unknown address leaves the id alone`() {
        assertNull(SourceIdentity.resolve("FF:FF:FF:FF:FF:FF", listOf(ring, strap), currentId = "oura-abc"))
    }

    /**
     * The inverse of the bug. If a non-WHOOP row somehow matches, re-pointing the WHOOP path's id at it
     * would file strap samples under a ring — which is exactly what #1881 reports, arrived at from the
     * other direction.
     */
    @Test
    fun `a non-WHOOP match never claims the strap's samples`() {
        assertNull(SourceIdentity.resolve("AA:BB:CC:DD:EE:01", listOf(ring, strap), currentId = "whoop-123"))
    }

    /** Already correct — the common path — must not write. */
    @Test
    fun `an id already correct resolves to nothing`() {
        assertNull(SourceIdentity.resolve("AA:BB:CC:DD:EE:02", listOf(ring, strap), currentId = "whoop-123"))
    }

    /** Neither OS guarantees the case of a UUID string or a MAC, and old rows may carry either. */
    @Test
    fun `address matching is case-insensitive`() {
        assertEquals("whoop-123",
            SourceIdentity.resolve("aa:bb:cc:dd:ee:02", listOf(ring, strap), currentId = "oura-abc"))
    }

    /** A blank address is a missing address, not a wildcard that matches a blank stored value. */
    @Test
    fun `a blank address leaves the id alone`() {
        val blank = row("whoop-blank", "WHOOP", "")
        assertNull(SourceIdentity.resolve("", listOf(blank), currentId = "oura-abc"))
        assertNull(SourceIdentity.resolve(null, listOf(blank), currentId = "oura-abc"))
        // Whitespace is blank on both platforms — the Swift twin was aligned to this.
        val spaces = row("whoop-spaces", "WHOOP", "   ")
        assertNull(SourceIdentity.resolve("   ", listOf(spaces), currentId = "oura-abc"))
    }

    /** The legacy id is a WHOOP by id even though its brand was never guaranteed. */
    @Test
    fun `the legacy row counts as a WHOOP`() {
        val legacy = row(WhoopBleClient.DEFAULT_DEVICE_ID, "", "AA:BB:CC:DD:EE:03")
        assertEquals(WhoopBleClient.DEFAULT_DEVICE_ID,
            SourceIdentity.resolve("AA:BB:CC:DD:EE:03", listOf(legacy), currentId = "oura-abc"))
    }

    /**
     * A removed-then-re-added strap leaves its archived row holding the same peripheral as the new active
     * row. The archived row must not capture the link, whichever order the registry lists them in.
     */
    @Test
    fun `an archived row sharing the peripheral never captures the link`() {
        val archived = row("my-whoop", "WHOOP", "A7AB-UUID", status = "archived")
        val active = row("whoop-4C0", "WHOOP", "A7AB-UUID", status = "active")
        assertNull(SourceIdentity.resolve("a7ab-uuid", listOf(archived, active), currentId = "whoop-4C0"))
        assertEquals("whoop-4C0",
            SourceIdentity.resolve("A7AB-UUID", listOf(archived, active), currentId = "my-whoop"))
    }

    /** With no live row on that peripheral, the archived row still resolves exactly as before. */
    @Test
    fun `an archived row alone still resolves`() {
        val archived = row("whoop-old", "WHOOP", "AA:BB:CC:DD:EE:09", status = "archived")
        assertEquals("whoop-old",
            SourceIdentity.resolve("AA:BB:CC:DD:EE:09", listOf(ring, archived), currentId = "oura-abc"))
    }
}
