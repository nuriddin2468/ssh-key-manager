package dev.sshkeymanager.android.ui

/**
 * A count from the core as an `Int` for plurals and formats: one past
 * `Int.MAX_VALUE` (another device can say any number) stays the largest,
 * never negative.
 */
fun UInt.toCount(): Int = if (this > Int.MAX_VALUE.toUInt()) Int.MAX_VALUE else toInt()

/** `this + other`, kept at `UInt.MAX_VALUE` rather than wrapping round. */
fun UInt.plusSaturating(other: UInt): UInt = if (this > UInt.MAX_VALUE - other) UInt.MAX_VALUE else this + other
