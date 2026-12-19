// Package receiptstate implements the P2 receipt refusal state machine from
// docs/GPT1.md §0.3: every expected data sequence of one session/epoch gets
// exactly one state, and only sequences backed by an on-time, dual-signed batch
// receipt count as verified.
//
// # The state machine
//
// For one (Session, Link, Direction, SequenceRange) the package assigns one of:
//
//	EXPECTED          no evidence yet, and deadline+grace has not passed
//	CONFIRMED         valid dual-signed receipt, on time, inside actual_ranges
//	MISSING_RECEIVER  no receiver-signed receipt accepts this sequence
//	UNCOUNTERSIGNED   the receiver signed this sequence, the sender did not countersign
//	CONFLICT          different signed bodies claim this sequence
//	LATE              valid receiver/dual evidence was created after deadline+grace
//
// EXPECTED is the only non-final pre-deadline state: before deadline+grace the
// evidence window is still open, so an absence is not yet a missing receipt.
// Once the window closes the same absence becomes MISSING_RECEIVER. A half
// receipt is reported as UNCOUNTERSIGNED even before the window closes, because
// the receiver's signed statement already exists; the sender can still complete
// it, and the volume stays HELD either way.
//
// MISSING_RECEIVER and UNCOUNTERSIGNED are deliberately separate: they place
// the missing evidence on different parties. They are never merged into one
// failure count.
//
// # What the report does not do
//
// This is an evidence-gap report. A missing or unconfirmed sequence produces
// zero verified bytes. It is never a slashing conclusion, never evidence of
// malice, and never an input to proportional payment: the report describes the
// part of the expected volume that is HELD because its receipt evidence is
// incomplete or contradictory. It also does not claim that any packet reached
// the public destination.
//
// # Verified volume
//
// A BatchReceipt declares one aggregate AcceptedBytes for the frames its
// bitmap accepts; it has no per-frame byte field. To attribute volume to a
// sequence, Build allocates the receipt's AcceptedBytes evenly over its
// accepted sequences (the first AcceptedBytes%frames sequences get one extra
// byte). The allocation is arithmetic over a signed total, not a per-frame
// measurement, and exists only so the report can group contiguous sequences
// without dropping or inventing bytes. Totals therefore reconcile: if every
// accepted sequence of an on-time dual receipt is CONFIRMED, the report
// attributes exactly AcceptedBytes for it.
//
// # Conflict precedence
//
// CONFLICT wins over every other state for a sequence. Two distinct signed
// bodies (the claim identity is the body with SenderSignature cleared, so a
// half receipt and its countersigned dual are the same claim) conflict when
// they reuse one BatchID or when their declared sequence ranges overlap.
// Overlap is judged on the declared FirstSeq..LastSeq window, not only on the
// accepted bitmap: two batches claiming the same window are a double claim even
// if their bitmaps disagree about which frames arrived. Conflicting claim
// volume is reported as unconfirmed (an upper bound), never as verified.
//
// # Expected sequences
//
// Expected pairs come from the OpenManifest's ExpectedPairs(). Expected
// sequences come from the union of the FinalManifests' actual_ranges for the
// matching (link, direction). When no range is supplied for an expected pair,
// Build reports an audit gap instead of inventing a range: an unaudited pair
// must not silently contribute a denominator or a zero.
package receiptstate
