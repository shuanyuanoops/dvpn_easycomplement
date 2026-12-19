// Package coverage measures how much of the evidence a session is supposed to
// produce was actually submitted, per (node, link, direction), and derives a
// per-node verified service volume for each direction.
//
// This package is deliberately a measurement layer only. A low coverage value
// is not proof that a node cheated, is not a slashing verdict, and never changes
// a settlement amount. It answers one narrower question: given the signed
// expectations in an OpenManifest and the signed actual ranges in one or more
// FinalManifests, which expected data sequences are backed by a valid,
// correctly bound, non-duplicate BatchReceipt that arrived before the deadline?
//
// # Expected unit
//
// One expected unit is one data sequence (one accepted frame) inside the union
// of the registered sequence ranges for a (link, direction). A BatchReceipt
// covers exactly the sequences set in its AcceptedBitmap, so valid counts are
// derived from bitmaps rather than from a batch count: a manifest range records
// a sequence span, not batch boundaries, and inferring a batch count from it
// would be an invention. InvalidCount counts submitted receipt documents, not
// sequences; it is diagnostics, not part of the coverage ratio.
//
// # Why the denominator is the union of both parties' ranges
//
// OpenManifest intentionally contains no expected batch count (see
// docs/GPT1.md section 4.2). The count must come from signed actual ranges.
// If the denominator used only one party's registered range, that party could
// shrink its registration after the fact and raise its own coverage. Compute
// therefore merges every accepted FinalManifest range for the same
// (link, direction) into a union before counting expected sequences. Supplying
// only one party's registration is still a caller-side trust assumption; the
// report records that limitation.
//
// # What counts as valid evidence
//
// Receipts whose Session or Epoch do not match the audited session are filtered
// out and counted in FilteredReceipts; a shared ledger may legitimately contain
// other sessions, and that is not an accusation. After that scope filter, a
// BatchReceipt is valid only when all of the following hold:
//
//   - the receipt structure, bitmap/byte arithmetic and epoch-bound BatchID are
//     valid (linkmeter.BatchReceipt.Validate);
//   - both the receiver signature and the sender countersignature verify
//     (linkmeter.VerifyBatchBoth);
//   - Session, FlowID, Epoch, LinkID and Direction match the OpenManifest, and
//     the Sender/Receiver keys match the manifest's sender_receiver_mapping;
//   - it was submitted at or before EvidenceDeadline + Policy.GraceSeconds
//     (Submission.SubmittedAt, or Receipt.CreatedAtTime() when the collector time is
//     unavailable; the report records which source was used);
//   - it is not a duplicate of a document already counted, and it does not reuse
//     a BatchID or a sequence already covered by a different document;
//   - every accepted sequence lies inside the union of registered ranges.
//
// # Statuses and precedence
//
// Each cell (node, link, direction) has one of:
//
//   - AUDIT_INCOMPLETE: the input cannot support a measurement (untrusted or
//     missing manifest, no registered range, a manifest mapping that does not
//     resolve to a key, a range above the audit bound, or an invalid final
//     manifest in the input set);
//   - INVALID_EVIDENCE: at least one submitted receipt for the cell failed
//     validation (bad signature, wrong binding, late, out of range, duplicate
//     batch id with a different body, or sequence overlap);
//   - EVIDENCE_PENDING: the deadline (plus grace) has not passed yet and fewer
//     than ExpectedCount sequences are covered; MissingCount deliberately stays
//     zero before the deadline;
//   - MISSING_EVIDENCE: the deadline has passed and at least one expected
//     sequence has no valid receipt;
//   - EVIDENCE_COMPLETE: every expected sequence is covered by valid evidence.
//
// Node and report summaries additionally emit INSUFFICIENT_COVERAGE when their
// aggregate CoverageBPS is below Policy.MinCoverageBPS (default 10000, i.e.
// full coverage). This separates the per-link diagnosis (MISSING_EVIDENCE) from
// the policy-level summary (INSUFFICIENT_COVERAGE). A node with no incident link
// in a direction is NOT_APPLICABLE for that direction.
//
// # Verified service volume
//
// Per node and direction, VerifiedServiceVolume is an aggregate measurement of
// downstream-confirmed wire bytes across all incident links of that direction.
// It is not the per-Link settlement input: nodesettle.Build selects the Cell
// matching the Grant's (Node, Link, Direction) scope instead.
//
//   - when the node is the sender on an outgoing link in that direction, it is
//     the sum of AcceptedBytes from valid receipts for those links
//     ("downstream_receipt");
//   - the terminal receiver of a direction (the exit for FORWARD, the client for
//     REVERSE) has no downstream receipt in that direction, so its volume is the
//     sum of AcceptedBytes from valid receipts on its incoming link(s)
//     ("terminal_receiver_receipt");
//   - otherwise zero ("none").
//
// SenderVerifiedBytes and ReceiverVerifiedBytes are reported separately so a
// caller can see both sides. This value is not a payment authorization: the
// existing grant/claim/chaind settlement rules still decide amounts.
package coverage
