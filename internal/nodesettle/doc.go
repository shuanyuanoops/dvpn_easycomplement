// Package nodesettle implements the node-scoped settlement report used to pay
// one relay on one directed link. It is deliberately a separate report type
// from linkmeter.AuditReport: an exit settlement report covers all three
// forward links and requires PaidBytes == Totals.Bytes, while a relay only
// serves one segment, so its verified bytes are necessarily smaller than the
// path total. Reusing the exit report shape would either be rejected by
// linkmeter.AuditReport.CheckConsistency or force that invariant to be weakened.
//
// # What the report states
//
// A Report is the auditor's signed statement that, for one
//
//	(session, client, node, epoch, direction)
//
// the node is downstream-confirmed to have carried VerifiedBytes wire bytes /
// VerifiedPackets frames on the named links. "Downstream-confirmed" means: a
// valid dual-signed BatchReceipt exists for that link and direction, the node
// holds the sender role on that link (or the receiver role when the node is the
// terminal endpoint of the direction), and the receipt's accepted wire bytes
// are summed. The report does not attest that any destination received a
// packet, that a destination application responded, or that the path worked
// end to end. Those facts are not observable by a relay and are not claimed.
//
// # Bindings
//
// The report binds more than the minimum identity fields so chaind can fail
// closed without the raw ledger:
//
//   - Session / Client / Node / Epoch / Direction identify the settlement;
//   - GrantHash / ClaimHash bind the client-signed grant and node-signed claim
//     that authorized and claimed this service volume;
//   - LinkIDs + Links bind the exact directed links, their sender/receiver
//     public keys, and the per-link accepted bytes/frames;
//   - ReceiptHashes bind the exact dual-signed receipts the auditor counted;
//   - CoverageBPS records how much of the registered evidence range was valid,
//     so a partial (discounted) measurement is visible rather than hidden.
//
// # Trust boundary
//
// The auditor signs a measurement, not a verdict. A low coverage value is not a
// slashing verdict and missing receipt evidence is not, by itself, proof that a
// relay is malicious. The report only authorizes payment of the verified
// portion. The existing grant/claim/audit rules for the exit settlement are
// unchanged and remain the only path that pays the exit.
package nodesettle
