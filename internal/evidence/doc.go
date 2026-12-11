// Package evidence implements Stage-1 evidence collection for the dVPN
// prototype. It is a collector, not an independent observer.
//
// Three roles stay separate on purpose:
//
//   - Collector (this package): accepts evidence that a node or the session
//     creator actively submits over HTTP. It authenticates the submitting
//     node with an application-layer Ed25519 request signature, persists the
//     evidence, and answers session queries. It never watches a network
//     interface and never sees payload or destination data.
//   - Independent Observer (internal/observer, another workstream): watches
//     OS interfaces. Nothing in this package performs observation or reads an
//     ExitMeter memory variable.
//   - Auditor (cmd/auditor): re-verifies the collected evidence with the
//     existing L1/receipt and exit-meter validation and compares it with the
//     session manifest. It does not trust the collector's word.
//
// Evidence records store only metadata and the signed evidence document:
// BatchReceipt, ExitMeter, SessionEvent or SessionEvidenceManifest. None of
// those documents carries an IP payload, a destination address or a payload
// key. Reports and store files carry no local filesystem path.
//
// Honest limits:
//   - A node can under-report evidence. Missing evidence is INCOMPLETE, not
//     proof of fraud.
//   - Two colluding parties can fabricate a consistent receipt chain; an
//     observer is required for physical-delivery claims.
//   - The collector can lose or drop evidence and survives only as long as its
//     store; without an external observer its records are not independent.
//   - Availability of the collector never gates forwarding: the data plane
//     does not import this package, and the uploader is best effort.
//
// The package is deliberately transport-agnostic: the same signed request
// format can be carried over HTTPS. TLS is recommended but is not the identity
// check; the Ed25519 request signature is.
package evidence
