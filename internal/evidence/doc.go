// Package evidence implements Stage-1 evidence collection for the dVPN
// prototype.
//
// Two roles stay separate on purpose:
//
//   - Collector (this package): accepts evidence that a node or the session
//     creator actively submits over HTTP. It authenticates the submitting
//     node with an application-layer Ed25519 request signature, persists the
//     evidence, and answers session queries. It never watches a network
//     interface and never sees payload or destination data.
//   - Auditor (cmd/auditor): re-verifies the collected evidence with the
//     existing L1/receipt validation and compares it with the session
//     manifest. It does not trust the collector's word.
//
// Evidence records store only metadata and the signed evidence document:
// BatchReceipt, SessionEvent or SessionEvidenceManifest. None of those
// documents carries an IP payload, a destination address or a payload key.
// Reports and store files carry no local filesystem path.
//
// Honest limits:
//   - A node can under-report evidence. Missing evidence is INCOMPLETE, not
//     proof of fraud.
//   - Two colluding parties can fabricate a consistent receipt chain;
//     independent physical-delivery evidence is out of scope.
//   - The collector can lose or drop evidence and survives only as long as its
//     store; its records are not independent of the submitting participants.
//   - Availability of the collector never gates forwarding: the data plane
//     does not import this package, and the uploader is best effort.
//
// The package is deliberately transport-agnostic: the same signed request
// format can be carried over HTTPS. TLS is recommended but is not the identity
// check; the Ed25519 request signature is.
package evidence
