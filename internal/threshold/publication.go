package threshold

// OutputRecord is one decrypted participant public key. Client distinguishes
// the functional client class from a relay class; it is not a participant ID.
type OutputRecord struct {
	Pub    []byte `json:"pub"`
	Client bool   `json:"client,omitempty"`
}

// ASPartialSet is one AS's partial decryptions for a whole batch, in batch
// order. It contains only public points (s_i*C1_j), never the AS's scalar.
type ASPartialSet struct {
	Index  uint32             `json:"index"`
	Shares []*SubmissionShare `json:"shares"`
}

// PublicationBatch records one shuffled batch: the exact shuffle input and
// output sequences, the Neff proof, the AS partial decryptions used, and the
// decrypted public keys. A batch of one submission is not shuffle-able and is
// recorded with Shuffled=false and Proof empty.
type PublicationBatch struct {
	Name      string         `json:"name"`
	Inputs    []*Submission  `json:"inputs"`
	Outputs   []*Submission  `json:"outputs"`
	Proof     []byte         `json:"proof,omitempty"`
	Shuffled  bool           `json:"shuffled"`
	Decrypted []OutputRecord `json:"decrypted"`
	Partials  []ASPartialSet `json:"partials"`
}

// Publication is the public evidence bundle written by matrixlab publish and
// checked by cmd/verifier. It carries the public DKG, the shuffle transcripts,
// the AS partial decryptions (each chunk with its Chaum-Pedersen DLEQ proof) and
// the decrypted output list. It never carries a DKG private share.
//
// cmd/verifier checks every DLEQ against the AS's Feldman public share and the
// exact submission before combining, so a malicious AS cannot substitute points
// that make the Lagrange combination an attacker-chosen plaintext.
type Publication struct {
	Format       string             `json:"format"`
	DKG          PublicDKG          `json:"dkg"`
	Batches      []PublicationBatch `json:"batches"`
	Outputs      []OutputRecord     `json:"outputs"`
	MatrixSHA256 string             `json:"matrix_sha256"`
}
