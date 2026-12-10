package threshold

import (
	"errors"
	"fmt"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
	"go.dedis.ch/kyber/v4/share/dkg/pedersen"
	"go.dedis.ch/kyber/v4/sign/schnorr"
)

// DKGResult is the outcome of a fresh Pedersen DKG. Shares is aligned with
// Nodes: Shares[i] belongs to Nodes[i] and its PriShare().I equals Nodes[i].Index.
//
// DKGResult contains every AS's private share because RunDKG is the in-process
// simulator/test driver: a setup command may briefly hold all shares so it can
// split them. It must immediately write a public-only artifact (SavePublic) and
// one file per AS (SaveShare); the publish path loads only PublicDKG and has no
// share-file input. A production deployment would replace RunDKG with a
// network DKG so that no single process ever assembles all shares.
type DKGResult struct {
	// Threshold is the number of shares needed for decryption.
	Threshold uint32

	// Nodes are the qualified AS public keys and indices.
	Nodes []dkg.Node

	// Commits is the Feldman commitment polynomial of the shared secret.
	// Commits[0] is the public threshold key Y.
	Commits []kyber.Point

	// PublicKey is the public threshold key Y = Commits[0].
	PublicKey kyber.Point

	// Shares holds the private key share of every AS.
	Shares []*dkg.DistKeyShare
}

// RunDKG runs a complete fresh Pedersen DKG for n AS nodes with the given
// threshold and returns every AS's DistKeyShare plus the public threshold key.
//
// The simulation performs the same three authenticated rounds as
// share/dkg/pedersen: deals, responses, and justifications if a complaint was
// raised. With honest nodes the justification round is empty. The returned
// shares are real Shamir shares over the edwards25519 scalar field; the public
// key is the constant Feldman commitment Commits[0].
func RunDKG(suite *edwards25519.SuiteEd25519, n int, threshold uint32) (*DKGResult, error) {
	if suite == nil {
		return nil, errors.New("threshold: nil suite")
	}
	if n < 2 {
		return nil, fmt.Errorf("threshold: need at least 2 nodes, got %d", n)
	}
	if threshold < 2 || threshold > uint32(n) {
		return nil, fmt.Errorf("threshold: invalid threshold %d for %d nodes", threshold, n)
	}

	// Long-term authenticated identities of the AS nodes.
	longterms := make([]kyber.Scalar, n)
	nodes := make([]dkg.Node, n)
	for i := 0; i < n; i++ {
		longterms[i] = suite.Scalar().Pick(suite.RandomStream())
		nodes[i] = dkg.Node{
			Index:  uint32(i),
			Public: suite.Point().Mul(longterms[i], nil),
		}
	}

	// Every AS must use the same nonce and authentication scheme; otherwise
	// the DKG packets are rejected as replays or invalid signatures.
	nonce := dkg.GetNonce()
	auth := schnorr.NewScheme(suite)

	generators := make([]*dkg.DistKeyGenerator, n)
	for i := 0; i < n; i++ {
		cfg := &dkg.Config{
			Suite:     suite,
			Longterm:  longterms[i],
			NewNodes:  nodes,
			Threshold: threshold,
			Nonce:     nonce,
			Auth:      auth,
			FastSync:  true,
		}
		gen, err := dkg.NewDistKeyHandler(cfg)
		if err != nil {
			return nil, fmt.Errorf("threshold: create DKG handler for AS %d: %w", i, err)
		}
		generators[i] = gen
	}

	// Round 1: every AS publishes its deal bundle.
	deals := make([]*dkg.DealBundle, n)
	for i := 0; i < n; i++ {
		bundle, err := generators[i].Deals()
		if err != nil {
			return nil, fmt.Errorf("threshold: AS %d produces deals: %w", i, err)
		}
		deals[i] = bundle
	}

	// Round 2: every AS verifies all deals and publishes its response.
	responses := make([]*dkg.ResponseBundle, 0, n)
	for i := 0; i < n; i++ {
		resp, err := generators[i].ProcessDeals(deals)
		if err != nil {
			return nil, fmt.Errorf("threshold: AS %d processes deals: %w", i, err)
		}
		if resp != nil {
			responses = append(responses, resp)
		}
	}

	// Round 3: process responses. Honest nodes finish here; a complaint
	// produces a justification bundle which must be processed as well.
	results := make([]*dkg.Result, n)
	var justifications []*dkg.JustificationBundle
	for i := 0; i < n; i++ {
		res, just, err := generators[i].ProcessResponses(responses)
		if err != nil {
			return nil, fmt.Errorf("threshold: AS %d processes responses: %w", i, err)
		}
		if res != nil {
			results[i] = res
		} else if just != nil {
			justifications = append(justifications, just)
		}
	}
	if len(justifications) > 0 {
		for i := 0; i < n; i++ {
			res, err := generators[i].ProcessJustifications(justifications)
			if errors.Is(err, dkg.ErrEvicted) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("threshold: AS %d processes justifications: %w", i, err)
			}
			if res != nil {
				results[i] = res
			}
		}
	}

	// All qualified ASes must end up with the same public polynomial; otherwise
	// the run is not safe to use for threshold decryption.
	for i := 0; i < n; i++ {
		if results[i] == nil || results[i].Key == nil {
			return nil, fmt.Errorf("threshold: AS %d has no DKG result", i)
		}
		if results[i].Key.PriShare() == nil {
			return nil, fmt.Errorf("threshold: AS %d has no private share", i)
		}
		if got := uint32(len(results[i].Key.Commits)); got != threshold {
			return nil, fmt.Errorf("threshold: AS %d has %d commitments, want %d", i, got, threshold)
		}
		if !results[i].Key.Public().Equal(results[0].Key.Public()) {
			return nil, fmt.Errorf("threshold: AS %d public key differs from AS 0", i)
		}
	}

	shares := make([]*dkg.DistKeyShare, n)
	for i := 0; i < n; i++ {
		shares[i] = results[i].Key
	}

	return &DKGResult{
		Threshold: threshold,
		Nodes:     nodes,
		Commits:   results[0].Key.Commits,
		PublicKey: results[0].Key.Public(),
		Shares:    shares,
	}, nil
}
