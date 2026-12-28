package privroute

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"dvpn-sim/internal/threshold"
	"dvpn-sim/internal/torpath"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
)

// CommitteeSigner collects t-of-n AS committee signatures for a domain-separated
// 32-byte digest.
type CommitteeSigner interface {
	SignDigest(ctx context.Context, domain string, digest []byte) (*threshold.CommitteeSig, error)
}

// LocalCommitteeSigner signs digests in-process using t-of-n ASShares (used in
// unit tests; production/E2E uses HTTPCommitteeClient over independent asnodes).
type LocalCommitteeSigner struct {
	Suite  *edwards25519.SuiteEd25519
	PubDKG *threshold.PublicDKG
	Shares []*threshold.ASShare
}

func (l *LocalCommitteeSigner) SignDigest(_ context.Context, domain string, digest []byte) (*threshold.CommitteeSig, error) {
	if l == nil || l.PubDKG == nil {
		return nil, errors.New("privroute: nil local committee signer")
	}
	suite := l.Suite
	if suite == nil {
		suite = threshold.NewSuite()
	}
	partials := make([]threshold.CommitteePartialSig, 0, len(l.Shares))
	for _, sh := range l.Shares {
		sig, err := threshold.SignCommitteeDigest(suite, sh, domain, digest)
		if err != nil {
			return nil, err
		}
		partials = append(partials, *sig)
	}
	return threshold.AssembleCommitteeSig(suite, l.PubDKG, domain, digest, partials)
}

// HTTPCommitteeClient talks to t-of-n independent cmd/asnode HTTP servers to
// perform committee signing (/sign), cascaded Neff shuffles (/shuffle), and
// threshold partial decryption (/partial) with verified DLEQ proofs.
type HTTPCommitteeClient struct {
	Suite     *edwards25519.SuiteEd25519
	PubDKG    *threshold.PublicDKG
	URLs      []string
	AuthToken string
	HTTP      *http.Client

	dkgHash   string
	verified  bool
	asIndices []uint32
	pubShares []kyber.Point
}

// NewHTTPCommitteeClient builds an HTTP committee client bound to pubDKG and
// exactly threshold (2) distinct AS URLs.
func NewHTTPCommitteeClient(pubDKG *threshold.PublicDKG, urls []string, authToken string, hc *http.Client) (*HTTPCommitteeClient, error) {
	if pubDKG == nil {
		return nil, errors.New("privroute: nil public DKG")
	}
	if err := pubDKG.Validate(); err != nil {
		return nil, fmt.Errorf("privroute: public DKG: %w", err)
	}
	if len(urls) < int(pubDKG.Threshold) {
		return nil, fmt.Errorf("privroute: need at least %d AS URLs, got %d", pubDKG.Threshold, len(urls))
	}
	clean := make([]string, len(urls))
	for i, u := range urls {
		u = strings.TrimRight(strings.TrimSpace(u), "/")
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			return nil, fmt.Errorf("privroute: bad AS URL %q", u)
		}
		clean[i] = u
	}
	hash, err := pubDKG.HashHex()
	if err != nil {
		return nil, err
	}
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	return &HTTPCommitteeClient{
		Suite:     threshold.NewSuite(),
		PubDKG:    pubDKG,
		URLs:      clean,
		AuthToken: strings.TrimSpace(authToken),
		HTTP:      hc,
		dkgHash:   hash,
	}, nil
}

// Bind verifies each AS endpoint's GET /pub against PubDKG and ensures all AS
// indices are distinct before any signing, shuffling, or decryption.
func (c *HTTPCommitteeClient) Bind(ctx context.Context) error {
	if c.verified {
		return nil
	}
	seen := make(map[uint32]bool, len(c.URLs))
	indices := make([]uint32, len(c.URLs))
	pubShares := make([]kyber.Point, len(c.URLs))
	for i, base := range c.URLs {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/pub", nil)
		if err != nil {
			return err
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return fmt.Errorf("privroute: GET %s/pub: %w", base, err)
		}
		if resp.StatusCode != http.StatusOK {
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			return fmt.Errorf("privroute: GET %s/pub: %s: %s", base, resp.Status, strings.TrimSpace(string(msg)))
		}
		var info threshold.ASPublicInfo
		dec := json.NewDecoder(io.LimitReader(resp.Body, 4<<20))
		dec.DisallowUnknownFields()
		err = dec.Decode(&info)
		resp.Body.Close()
		if err != nil {
			return fmt.Errorf("privroute: decode %s/pub: %w", base, err)
		}
		ps, err := info.VerifyForDKG(c.Suite, c.PubDKG)
		if err != nil {
			return fmt.Errorf("privroute: verify %s/pub: %w", base, err)
		}
		if seen[info.Index] {
			return fmt.Errorf("privroute: duplicate AS index %d at %s", info.Index, base)
		}
		seen[info.Index] = true
		indices[i] = info.Index
		pubShares[i] = ps
	}
	c.asIndices = indices
	c.pubShares = pubShares
	c.verified = true
	return nil
}

func (c *HTTPCommitteeClient) postJSON(ctx context.Context, url string, body any, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.AuthToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.AuthToken)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("privroute: POST %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("privroute: POST %s: %s: %s", url, resp.Status, strings.TrimSpace(string(msg)))
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 8<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("privroute: decode %s: %w", url, err)
	}
	return nil
}

// SignDigest collects signatures from the committee AS nodes and verifies the
// assembled CommitteeSig against PubDKG.
func (c *HTTPCommitteeClient) SignDigest(ctx context.Context, domain string, digest []byte) (*threshold.CommitteeSig, error) {
	if err := c.Bind(ctx); err != nil {
		return nil, err
	}
	req := &threshold.CommitteeSignRequest{
		DKGHash: c.dkgHash,
		Domain:  domain,
		Digest:  hex.EncodeToString(digest),
	}
	partials := make([]threshold.CommitteePartialSig, 0, len(c.URLs))
	for i, base := range c.URLs {
		var resp threshold.CommitteeSignResponse
		if err := c.postJSON(ctx, base+"/sign", req, &resp); err != nil {
			return nil, err
		}
		if resp.Sig.Index != c.asIndices[i] {
			return nil, fmt.Errorf("privroute: AS %s /sign index %d != /pub index %d", base, resp.Sig.Index, c.asIndices[i])
		}
		partials = append(partials, resp.Sig)
	}
	return threshold.AssembleCommitteeSig(c.Suite, c.PubDKG, domain, digest, partials)
}

// CascadedShuffleStep records one AS's verified Neff shuffle hop.
type CascadedShuffleStep struct {
	ASIndex uint32 `json:"as_index"`
	Proof   []byte `json:"proof"`
}

// CascadedShuffleAndDecrypt runs a multi-AS cascaded Neff shuffle across all
// bound AS URLs (for len(inputs) >= 2), verifies every shuffle proof, collects
// threshold partial decryptions with DLEQ verification, and returns the
// decrypted 32-byte anonymous client public keys plus a deterministic seed
// bound to the DKG public key and all cascaded shuffle proofs.
func (c *HTTPCommitteeClient) CascadedShuffleAndDecrypt(ctx context.Context, inputs []*threshold.Submission) ([][]byte, [32]byte, []CascadedShuffleStep, error) {
	var seed [32]byte
	if len(inputs) == 0 {
		return nil, seed, nil, errors.New("privroute: no encrypted client submissions")
	}
	if err := c.Bind(ctx); err != nil {
		return nil, seed, nil, err
	}

	cur := inputs
	var prev []*threshold.Submission
	var lastProof []byte
	var steps []CascadedShuffleStep
	if len(inputs) >= 2 {
		for i, base := range c.URLs {
			var shResp threshold.ShuffleResponse
			if err := c.postJSON(ctx, base+"/shuffle", &threshold.ShuffleRequest{
				DKGHash:     c.dkgHash,
				Submissions: cur,
			}, &shResp); err != nil {
				return nil, seed, nil, fmt.Errorf("privroute: AS %s shuffle: %w", base, err)
			}
			if shResp.Index != c.asIndices[i] {
				return nil, seed, nil, fmt.Errorf("privroute: AS %s /shuffle index %d != /pub index %d", base, shResp.Index, c.asIndices[i])
			}
			if err := threshold.VerifyShuffle(c.Suite, c.PubDKG.PublicKey, cur, &threshold.ShuffleResult{
				Submissions: shResp.Submissions,
				Proof:       shResp.Proof,
			}); err != nil {
				return nil, seed, nil, fmt.Errorf("privroute: verify AS %d shuffle proof: %w", shResp.Index, err)
			}
			prev = cur
			cur = shResp.Submissions
			lastProof = shResp.Proof
			steps = append(steps, CascadedShuffleStep{ASIndex: shResp.Index, Proof: shResp.Proof})
		}
	}

	// Collect threshold partial decryptions for the final shuffled outputs.
	reqObj := &threshold.PartialRequest{
		Submissions: cur,
		DKGHash:     c.dkgHash,
	}
	if len(cur) >= 2 && len(lastProof) > 0 {
		reqObj.Inputs = prev
		reqObj.ShuffleProof = lastProof
	}
	th := int(c.PubDKG.Threshold)
	responses := make([]*threshold.PartialResponse, th)
	for i := 0; i < th; i++ {
		var resp threshold.PartialResponse
		if err := c.postJSON(ctx, c.URLs[i]+"/partial", reqObj, &resp); err != nil {
			return nil, seed, nil, err
		}
		if resp.Index != c.asIndices[i] {
			return nil, seed, nil, fmt.Errorf("privroute: AS %s /partial index %d != /pub index %d", c.URLs[i], resp.Index, c.asIndices[i])
		}
		if err := resp.Validate(len(cur)); err != nil {
			return nil, seed, nil, err
		}
		for k := range resp.Shares {
			if err := threshold.VerifySubmissionShareDLEQ(c.Suite, cur[k], resp.Index, c.pubShares[i], resp.Shares[k]); err != nil {
				return nil, seed, nil, fmt.Errorf("privroute: AS %d DLEQ submission %d: %w", resp.Index, k, err)
			}
		}
		responses[i] = &resp
	}

	pubs := make([][]byte, 0, len(cur))
	for k, sub := range cur {
		shares := make([]*threshold.SubmissionShare, th)
		for i := 0; i < th; i++ {
			shares[i] = responses[i].Shares[k]
		}
		raw, err := threshold.CombineSubmissionShares(c.Suite, sub, shares, th)
		if err != nil {
			return nil, seed, nil, fmt.Errorf("privroute: combine submission %d: %w", k, err)
		}
		pubs = append(pubs, raw)
	}

	// Derive assignment seed from DKG public key + all cascaded shuffle proofs.
	h := sha256.New()
	writeLP(h, []byte("dvpn-sim/privroute/assignment-seed/v1"))
	pkBytes, err := c.PubDKG.PublicKey.MarshalBinary()
	if err != nil {
		return nil, seed, nil, err
	}
	writeLP(h, pkBytes)
	for _, st := range steps {
		writeU32(h, st.ASIndex)
		writeLP(h, st.Proof)
	}
	for _, sub := range cur {
		for j := 0; j < 2; j++ {
			b1, _ := sub.Pairs[j].C1.MarshalBinary()
			b2, _ := sub.Pairs[j].C2.MarshalBinary()
			writeLP(h, b1)
			writeLP(h, b2)
		}
	}
	copy(seed[:], h.Sum(nil))
	return pubs, seed, steps, nil
}

// SignRelayDirectory canonicalizes dir, filters out any non-admissible relays
// (RESTRICTED/SUSPENDED/SLASHED), signs the canonical digest with the AS
// committee, and verifies the resulting signed directory.
func SignRelayDirectory(
	ctx context.Context,
	suite *edwards25519.SuiteEd25519,
	pubDKG *threshold.PublicDKG,
	epoch uint64,
	relays []RelayDescriptor,
	statusMap map[string]string,
	now time.Time,
	ttl time.Duration,
	signer CommitteeSigner,
) (*RelayDirectory, []string, error) {
	if pubDKG == nil || signer == nil {
		return nil, nil, errors.New("privroute: nil pubDKG or signer")
	}
	if ttl <= 0 {
		return nil, nil, errors.New("privroute: directory ttl must be positive")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	dkgHash, err := pubDKG.HashHex()
	if err != nil {
		return nil, nil, err
	}
	admitted := make([]RelayDescriptor, 0, len(relays))
	var excluded []string
	for _, r := range relays {
		st := strings.ToUpper(strings.TrimSpace(r.Status))
		if st == "" {
			st = torpath.StatusNormal
		}
		if len(statusMap) > 0 {
			pubKey := strings.ToLower(hex.EncodeToString(r.Pub))
			opID := strings.ToLower(strings.TrimSpace(r.OperatorID))
			if s := strings.ToUpper(strings.TrimSpace(statusMap[pubKey])); s != "" {
				st = s
			}
			if opID != "" {
				if s := strings.ToUpper(strings.TrimSpace(statusMap[opID])); s != "" && !torpath.AdmitsNewSession(s) {
					st = s
				}
			}
		}
		r.Status = st
		if !torpath.AdmitsNewSession(r.Status) {
			excluded = append(excluded, strings.ToLower(hex.EncodeToString(r.Pub)))
			continue
		}
		admitted = append(admitted, r)
	}
	dir := &RelayDirectory{
		Format:    RelayDirectoryFormat,
		Epoch:     epoch,
		DKGHash:   dkgHash,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(ttl).Unix(),
		Relays:    admitted,
	}
	dir.Canonicalize()
	digest, err := dir.Digest()
	if err != nil {
		return nil, excluded, err
	}
	sig, err := signer.SignDigest(ctx, threshold.CommitteeDomainDirectory, digest)
	if err != nil {
		return nil, excluded, fmt.Errorf("privroute: sign relay directory: %w", err)
	}
	dir.Signature = sig
	if err := dir.Verify(suite, pubDKG, now); err != nil {
		return nil, excluded, err
	}
	return dir, excluded, nil
}

// AssignPrivateRoutes assigns each anonymous clientPub a constrained,
// AS-diverse 3-hop path from the committee-signed RelayDirectory, obtains
// 2-of-3 committee signatures on three independent unlinkable HopTickets
// (ticket_0, ticket_1, ticket_2 — none containing ClientPub or non-adjacent
// hops), and seals each client's bundle exclusively under its ClientPub.
// No plaintext matrix is ever emitted.
func AssignPrivateRoutes(
	ctx context.Context,
	suite *edwards25519.SuiteEd25519,
	pubDKG *threshold.PublicDKG,
	dir *RelayDirectory,
	clientPubs [][]byte,
	seed [32]byte,
	constraints torpath.SelectionConstraints,
	now time.Time,
	ticketTTL time.Duration,
	signer CommitteeSigner,
) ([]*EncryptedRouteEnvelope, *torpath.SelectionReport, error) {
	if signer == nil {
		return nil, nil, errors.New("privroute: nil committee signer")
	}
	if ticketTTL <= 0 {
		return nil, nil, errors.New("privroute: ticket ttl must be positive")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if err := dir.Verify(suite, pubDKG, now); err != nil {
		return nil, nil, fmt.Errorf("privroute: directory verify: %w", err)
	}
	net, report, err := torpath.BuildMatrixConstrained(clientPubs, dir.RelayInfos(), seed, constraints)
	if err != nil {
		return nil, nil, err
	}
	envelopes, err := issueRows(ctx, suite, pubDKG, dir, net.Rows, now, ticketTTL, signer, 0)
	if err != nil {
		return nil, nil, err
	}
	return envelopes, report, nil
}

func issueRows(ctx context.Context, suite *edwards25519.SuiteEd25519, pubDKG *threshold.PublicDKG,
	dir *RelayDirectory, rows []torpath.Row, now time.Time, ticketTTL time.Duration, signer CommitteeSigner, slot int) ([]*EncryptedRouteEnvelope, error) {
	issuedAt := now.Unix()
	expiresAt := now.Add(ticketTTL).Unix()
	if expiresAt > dir.ExpiresAt {
		expiresAt = dir.ExpiresAt
	}
	if expiresAt <= issuedAt {
		return nil, errors.New("privroute: directory expires too soon to issue tickets")
	}

	envelopes := make([]*EncryptedRouteEnvelope, 0, len(rows))
	for _, row := range rows {
		hopPubs := [3][]byte{row.EntryPub, row.MiddlePub, row.ExitPub}
		var hops [3]HopEndpoint
		for i := 0; i < 3; i++ {
			desc, ok := dir.Lookup(hopPubs[i])
			if !ok {
				return nil, fmt.Errorf("privroute: assigned hop %d not in directory", i)
			}
			hops[i] = HopEndpoint{
				Pub:        append([]byte(nil), desc.Pub...),
				ReceiptPub: append([]byte(nil), desc.ReceiptPub...),
				Addr:       desc.Addr,
				Gateway:    desc.Gateway,
				AS:         desc.AS,
			}
		}

		var tickets [3]*HopTicket
		for i := 0; i < 3; i++ {
			tok, err := NewHopToken()
			if err != nil {
				return nil, err
			}
			tk := &HopTicket{
				Format:    HopTicketFormat,
				Epoch:     dir.Epoch,
				DKGHash:   dir.DKGHash,
				Hop:       uint8(i),
				RelayPub:  append([]byte(nil), hops[i].Pub...),
				Token:     tok,
				IssuedAt:  issuedAt,
				ExpiresAt: expiresAt,
			}
			if i < 2 {
				tk.NextPub = append([]byte(nil), hops[i+1].Pub...)
				tk.NextAddr = hops[i+1].Addr
			}
			digest, err := tk.Digest()
			if err != nil {
				return nil, err
			}
			sig, err := signer.SignDigest(ctx, threshold.CommitteeDomainHopTicket, digest)
			if err != nil {
				return nil, fmt.Errorf("privroute: sign hop %d ticket: %w", i, err)
			}
			tk.Signature = sig
			if err := tk.Verify(suite, pubDKG, hops[i].Pub, now); err != nil {
				return nil, err
			}
			tickets[i] = tk
		}

		bundle := &ClientRouteBundle{
			Format:    ClientRouteBundleFormat,
			Epoch:     dir.Epoch,
			DKGHash:   dir.DKGHash,
			IssuedAt:  issuedAt,
			ExpiresAt: expiresAt,
			Hops:      hops,
			Tickets:   tickets,
		}
		env, err := sealRouteAt(row.ClientPub, bundle, slot)
		if err != nil {
			return nil, err
		}
		envelopes = append(envelopes, env)
	}
	return envelopes, nil
}
