package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"dvpn-sim/internal/setup"
	"dvpn-sim/internal/threshold"

	"go.dedis.ch/kyber/v4"
)

// asPartialBatchSize bounds one POST /partial body. asnode independently
// bounds a request at threshold.MaxPartialRequestSubmissions.
const asPartialBatchSize = 64

// schemeCBatch is one submission class after publisher-side shuffling. Inputs
// are the fetched ciphertexts, Outputs are the shuffled re-randomizations.
type schemeCBatch struct {
	name     string
	inputs   []*threshold.Submission
	outputs  []*threshold.Submission
	proof    []byte
	shuffled bool
}

// decryptedBatch is the public result of combining two AS partial decryptions.
type decryptedBatch struct {
	records  []threshold.OutputRecord
	pubs     []setup.Public
	partials []threshold.ASPartialSet
}

// publishSchemeC is the Scheme C publisher. It loads only a public DKG file,
// shuffles and proves the submission batches, fetches and verifies each AS's
// /pub binding, and asks exactly two AS HTTP endpoints for partial decryptions
// whose per-chunk DLEQ proofs it verifies before combining. It has no
// share-file argument or fallback: the only DKG artifact it opens is the public
// one via LoadPublicDKG.
func publishSchemeC(dir, dht, dkgFile, out, publicationPath string, asURLs []string, asTimeout time.Duration) error {
	suite := threshold.NewSuite()
	pubDKG, err := threshold.LoadPublicDKG(dkgFile, suite)
	if err != nil {
		return fmt.Errorf("scheme C: load public DKG (publish never loads share files): %w", err)
	}
	if err := pubDKG.Validate(); err != nil {
		return fmt.Errorf("scheme C: public DKG: %w", err)
	}
	if pubDKG.Threshold != uint32(threshold.DefaultThreshold) {
		return fmt.Errorf("scheme C: publish supports the 2-of-3 threshold, DKG threshold is %d", pubDKG.Threshold)
	}
	urls, err := cleanASURLs(asURLs)
	if err != nil {
		return err
	}
	httpClient := &http.Client{Timeout: asTimeout}
	ctx := context.Background()

	readBatch := func(prefix, tag, name string) (*schemeCBatch, error) {
		files, _ := filepath.Glob(filepath.Join(dir, "token-"+tag+"-*.hex"))
		sort.Strings(files)
		var subs []*threshold.Submission
		for _, f := range files {
			tb, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			tok := strings.TrimSpace(string(tb))
			raw, err := dhtGet(prefix+tok, dht)
			if err != nil {
				return nil, err
			}
			sub, err := threshold.UnmarshalSubmission(suite, raw)
			if err != nil {
				return nil, err
			}
			subs = append(subs, sub)
		}
		if len(subs) == 0 {
			return nil, fmt.Errorf("scheme C: no %s submissions", tag)
		}
		batch := &schemeCBatch{name: name, inputs: subs, outputs: subs}
		if len(subs) >= 2 {
			res, err := threshold.ShuffleSubmissions(suite, pubDKG.PublicKey, subs, nil)
			if err != nil {
				return nil, err
			}
			if err := threshold.VerifyShuffle(suite, pubDKG.PublicKey, subs, res); err != nil {
				return nil, fmt.Errorf("scheme C: shuffle verify: %w", err)
			}
			batch.outputs = res.Submissions
			batch.proof = res.Proof
			batch.shuffled = true
		}
		return batch, nil
	}

	clientBatch, err := readBatch("subc:", "c", "client")
	if err != nil {
		return err
	}
	relayBatch, err := readBatch("subr:", "r", "relay")
	if err != nil {
		return err
	}

	decrypt := func(batch *schemeCBatch, clientClass bool) (*decryptedBatch, error) {
		responses, err := fetchASPartialResponses(ctx, httpClient, urls, batch.outputs, pubDKG)
		if err != nil {
			return nil, err
		}
		partials := make([]threshold.ASPartialSet, len(responses))
		for i, resp := range responses {
			partials[i] = threshold.ASPartialSet{Index: resp.Index, Shares: resp.Shares}
		}
		result := &decryptedBatch{partials: partials}
		for i, sub := range batch.outputs {
			shares := []*threshold.SubmissionShare{responses[0].Shares[i], responses[1].Shares[i]}
			raw, err := threshold.CombineSubmissionShares(suite, sub, shares, int(pubDKG.Threshold))
			if err != nil {
				return nil, fmt.Errorf("scheme C: combine submission %d: %w", i, err)
			}
			if len(raw) != threshold.PublicKeyLen {
				return nil, fmt.Errorf("scheme C: submission %d decrypted to %d bytes, want %d", i, len(raw), threshold.PublicKeyLen)
			}
			receiptPub, err := lookupReceiptPub(raw, dir, dht)
			if err != nil {
				return nil, err
			}
			result.records = append(result.records, threshold.OutputRecord{Pub: raw, Client: clientClass})
			result.pubs = append(result.pubs, setup.Public{Pub: raw, ReceiptPub: receiptPub, Client: clientClass})
		}
		return result, nil
	}

	clients, err := decrypt(clientBatch, true)
	if err != nil {
		return err
	}
	relays, err := decrypt(relayBatch, false)
	if err != nil {
		return err
	}
	pubs := append(append([]setup.Public(nil), clients.pubs...), relays.pubs...)

	var seed [32]byte
	h := sha256.New()
	kb, err := pubDKG.PublicKey.MarshalBinary()
	if err != nil {
		return err
	}
	h.Write(kb)
	h.Write(clientBatch.proof)
	h.Write(relayBatch.proof)
	copy(seed[:], h.Sum(nil))
	m, err := buildCoveringMatrix(pubs, seed)
	if err != nil {
		return err
	}
	matrixBytes, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(out, matrixBytes, 0o644); err != nil {
		return err
	}

	outputs := append(append([]threshold.OutputRecord(nil), clients.records...), relays.records...)
	matrixSum := sha256.Sum256(matrixBytes)
	publication := threshold.Publication{
		Format: threshold.PublicationFormat,
		DKG:    *pubDKG,
		Batches: []threshold.PublicationBatch{
			{
				Name: "client", Inputs: clientBatch.inputs, Outputs: clientBatch.outputs,
				Proof: clientBatch.proof, Shuffled: clientBatch.shuffled,
				Decrypted: clients.records, Partials: clients.partials,
			},
			{
				Name: "relay", Inputs: relayBatch.inputs, Outputs: relayBatch.outputs,
				Proof: relayBatch.proof, Shuffled: relayBatch.shuffled,
				Decrypted: relays.records, Partials: relays.partials,
			},
		},
		Outputs:      outputs,
		MatrixSHA256: hex.EncodeToString(matrixSum[:]),
	}
	if publicationPath == "" {
		publicationPath = filepath.Join(filepath.Dir(out), "publication.json")
	}
	publicationBytes, err := json.MarshalIndent(publication, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(publicationPath, publicationBytes, 0o644); err != nil {
		return err
	}

	if dht != "" {
		if err := dhtPut("matrix", matrixBytes, dht); err != nil {
			return err
		}
	}
	// Keep the old proofs file for tooling compatibility; publication.json is
	// the authoritative verifier input.
	proofDoc := map[string]string{
		"client": base64.StdEncoding.EncodeToString(clientBatch.proof),
		"relay":  base64.StdEncoding.EncodeToString(relayBatch.proof),
	}
	pb, _ := json.MarshalIndent(proofDoc, "", "  ")
	_ = os.WriteFile(filepath.Join(filepath.Dir(out), "shuffle-proofs.json"), pb, 0o644)

	fmt.Printf("scheme C publish: %d clients + %d relays -> %d rows; shuffle proofs verified\n",
		len(clients.records), len(relays.records), len(m.Rows))
	fmt.Printf("scheme C publish: partial decryptions from AS %d and AS %d over HTTP; no share file read\n",
		clients.partials[0].Index, clients.partials[1].Index)
	fmt.Printf("scheme C publish: evidence -> %s\n", publicationPath)
	return nil
}

// buildCoveringMatrix derives a matrix that uses every decrypted participant
// pub at least once. setup.BuildMatrixSeeded samples relay columns per row, so
// with more relays than fit in the first row it can leave a relay unused; the
// verifier requires the matrix pub set to equal the decrypted pub set, so try
// deterministic follow-up seeds until the matrix covers everyone. The base
// seed still comes from the DKG public key and shuffle proofs.
func buildCoveringMatrix(pubs []setup.Public, base [32]byte) (*setup.Matrix, error) {
	for attempt := 0; attempt < 256; attempt++ {
		seed := base
		if attempt > 0 {
			h := sha256.New()
			h.Write(base[:])
			h.Write([]byte{byte(attempt)})
			copy(seed[:], h.Sum(nil))
		}
		m, err := setup.BuildMatrixSeeded(pubs, seed)
		if err != nil {
			return nil, err
		}
		if matrixCoversPubs(m, pubs) {
			return m, nil
		}
	}
	return nil, fmt.Errorf("scheme C: matrix builder did not use every decrypted pub after 256 seeds (too few clients for the relay count)")
}

func matrixCoversPubs(m *setup.Matrix, pubs []setup.Public) bool {
	used := make(map[string]bool, len(pubs))
	for _, row := range m.Rows {
		used[string(row.ClientPub)] = true
		used[string(row.EntryPub)] = true
		used[string(row.MiddlePub)] = true
		used[string(row.ExitPub)] = true
	}
	for _, p := range pubs {
		if !used[string(p.Pub)] {
			return false
		}
	}
	return true
}

func cleanASURLs(urls []string) ([]string, error) {
	if len(urls) != 2 {
		return nil, fmt.Errorf("scheme C: need exactly 2 AS URLs, got %d", len(urls))
	}
	out := make([]string, 2)
	for i, u := range urls {
		u = strings.TrimSpace(u)
		if u == "" {
			return nil, fmt.Errorf("scheme C: AS URL %d is empty", i)
		}
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			return nil, fmt.Errorf("scheme C: AS URL %q must be http(s)", u)
		}
		u = strings.TrimRight(u, "/")
		// Accept either the AS base URL or its /partial endpoint.
		u = strings.TrimSuffix(u, "/partial")
		out[i] = u
	}
	return out, nil
}

// fetchASPartialResponses asks exactly threshold (2) AS endpoints for their
// partial decryptions of every submission. Before any partial is accepted it
// fetches GET /pub from each AS and verifies the dkg_hash, index, commitments
// and Feldman public share against the public DKG. Every returned share must
// then carry a valid DLEQ for the exact submission chunk and AS index. Any
// failed/unreachable AS, bad /pub, missing/invalid DLEQ, mismatched batch size,
// non-node index or duplicate AS index fails the whole publish: the publisher
// never falls back to a local share and never combines an unverified partial.
func fetchASPartialResponses(ctx context.Context, client *http.Client, urls []string, subs []*threshold.Submission, dkg *threshold.PublicDKG) ([]*threshold.PartialResponse, error) {
	if dkg == nil {
		return nil, fmt.Errorf("scheme C: no public DKG for AS verification")
	}
	if err := dkg.Validate(); err != nil {
		return nil, fmt.Errorf("scheme C: public DKG is not the Scheme C 2-of-3 setup: %w", err)
	}
	if int(dkg.Threshold) != threshold.DefaultThreshold || len(dkg.Nodes) != threshold.NumNodes {
		return nil, fmt.Errorf("scheme C: publish supports exactly 2-of-3, got threshold %d with %d nodes", dkg.Threshold, len(dkg.Nodes))
	}
	if len(urls) != int(dkg.Threshold) {
		return nil, fmt.Errorf("scheme C: need exactly %d AS URLs (threshold), got %d", dkg.Threshold, len(urls))
	}
	if len(subs) == 0 {
		return nil, fmt.Errorf("scheme C: no submissions for partial decryption")
	}
	suite := threshold.NewSuite()
	type acc struct {
		info     *threshold.ASPublicInfo
		pubShare kyber.Point
		shares   []*threshold.SubmissionShare
	}
	out := make([]acc, len(urls))

	// Bind each endpoint to one DKG node before requesting any decryption.
	for ai, url := range urls {
		info, err := getASPublicInfo(ctx, client, url)
		if err != nil {
			return nil, err
		}
		pubShare, err := info.VerifyForDKG(suite, dkg)
		if err != nil {
			return nil, fmt.Errorf("scheme C: AS %s /pub: %w", url, err)
		}
		for j := 0; j < ai; j++ {
			if out[j].info.Index == info.Index {
				return nil, fmt.Errorf("scheme C: AS %s and %s both report index %d; two distinct AS shares are required",
					urls[j], url, info.Index)
			}
		}
		out[ai].info = info
		out[ai].pubShare = pubShare
	}

	for start := 0; start < len(subs); start += asPartialBatchSize {
		end := start + asPartialBatchSize
		if end > len(subs) {
			end = len(subs)
		}
		body, err := json.Marshal(&threshold.PartialRequest{Submissions: subs[start:end]})
		if err != nil {
			return nil, err
		}
		for ai, url := range urls {
			resp, err := postPartial(ctx, client, url, body)
			if err != nil {
				return nil, fmt.Errorf("scheme C: AS %s: %w", url, err)
			}
			if resp.Index != out[ai].info.Index {
				return nil, fmt.Errorf("scheme C: AS %s /pub index %d but /partial index %d",
					url, out[ai].info.Index, resp.Index)
			}
			if resp.Threshold != dkg.Threshold {
				return nil, fmt.Errorf("scheme C: AS %s reports threshold %d, DKG threshold is %d", url, resp.Threshold, dkg.Threshold)
			}
			// Validate rejects missing/incomplete DLEQ before any DLEQ math.
			if err := resp.Validate(end - start); err != nil {
				return nil, fmt.Errorf("scheme C: AS %s: %w", url, err)
			}
			for k := range resp.Shares {
				if err := threshold.VerifySubmissionShareDLEQ(suite, subs[start+k], resp.Index, out[ai].pubShare, resp.Shares[k]); err != nil {
					return nil, fmt.Errorf("scheme C: AS %s DLEQ for submission %d: %w", url, start+k, err)
				}
			}
			out[ai].shares = append(out[ai].shares, resp.Shares...)
		}
	}
	for i := 1; i < len(out); i++ {
		for j := 0; j < i; j++ {
			if out[i].info.Index == out[j].info.Index {
				return nil, fmt.Errorf("scheme C: duplicate AS index %d; two distinct AS shares are required", out[i].info.Index)
			}
		}
	}
	responses := make([]*threshold.PartialResponse, len(urls))
	for i := range out {
		resp := &threshold.PartialResponse{Index: out[i].info.Index, Threshold: out[i].info.Threshold, Shares: out[i].shares}
		if err := resp.Validate(len(subs)); err != nil {
			return nil, err
		}
		responses[i] = resp
	}
	return responses, nil
}

// getASPublicInfo fetches and strictly decodes GET /pub from one AS. Unknown
// fields are rejected so a /pub document cannot smuggle a private value.
func getASPublicInfo(ctx context.Context, client *http.Client, base string) (*threshold.ASPublicInfo, error) {
	url := strings.TrimRight(base, "/") + "/pub"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("scheme C: GET %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("scheme C: GET %s: %s: %s", url, resp.Status, strings.TrimSpace(string(msg)))
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 4<<20))
	dec.DisallowUnknownFields()
	var info threshold.ASPublicInfo
	if err := dec.Decode(&info); err != nil {
		return nil, fmt.Errorf("scheme C: GET %s: decode /pub: %w", url, err)
	}
	return &info, nil
}

func postPartial(ctx context.Context, client *http.Client, base string, body []byte) (*threshold.PartialResponse, error) {
	url := strings.TrimRight(base, "/") + "/partial"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("POST %s: %s: %s", url, resp.Status, strings.TrimSpace(string(msg)))
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 8<<20))
	// The response schema admits only index/threshold/shares[index,parts,dleq].
	// A private-share field is an unknown field and therefore rejected.
	dec.DisallowUnknownFields()
	var out threshold.PartialResponse
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("POST %s: decode response: %w", url, err)
	}
	return &out, nil
}
