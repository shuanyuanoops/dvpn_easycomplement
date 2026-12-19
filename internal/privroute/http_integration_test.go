package privroute

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"dvpn-sim/internal/threshold"
	"dvpn-sim/internal/torpath"
)

// TestHTTPCommitteeCascadedShuffleSignAndAssign exercises HTTPCommitteeClient
// end-to-end against two independent HTTP AS servers implementing /pub,
// /shuffle, /partial, and /sign with bearer-token authentication.
func TestHTTPCommitteeCascadedShuffleSignAndAssign(t *testing.T) {
	suite := threshold.NewSuite()
	d, err := threshold.RunDKG(suite, threshold.NumNodes, threshold.DefaultThreshold)
	if err != nil {
		t.Fatal(err)
	}
	pubDKG := d.PublicView()
	const token = "committee-bearer-secret"

	startAS := func(idx int) *httptest.Server {
		sh, err := threshold.NewASShareFromDKG(d, idx)
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		authOK := func(r *http.Request) bool {
			got := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
			return len(got) == len(token) && subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
		}
		mux.HandleFunc("/pub", func(w http.ResponseWriter, r *http.Request) {
			info, err := sh.PublicInfo()
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(info)
		})
		mux.HandleFunc("/shuffle", func(w http.ResponseWriter, r *http.Request) {
			if !authOK(r) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			var env struct {
				DKGHash     string            `json:"dkg_hash"`
				Submissions []json.RawMessage `json:"submissions"`
			}
			if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			subs := make([]*threshold.Submission, 0, len(env.Submissions))
			for _, raw := range env.Submissions {
				sub, err := threshold.UnmarshalSubmission(suite, raw)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				subs = append(subs, sub)
			}
			res, err := threshold.ShuffleSubmissions(suite, sh.PublicKey, subs, nil)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(&threshold.ShuffleResponse{
				Index: sh.Index, DKGHash: sh.DKGHash, Submissions: res.Submissions, Proof: res.Proof,
			})
		})
		mux.HandleFunc("/partial", func(w http.ResponseWriter, r *http.Request) {
			if !authOK(r) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(r.Body)
			req, err := threshold.UnmarshalPartialRequest(suite, buf.Bytes())
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if len(req.Submissions) >= 2 {
				if err := threshold.VerifyShuffle(suite, sh.PublicKey, req.Inputs, &threshold.ShuffleResult{
					Submissions: req.Submissions, Proof: req.ShuffleProof,
				}); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
			}
			resp := &threshold.PartialResponse{Index: sh.Index, Threshold: sh.Threshold}
			for _, sub := range req.Submissions {
				s, err := threshold.PartialDecryptSubmission(suite, sh.Share, sub)
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				resp.Shares = append(resp.Shares, s)
			}
			_ = json.NewEncoder(w).Encode(resp)
		})
		mux.HandleFunc("/sign", func(w http.ResponseWriter, r *http.Request) {
			if !authOK(r) {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			var req threshold.CommitteeSignRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			digest, err := req.DecodeDigest()
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			sig, err := threshold.SignCommitteeDigest(suite, sh, req.Domain, digest)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(&threshold.CommitteeSignResponse{
				DKGHash: sh.DKGHash, Domain: req.Domain, Threshold: sh.Threshold, Sig: *sig,
			})
		})
		ts := httptest.NewServer(mux)
		t.Cleanup(ts.Close)
		return ts
	}

	ts0 := startAS(0)
	ts1 := startAS(1)

	client, err := NewHTTPCommitteeClient(pubDKG, []string{ts0.URL, ts1.URL}, token, &http.Client{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	// 1. Sign relay directory over HTTP.
	relays := testRelays(t)
	dir, excluded, err := SignRelayDirectory(ctx, suite, pubDKG, 7, relays, nil, now, 10*time.Minute, client)
	if err != nil {
		t.Fatalf("SignRelayDirectory over HTTP: %v", err)
	}
	if len(excluded) != 1 || len(dir.Relays) != 4 {
		t.Fatalf("excluded=%d admitted=%d", len(excluded), len(dir.Relays))
	}

	// 2. Encrypt 2 anonymous client submissions, run cascaded 2-AS shuffle + decrypt over HTTP.
	cPub1, cPriv1 := genX25519(t)
	cPub2, cPriv2 := genX25519(t)
	sub1, err := threshold.EncryptSubmission(suite, pubDKG.PublicKey, cPub1)
	if err != nil {
		t.Fatal(err)
	}
	sub2, err := threshold.EncryptSubmission(suite, pubDKG.PublicKey, cPub2)
	if err != nil {
		t.Fatal(err)
	}
	pubs, seed, steps, err := client.CascadedShuffleAndDecrypt(ctx, []*threshold.Submission{sub1, sub2})
	if err != nil {
		t.Fatalf("CascadedShuffleAndDecrypt: %v", err)
	}
	if len(pubs) != 2 || len(steps) != 2 {
		t.Fatalf("pubs=%d steps=%d, want 2 and 2", len(pubs), len(steps))
	}

	// 3. Assign private routes and decrypt each client's envelope.
	envs, _, err := AssignPrivateRoutes(ctx, suite, pubDKG, dir, pubs, seed,
		torpath.SelectionConstraints{MinStake: 1000, ReuseCap: 4}, now, 5*time.Minute, client)
	if err != nil {
		t.Fatalf("AssignPrivateRoutes over HTTP: %v", err)
	}
	byTag := make(map[string]*EncryptedRouteEnvelope, len(envs))
	for _, e := range envs {
		byTag[e.LookupTag] = e
	}
	for i, kp := range [][2][]byte{{cPub1, cPriv1}, {cPub2, cPriv2}} {
		tag, err := LookupTag(dir.DKGHash, dir.Epoch, kp[0])
		if err != nil {
			t.Fatal(err)
		}
		env, ok := byTag[tag]
		if !ok {
			t.Fatalf("client %d envelope missing", i)
		}
		bundle, err := OpenRoute(kp[1], env, suite, pubDKG, dir, now)
		if err != nil {
			t.Fatalf("client %d OpenRoute: %v", i, err)
		}
		if bundle.Epoch != 7 {
			t.Fatalf("client %d epoch=%d, want 7", i, bundle.Epoch)
		}
	}
}
