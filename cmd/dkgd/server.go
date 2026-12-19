package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"dvpn-sim/internal/threshold"

	"go.dedis.ch/kyber/v4"
	"go.dedis.ch/kyber/v4/group/edwards25519"
	pedersen "go.dedis.ch/kyber/v4/share/dkg/pedersen"
	"go.dedis.ch/kyber/v4/sign/schnorr"
)

const (
	maxDKGDBody    = 2 << 20 // 2 MiB: a bounded n-node DKG message
	maxDKGSessions = 64
	dkgdHealthFmt  = "dvpn-sim/dkgd-health/v1"
	dkgdStatusFmt  = "dvpn-sim/dkgd-status/v1"
)

// dkgSession is one in-memory networked DKG session on one AS. Only this
// process ever sees gen/result/transcript private material; no handler returns
// a scalar.
type dkgSession struct {
	mu sync.Mutex

	manifest     *threshold.NetDKGManifest
	configHash   string
	sessionBytes []byte
	config       *pedersen.Config
	gen          *pedersen.DistKeyGenerator

	ownDeal             *pedersen.DealBundle
	ownDealPayload      []byte
	ownResponse         *pedersen.ResponseBundle
	ownResponseRaw      []byte
	ownJustification    *pedersen.JustificationBundle
	ownJustificationRaw []byte

	deals          map[uint32]*pedersen.DealBundle
	responses      map[uint32]*pedersen.ResponseBundle
	justifications map[uint32]*pedersen.JustificationBundle
	seen           map[string]struct{}

	responded bool
	justified bool
	finalized bool

	result         *pedersen.Result
	transcript     *threshold.NetDKGTranscript
	transcriptHash string
	errText        string
	rejected       int
}

func newDKGSession(m *threshold.NetDKGManifest, index uint32, identity ed25519.PublicKey, longtermScalar kyber.Scalar, longtermPub []byte, suite *edwards25519.SuiteEd25519) (*dkgSession, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	node, ok := m.Node(index)
	if !ok {
		return nil, fmt.Errorf("AS %d is not in the session manifest", index)
	}
	nodeID, err := node.IdentityBytes()
	if err != nil {
		return nil, err
	}
	if !ed25519.PublicKey(nodeID).Equal(identity) {
		return nil, fmt.Errorf("manifest identity for AS %d does not match this process", index)
	}
	nodeLT, err := node.LongtermBytes()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(nodeLT, longtermPub) {
		return nil, fmt.Errorf("manifest longterm key for AS %d does not match this process", index)
	}
	sessionBytes, err := m.SessionBytes()
	if err != nil {
		return nil, err
	}
	configHash, err := m.ConfigHash()
	if err != nil {
		return nil, err
	}
	kyberNodes, err := m.KyberNodes(suite)
	if err != nil {
		return nil, err
	}
	cfg := &pedersen.Config{
		Suite:     suite,
		Longterm:  longtermScalar,
		NewNodes:  kyberNodes,
		Threshold: m.Threshold,
		Nonce:     sessionBytes,
		Auth:      schnorr.NewScheme(suite),
		FastSync:  true,
	}
	gen, err := pedersen.NewDistKeyHandler(cfg)
	if err != nil {
		return nil, fmt.Errorf("create DKG handler: %w", err)
	}
	deal, err := gen.Deals()
	if err != nil {
		return nil, fmt.Errorf("generate deals: %w", err)
	}
	dealRaw, err := threshold.MarshalDealBundle(deal)
	if err != nil {
		return nil, err
	}
	return &dkgSession{
		manifest:       m,
		configHash:     configHash,
		sessionBytes:   sessionBytes,
		config:         cfg,
		gen:            gen,
		ownDeal:        deal,
		ownDealPayload: dealRaw,
		deals:          make(map[uint32]*pedersen.DealBundle),
		responses:      make(map[uint32]*pedersen.ResponseBundle),
		justifications: make(map[uint32]*pedersen.JustificationBundle),
		seen:           make(map[string]struct{}),
	}, nil
}

func sortedDealIndices(m map[uint32]*pedersen.DealBundle) []uint32 {
	out := make([]uint32, 0, len(m))
	for i := range m {
		out = append(out, i)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func sortedResponseIndices(m map[uint32]*pedersen.ResponseBundle) []uint32 {
	out := make([]uint32, 0, len(m))
	for i := range m {
		out = append(out, i)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func sortedJustificationIndices(m map[uint32]*pedersen.JustificationBundle) []uint32 {
	out := make([]uint32, 0, len(m))
	for i := range m {
		out = append(out, i)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// dkgServer is one AS in the HTTP testbed. It holds its own Ed25519 identity
// and its own DKG sessions; there is no shared state between dkgd processes.
type dkgServer struct {
	index          uint32
	identityPub    ed25519.PublicKey
	identityPriv   ed25519.PrivateKey
	longtermScalar kyber.Scalar
	longtermPub    []byte
	dataDir        string
	suite          *edwards25519.SuiteEd25519

	mu       sync.Mutex
	sessions map[string]*dkgSession
}

func newDKGServer(index uint32, pub ed25519.PublicKey, priv ed25519.PrivateKey, dataDir string) *dkgServer {
	suite := threshold.NewSuite()
	ltScalar, ltPoint, err := threshold.KyberLongtermKeyFromPrivateKey(suite, priv)
	if err != nil {
		panic(fmt.Sprintf("dkgd: derive longterm key: %v", err))
	}
	ltPub, err := ltPoint.MarshalBinary()
	if err != nil {
		panic(fmt.Sprintf("dkgd: marshal longterm public key: %v", err))
	}
	return &dkgServer{
		index:          index,
		identityPub:    pub,
		identityPriv:   priv,
		longtermScalar: ltScalar,
		longtermPub:    ltPub,
		dataDir:        dataDir,
		suite:          suite,
		sessions:       make(map[string]*dkgSession),
	}
}

func (s *dkgServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", s.handleHealth)
	mux.HandleFunc("POST /dkg/start", s.handleStart)
	mux.HandleFunc("GET /dkg/{session}/status", s.handleStatus)
	mux.HandleFunc("GET /dkg/{session}/outbox/{kind}", s.handleOutbox)
	mux.HandleFunc("POST /dkg/{session}/deals", s.handleIngest(threshold.NetDKGKindDeal))
	mux.HandleFunc("POST /dkg/{session}/responses", s.handleIngest(threshold.NetDKGKindResponse))
	mux.HandleFunc("POST /dkg/{session}/justifications", s.handleIngest(threshold.NetDKGKindJustification))
	mux.HandleFunc("POST /dkg/{session}/phase/respond", s.handlePhase(threshold.NetDKGPhaseRespond))
	mux.HandleFunc("POST /dkg/{session}/phase/justify", s.handlePhase(threshold.NetDKGPhaseJustify))
	mux.HandleFunc("POST /dkg/{session}/finalize", s.handleFinalize)
	mux.HandleFunc("GET /dkg/{session}/result", s.handleResult)
	mux.HandleFunc("GET /dkg/{session}/verify", s.handleVerify)
	return mux
}

func (s *dkgServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	n := len(s.sessions)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, threshold.NetDKGNodeHealth{
		Format:   dkgdHealthFmt,
		Status:   "ok",
		Index:    s.index,
		Identity: hex.EncodeToString(s.identityPub),
		Longterm: hex.EncodeToString(s.longtermPub),
		Sessions: n,
	})
}

func (s *dkgServer) handleStart(w http.ResponseWriter, r *http.Request) {
	raw, err := readDKGDBody(w, r)
	if err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	var m threshold.NetDKGManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		httpError(w, http.StatusBadRequest, fmt.Errorf("%w: manifest: %v", threshold.ErrNetDKGMalformed, err))
		return
	}
	if err := m.Validate(); err != nil {
		httpError(w, dkgdStatusFor(err, http.StatusBadRequest), err)
		return
	}
	node, ok := m.Node(s.index)
	if !ok {
		httpError(w, http.StatusBadRequest, fmt.Errorf("manifest has no node index %d", s.index))
		return
	}
	nodeID, err := node.IdentityBytes()
	if err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	if !ed25519.PublicKey(nodeID).Equal(s.identityPub) {
		httpError(w, http.StatusUnauthorized, fmt.Errorf("manifest identity for AS %d does not match this process", s.index))
		return
	}
	nodeLT, err := node.LongtermBytes()
	if err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	if !bytes.Equal(nodeLT, s.longtermPub) {
		httpError(w, http.StatusUnauthorized, fmt.Errorf("manifest longterm key for AS %d does not match this process", s.index))
		return
	}
	configHash, err := m.ConfigHash()
	if err != nil {
		httpError(w, http.StatusBadRequest, err)
		return
	}
	sessionKey := strings.ToLower(m.SessionID)

	s.mu.Lock()
	if existing, ok := s.sessions[sessionKey]; ok {
		s.mu.Unlock()
		existing.mu.Lock()
		same := existing.configHash == configHash
		existing.mu.Unlock()
		if !same {
			httpError(w, http.StatusConflict, fmt.Errorf("session id %s is already running with a different configuration", m.SessionID))
			return
		}
		ack, err := threshold.SignNetDKGStartAck(&m, s.index, s.identityPriv)
		if err != nil {
			httpError(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, ack)
		return
	}
	if len(s.sessions) >= maxDKGSessions {
		s.mu.Unlock()
		httpError(w, http.StatusTooManyRequests, errors.New("too many DKG sessions on this AS"))
		return
	}
	sess, err := newDKGSession(&m, s.index, s.identityPub, s.longtermScalar, s.longtermPub, s.suite)
	if err != nil {
		s.mu.Unlock()
		httpError(w, http.StatusBadRequest, err)
		return
	}
	s.sessions[sessionKey] = sess
	s.mu.Unlock()

	ack, err := threshold.SignNetDKGStartAck(&m, s.index, s.identityPriv)
	if err != nil {
		httpError(w, http.StatusInternalServerError, err)
		return
	}
	log.Printf("dkgd: AS %d started session %s threshold=%d nodes=%d config_hash=%s",
		s.index, sessionKey, m.Threshold, len(m.Nodes), configHash)
	writeJSON(w, http.StatusOK, ack)
}

func (s *dkgServer) session(r *http.Request) (*dkgSession, error) {
	id := strings.ToLower(r.PathValue("session"))
	raw, err := hex.DecodeString(id)
	if err != nil || len(raw) != pedersen.NonceLength {
		return nil, fmt.Errorf("%w: bad session id", threshold.ErrNetDKGMalformed)
	}
	s.mu.Lock()
	sess := s.sessions[id]
	s.mu.Unlock()
	if sess == nil {
		return nil, errNoSession
	}
	return sess, nil
}

var errNoSession = errors.New("unknown DKG session")

func (s *dkgServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	sess, err := s.session(r)
	if err != nil {
		httpError(w, dkgdStatusFor(err, http.StatusNotFound), err)
		return
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	writeJSON(w, http.StatusOK, s.statusLocked(sess))
}

func (s *dkgServer) statusLocked(sess *dkgSession) *threshold.NetDKGStatus {
	st := &threshold.NetDKGStatus{
		Format:                 dkgdStatusFmt,
		SessionID:              strings.ToLower(sess.manifest.SessionID),
		ConfigHash:             sess.configHash,
		Index:                  s.index,
		Threshold:              sess.manifest.Threshold,
		Finalized:              sess.finalized,
		Error:                  sess.errText,
		Responded:              sess.responded,
		Justified:              sess.justified,
		HasDeal:                sess.ownDealPayload != nil,
		HasResponse:            sess.ownResponseRaw != nil,
		HasJustification:       sess.ownJustificationRaw != nil,
		ReceivedDeals:          sortedDealIndices(sess.deals),
		ReceivedResponses:      sortedResponseIndices(sess.responses),
		ReceivedJustifications: sortedJustificationIndices(sess.justifications),
		Rejected:               sess.rejected,
		TranscriptHash:         sess.transcriptHash,
	}
	switch {
	case sess.errText != "":
		st.Phase = "error"
	case sess.finalized:
		st.Phase = "finalized"
	case sess.justified:
		st.Phase = "justified"
	case sess.responded:
		st.Phase = "responded"
	default:
		st.Phase = "deals"
	}
	return st
}

func (s *dkgServer) handleOutbox(w http.ResponseWriter, r *http.Request) {
	sess, err := s.session(r)
	if err != nil {
		httpError(w, dkgdStatusFor(err, http.StatusNotFound), err)
		return
	}
	kind := r.PathValue("kind")
	if !threshold.ValidNetDKGKind(kind) {
		httpError(w, http.StatusNotFound, fmt.Errorf("unknown outbox %q", kind))
		return
	}
	rawRecipient := r.URL.Query().Get("recipient")
	recipient64, err := strconv.ParseUint(rawRecipient, 10, 32)
	if err != nil {
		httpError(w, http.StatusBadRequest, fmt.Errorf("recipient must be a node index"))
		return
	}
	recipient := uint32(recipient64)
	sess.mu.Lock()
	if _, ok := sess.manifest.Node(recipient); !ok {
		sess.mu.Unlock()
		httpError(w, http.StatusBadRequest, fmt.Errorf("recipient %d is not a session node", recipient))
		return
	}
	if recipient == s.index {
		sess.mu.Unlock()
		httpError(w, http.StatusBadRequest, fmt.Errorf("refusing to address an envelope to self"))
		return
	}
	var payload []byte
	switch kind {
	case threshold.NetDKGKindDeal:
		payload = sess.ownDealPayload
	case threshold.NetDKGKindResponse:
		if !sess.responded {
			sess.mu.Unlock()
			httpError(w, http.StatusConflict, fmt.Errorf("response phase has not run yet"))
			return
		}
		payload = sess.ownResponseRaw
	case threshold.NetDKGKindJustification:
		if !sess.justified {
			sess.mu.Unlock()
			httpError(w, http.StatusConflict, fmt.Errorf("justification phase has not run yet"))
			return
		}
		payload = sess.ownJustificationRaw
	}
	manifest := sess.manifest
	sess.mu.Unlock()
	if len(payload) == 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	env, err := threshold.SignNetDKGEnvelope(manifest, kind, s.index, recipient, s.identityPriv, payload)
	if err != nil {
		httpError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, env)
}

func (s *dkgServer) handleIngest(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, err := s.session(r)
		if err != nil {
			httpError(w, dkgdStatusFor(err, http.StatusNotFound), err)
			return
		}
		raw, err := readDKGDBody(w, r)
		if err != nil {
			httpError(w, http.StatusBadRequest, err)
			return
		}
		var env threshold.NetDKGEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			httpError(w, http.StatusBadRequest, fmt.Errorf("%w: envelope: %v", threshold.ErrNetDKGMalformed, err))
			return
		}
		// All envelope checks happen before replay bookkeeping: a forged
		// message never poisons the seen set.
		if err := env.Verify(sess.manifest, kind, s.index); err != nil {
			httpError(w, dkgdStatusFor(err, http.StatusBadRequest), err)
			return
		}

		sess.mu.Lock()
		defer sess.mu.Unlock()
		if sess.finalized {
			httpError(w, http.StatusConflict, fmt.Errorf("session is already finalized"))
			return
		}
		if sess.errText != "" {
			httpError(w, http.StatusConflict, fmt.Errorf("session failed: %s", sess.errText))
			return
		}
		switch kind {
		case threshold.NetDKGKindDeal:
			if sess.responded {
				httpError(w, http.StatusConflict, fmt.Errorf("deal phase is closed"))
				return
			}
		case threshold.NetDKGKindResponse:
			if sess.justified {
				httpError(w, http.StatusConflict, fmt.Errorf("response phase is closed"))
				return
			}
		}
		key := kind + "/" + strconv.FormatUint(uint64(env.Sender), 10) + "/" + strings.ToLower(env.MessageID)
		if _, ok := sess.seen[key]; ok {
			sess.rejected++
			httpError(w, http.StatusConflict, fmt.Errorf("%w: %s from AS %d", threshold.ErrNetDKGReplay, kind, env.Sender))
			return
		}

		received := 0
		switch kind {
		case threshold.NetDKGKindDeal:
			bundle, err := threshold.UnmarshalDealBundle(s.suite, env.Payload)
			if err != nil {
				httpError(w, http.StatusBadRequest, err)
				return
			}
			if bundle.DealerIndex != env.Sender {
				httpError(w, http.StatusBadRequest, fmt.Errorf("%w: deal bundle dealer %d, envelope sender %d", threshold.ErrNetDKGRole, bundle.DealerIndex, env.Sender))
				return
			}
			if !bytes.Equal(bundle.SessionID, sess.sessionBytes) {
				httpError(w, http.StatusConflict, fmt.Errorf("%w: deal bundle carries another kyber session", threshold.ErrNetDKGSession))
				return
			}
			if err := pedersen.VerifyPacketSignature(sess.config, bundle); err != nil {
				httpError(w, http.StatusUnauthorized, fmt.Errorf("%w: kyber deal signature: %v", threshold.ErrNetDKGSignature, err))
				return
			}
			if _, ok := sess.deals[env.Sender]; ok {
				sess.rejected++
				httpError(w, http.StatusConflict, fmt.Errorf("already received a deal from AS %d", env.Sender))
				return
			}
			sess.deals[env.Sender] = bundle
			received = len(sess.deals)
		case threshold.NetDKGKindResponse:
			bundle, err := threshold.UnmarshalResponseBundle(s.suite, env.Payload)
			if err != nil {
				httpError(w, http.StatusBadRequest, err)
				return
			}
			if bundle.ShareIndex != env.Sender {
				httpError(w, http.StatusBadRequest, fmt.Errorf("%w: response share index %d, envelope sender %d", threshold.ErrNetDKGRole, bundle.ShareIndex, env.Sender))
				return
			}
			if !bytes.Equal(bundle.SessionID, sess.sessionBytes) {
				httpError(w, http.StatusConflict, fmt.Errorf("%w: response bundle carries another kyber session", threshold.ErrNetDKGSession))
				return
			}
			if err := pedersen.VerifyPacketSignature(sess.config, bundle); err != nil {
				httpError(w, http.StatusUnauthorized, fmt.Errorf("%w: kyber response signature: %v", threshold.ErrNetDKGSignature, err))
				return
			}
			if _, ok := sess.responses[env.Sender]; ok {
				sess.rejected++
				httpError(w, http.StatusConflict, fmt.Errorf("already received a response from AS %d", env.Sender))
				return
			}
			sess.responses[env.Sender] = bundle
			received = len(sess.responses)
		case threshold.NetDKGKindJustification:
			bundle, err := threshold.UnmarshalJustificationBundle(s.suite, env.Payload)
			if err != nil {
				httpError(w, http.StatusBadRequest, err)
				return
			}
			if bundle.DealerIndex != env.Sender {
				httpError(w, http.StatusBadRequest, fmt.Errorf("%w: justification dealer %d, envelope sender %d", threshold.ErrNetDKGRole, bundle.DealerIndex, env.Sender))
				return
			}
			if !bytes.Equal(bundle.SessionID, sess.sessionBytes) {
				httpError(w, http.StatusConflict, fmt.Errorf("%w: justification bundle carries another kyber session", threshold.ErrNetDKGSession))
				return
			}
			if err := pedersen.VerifyPacketSignature(sess.config, bundle); err != nil {
				httpError(w, http.StatusUnauthorized, fmt.Errorf("%w: kyber justification signature: %v", threshold.ErrNetDKGSignature, err))
				return
			}
			if _, ok := sess.justifications[env.Sender]; ok {
				sess.rejected++
				httpError(w, http.StatusConflict, fmt.Errorf("already received a justification from AS %d", env.Sender))
				return
			}
			sess.justifications[env.Sender] = bundle
			received = len(sess.justifications)
		}
		sess.seen[key] = struct{}{}
		writeJSON(w, http.StatusOK, struct {
			Accepted bool   `json:"accepted"`
			Kind     string `json:"kind"`
			Sender   uint32 `json:"sender"`
			Received int    `json:"received"`
		}{Accepted: true, Kind: kind, Sender: env.Sender, Received: received})
	}
}

func (s *dkgServer) handlePhase(phase string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, err := s.session(r)
		if err != nil {
			httpError(w, dkgdStatusFor(err, http.StatusNotFound), err)
			return
		}
		sess.mu.Lock()
		defer sess.mu.Unlock()
		if sess.errText != "" {
			httpError(w, http.StatusConflict, fmt.Errorf("session failed: %s", sess.errText))
			return
		}
		switch phase {
		case threshold.NetDKGPhaseRespond:
			if sess.responded || sess.finalized {
				writeJSON(w, http.StatusOK, s.statusLocked(sess))
				return
			}
			indices := sortedDealIndices(sess.deals)
			bundles := make([]*pedersen.DealBundle, 0, len(indices))
			for _, i := range indices {
				bundles = append(bundles, sess.deals[i])
			}
			resp, err := sess.gen.ProcessDeals(bundles)
			if err != nil {
				sess.errText = "process deals: " + err.Error()
				httpError(w, http.StatusConflict, errors.New(sess.errText))
				return
			}
			sess.responded = true
			if resp != nil {
				raw, err := threshold.MarshalResponseBundle(resp)
				if err != nil {
					sess.errText = "marshal response: " + err.Error()
					httpError(w, http.StatusInternalServerError, errors.New(sess.errText))
					return
				}
				sess.ownResponse = resp
				sess.ownResponseRaw = raw
			}
			writeJSON(w, http.StatusOK, s.statusLocked(sess))
		case threshold.NetDKGPhaseJustify:
			if sess.justified || sess.finalized {
				writeJSON(w, http.StatusOK, s.statusLocked(sess))
				return
			}
			if !sess.responded {
				httpError(w, http.StatusConflict, fmt.Errorf("respond phase has not run"))
				return
			}
			indices := sortedResponseIndices(sess.responses)
			bundles := make([]*pedersen.ResponseBundle, 0, len(indices))
			for _, i := range indices {
				bundles = append(bundles, sess.responses[i])
			}
			res, just, err := sess.gen.ProcessResponses(bundles)
			if err != nil {
				sess.errText = "process responses: " + err.Error()
				status := http.StatusConflict
				if !errors.Is(err, pedersen.ErrEvicted) {
					status = http.StatusInternalServerError
				}
				httpError(w, status, errors.New(sess.errText))
				return
			}
			sess.justified = true
			if res != nil {
				sess.result = res
			}
			if just != nil {
				raw, err := threshold.MarshalJustificationBundle(just)
				if err != nil {
					sess.errText = "marshal justification: " + err.Error()
					httpError(w, http.StatusInternalServerError, errors.New(sess.errText))
					return
				}
				sess.ownJustification = just
				sess.ownJustificationRaw = raw
			}
			writeJSON(w, http.StatusOK, s.statusLocked(sess))
		default:
			httpError(w, http.StatusNotFound, fmt.Errorf("unknown phase %q", phase))
		}
	}
}

func (s *dkgServer) handleFinalize(w http.ResponseWriter, r *http.Request) {
	sess, err := s.session(r)
	if err != nil {
		httpError(w, dkgdStatusFor(err, http.StatusNotFound), err)
		return
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if sess.finalized {
		writeJSON(w, http.StatusOK, resultResponse(sess))
		return
	}
	if sess.errText != "" {
		httpError(w, http.StatusConflict, fmt.Errorf("session failed: %s", sess.errText))
		return
	}
	if sess.result == nil {
		if !sess.justified {
			httpError(w, http.StatusConflict, fmt.Errorf("justify phase has not run"))
			return
		}
		indices := sortedJustificationIndices(sess.justifications)
		bundles := make([]*pedersen.JustificationBundle, 0, len(indices))
		for _, i := range indices {
			bundles = append(bundles, sess.justifications[i])
		}
		res, err := sess.gen.ProcessJustifications(bundles)
		if err != nil {
			sess.errText = "process justifications: " + err.Error()
			status := http.StatusConflict
			if !errors.Is(err, pedersen.ErrEvicted) {
				status = http.StatusInternalServerError
			}
			httpError(w, status, errors.New(sess.errText))
			return
		}
		if res == nil {
			sess.errText = "no DKG result: quorum did not produce a valid share"
			httpError(w, http.StatusConflict, errors.New(sess.errText))
			return
		}
		sess.result = res
	}
	if sess.result.Key == nil || sess.result.Key.Share == nil || sess.result.Key.Share.V == nil {
		sess.errText = "DKG result has no private share"
		httpError(w, http.StatusInternalServerError, errors.New(sess.errText))
		return
	}
	if uint32(len(sess.result.QUAL)) < sess.manifest.Threshold {
		sess.errText = fmt.Sprintf("DKG QUAL has %d nodes, threshold %d", len(sess.result.QUAL), sess.manifest.Threshold)
		httpError(w, http.StatusConflict, errors.New(sess.errText))
		return
	}
	transcript, err := threshold.NewNetDKGTranscript(sess.manifest, sess.result)
	if err != nil {
		sess.errText = "build transcript: " + err.Error()
		httpError(w, http.StatusInternalServerError, errors.New(sess.errText))
		return
	}
	hash, err := transcript.HashHex()
	if err != nil {
		sess.errText = "hash transcript: " + err.Error()
		httpError(w, http.StatusInternalServerError, errors.New(sess.errText))
		return
	}
	share, err := threshold.NewNetDKGShare(sess.manifest, transcript, sess.result)
	if err != nil {
		sess.errText = "build own share: " + err.Error()
		httpError(w, http.StatusInternalServerError, errors.New(sess.errText))
		return
	}
	dir := filepath.Join(s.dataDir, strings.ToLower(sess.manifest.SessionID))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		sess.errText = "create session dir: " + err.Error()
		httpError(w, http.StatusInternalServerError, errors.New(sess.errText))
		return
	}
	sharePath := filepath.Join(dir, fmt.Sprintf("as%d-share.json", s.index))
	transcriptPath := filepath.Join(dir, "transcript.json")
	if err := share.Save(sharePath); err != nil {
		sess.errText = "save own share: " + err.Error()
		httpError(w, http.StatusInternalServerError, errors.New(sess.errText))
		return
	}
	if err := threshold.SaveNetDKGTranscript(transcriptPath, transcript); err != nil {
		sess.errText = "save public transcript: " + err.Error()
		httpError(w, http.StatusInternalServerError, errors.New(sess.errText))
		return
	}
	sess.transcript = transcript
	sess.transcriptHash = hash
	sess.finalized = true
	log.Printf("dkgd: AS %d finalized session %s qual=%v transcript_hash=%s share=%s transcript=%s",
		s.index, sess.manifest.SessionID, transcript.Qual, hash, sharePath, transcriptPath)
	writeJSON(w, http.StatusOK, resultResponse(sess))
}

func resultResponse(sess *dkgSession) *threshold.NetDKGResultResponse {
	return &threshold.NetDKGResultResponse{Transcript: sess.transcript, TranscriptHash: sess.transcriptHash}
}

func (s *dkgServer) handleResult(w http.ResponseWriter, r *http.Request) {
	sess, err := s.session(r)
	if err != nil {
		httpError(w, dkgdStatusFor(err, http.StatusNotFound), err)
		return
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if !sess.finalized {
		httpError(w, http.StatusNotFound, fmt.Errorf("session has not finalized"))
		return
	}
	writeJSON(w, http.StatusOK, resultResponse(sess))
}

func (s *dkgServer) handleVerify(w http.ResponseWriter, r *http.Request) {
	sess, err := s.session(r)
	if err != nil {
		httpError(w, dkgdStatusFor(err, http.StatusNotFound), err)
		return
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if !sess.finalized || sess.transcript == nil || sess.result == nil {
		httpError(w, http.StatusConflict, fmt.Errorf("session has not finalized"))
		return
	}
	// Verify the artifact on disk, not just the in-memory result: this proves
	// that the persisted 0600 share file really matches the public transcript.
	sharePath := filepath.Join(s.dataDir, strings.ToLower(sess.manifest.SessionID), fmt.Sprintf("as%d-share.json", s.index))
	share, err := threshold.LoadNetDKGShare(sharePath, s.suite)
	if err != nil {
		httpError(w, http.StatusInternalServerError, fmt.Errorf("load persisted share: %w", err))
		return
	}
	matches := share.Index == s.index && share.VerifyForTranscript(s.suite, sess.transcript) == nil
	qual := false
	for _, q := range sess.transcript.Qual {
		if q == s.index {
			qual = true
			break
		}
	}
	writeJSON(w, http.StatusOK, threshold.NetDKGShareCheck{
		Index:          s.index,
		TranscriptHash: sess.transcriptHash,
		Matches:        matches,
		Qual:           qual,
	})
}

// dkgdStatusFor maps protocol sentinel errors to HTTP status codes.
func dkgdStatusFor(err error, fallback int) int {
	switch {
	case errors.Is(err, errNoSession):
		return http.StatusNotFound
	case errors.Is(err, threshold.ErrNetDKGSignature):
		return http.StatusUnauthorized
	case errors.Is(err, threshold.ErrNetDKGSession),
		errors.Is(err, threshold.ErrNetDKGRecipient),
		errors.Is(err, threshold.ErrNetDKGReplay),
		errors.Is(err, threshold.ErrNetDKGRole):
		return http.StatusConflict
	case errors.Is(err, threshold.ErrNetDKGMalformed):
		return http.StatusBadRequest
	default:
		return fallback
	}
}

func httpError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, struct {
		Error string `json:"error"`
	}{Error: err.Error()})
}

func readDKGDBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxDKGDBody)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, fmt.Errorf("read body: %w", err)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty body", threshold.ErrNetDKGMalformed)
	}
	return raw, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
