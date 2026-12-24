package dhtnet

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultRecordTTL is the default lifetime of stored DHT records when a
	// caller does not specify an explicit expiration duration.
	DefaultRecordTTL = 1 * time.Hour

	// defaultGetHops bounds recursive peer forwarding for missing keys.
	defaultGetHops = 3

	// maxConcurrentGetForwards bounds goroutines spawned by serve() for
	// forwarding cache misses so a flood cannot exhaust goroutines.
	maxConcurrentGetForwards = 64

	// defaultGCInterval controls periodic eviction of expired records.
	defaultGCInterval = 10 * time.Second
)

type message struct {
	Op        string   `json:"op"`
	Key       string   `json:"key,omitempty"`
	Val       []byte   `json:"val,omitempty"`
	Addr      string   `json:"addr,omitempty"`
	TTL       int      `json:"ttl,omitempty"`
	ExpireSec int64    `json:"expire_sec,omitempty"`
	Hops      int      `json:"hops,omitempty"`
	Visited   []string `json:"visited,omitempty"`
	K         int      `json:"k,omitempty"`
	Peers     []string `json:"peers,omitempty"`
}

type response struct {
	Found bool     `json:"found"`
	Val   []byte   `json:"val,omitempty"`
	Peers []string `json:"peers,omitempty"`
}

type record struct {
	val       []byte
	expiresAt time.Time
}

type Node struct {
	ID        [32]byte
	Addr      string
	Peers     []string
	RecordTTL time.Duration

	conn      *net.UDPConn
	mu        sync.RWMutex
	store     map[string]record
	done      chan struct{}
	closeOnce sync.Once
	fwdSem    chan struct{}
}

func New(addr string, peers []string) (*Node, error) {
	u, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp", u)
	if err != nil {
		return nil, err
	}
	listenAddr := c.LocalAddr().String()
	n := &Node{
		ID:        sha256.Sum256([]byte(listenAddr)),
		Addr:      listenAddr,
		RecordTTL: DefaultRecordTTL,
		conn:      c,
		store:     map[string]record{},
		done:      make(chan struct{}),
		fwdSem:    make(chan struct{}, maxConcurrentGetForwards),
	}
	n.addPeersLocked(peers)
	go n.serve()
	go n.gcLoop()
	return n, nil
}

func (n *Node) Close() error {
	n.closeOnce.Do(func() {
		close(n.done)
	})
	return n.conn.Close()
}

func (n *Node) defaultTTL() time.Duration {
	if n.RecordTTL > 0 {
		return n.RecordTTL
	}
	return DefaultRecordTTL
}

func (n *Node) addPeersLocked(candidates []string) {
	seen := make(map[string]struct{}, len(n.Peers)+len(candidates))
	for _, p := range n.Peers {
		seen[p] = struct{}{}
	}
	for _, p := range candidates {
		if p == "" || p == n.Addr {
			continue
		}
		if _, err := net.ResolveUDPAddr("udp", p); err != nil {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		n.Peers = append(n.Peers, p)
	}
}

func (n *Node) putLocal(key string, val []byte, ttl time.Duration) {
	if ttl <= 0 {
		ttl = n.defaultTTL()
	}
	n.mu.Lock()
	n.store[key] = record{
		val:       append([]byte(nil), val...),
		expiresAt: time.Now().Add(ttl),
	}
	n.mu.Unlock()
}

func (n *Node) getLocal(key string) ([]byte, bool) {
	now := time.Now()
	n.mu.RLock()
	rec, ok := n.store[key]
	n.mu.RUnlock()
	if !ok {
		return nil, false
	}
	if !rec.expiresAt.IsZero() && now.After(rec.expiresAt) {
		n.mu.Lock()
		if cur, exists := n.store[key]; exists && !cur.expiresAt.IsZero() && now.After(cur.expiresAt) {
			delete(n.store, key)
		}
		n.mu.Unlock()
		return nil, false
	}
	return append([]byte(nil), rec.val...), true
}

func (n *Node) gcLoop() {
	ticker := time.NewTicker(defaultGCInterval)
	defer ticker.Stop()
	for {
		select {
		case <-n.done:
			return
		case now := <-ticker.C:
			n.mu.Lock()
			for k, rec := range n.store {
				if !rec.expiresAt.IsZero() && now.After(rec.expiresAt) {
					delete(n.store, k)
				}
			}
			n.mu.Unlock()
		}
	}
}

func (n *Node) serve() {
	buf := make([]byte, 64*1024)
	for {
		nn, remote, err := n.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		var m message
		if json.Unmarshal(buf[:nn], &m) != nil {
			continue
		}
		switch m.Op {
		case "join":
			n.mu.Lock()
			if m.Addr != "" {
				n.addPeersLocked([]string{m.Addr})
			}
			peers := append([]string(nil), n.Peers...)
			n.mu.Unlock()
			peers = append(peers, n.Addr)
			writeResp(n.conn, remote, response{Peers: peers})
		case "put":
			ttl := n.defaultTTL()
			if m.ExpireSec > 0 {
				ttl = time.Duration(m.ExpireSec) * time.Second
			}
			n.putLocal(m.Key, m.Val, ttl)
			writeResp(n.conn, remote, response{Found: true})
			if m.TTL > 0 {
				expSec := int64(ttl / time.Second)
				if expSec <= 0 {
					expSec = 1
				}
				for _, p := range n.closest(m.Key, m.K) {
					if p == n.Addr {
						continue
					}
					go rpc(p, message{
						Op:        "put",
						Key:       m.Key,
						Val:       m.Val,
						TTL:       m.TTL - 1,
						ExpireSec: expSec,
						K:         m.K,
					}, 200*time.Millisecond)
				}
			}
		case "get":
			if v, ok := n.getLocal(m.Key); ok {
				writeResp(n.conn, remote, response{Found: true, Val: v})
				continue
			}
			hops := m.Hops
			if hops <= 0 {
				writeResp(n.conn, remote, response{Found: false})
				continue
			}
			// Forward asynchronously with hop limit and visited set so serve()
			// never deadlocks on mutually recursive peer lookups.
			select {
			case n.fwdSem <- struct{}{}:
				msgCopy := m
				remoteCopy := *remote
				go func() {
					defer func() { <-n.fwdSem }()
					n.forwardGet(&remoteCopy, msgCopy)
				}()
			default:
				writeResp(n.conn, remote, response{Found: false})
			}
		}
	}
}

func (n *Node) forwardGet(remote *net.UDPAddr, m message) {
	visited := make(map[string]struct{}, len(m.Visited)+1)
	nextVisited := make([]string, 0, len(m.Visited)+1)
	for _, v := range m.Visited {
		if _, ok := visited[v]; !ok {
			visited[v] = struct{}{}
			nextVisited = append(nextVisited, v)
		}
	}
	if _, ok := visited[n.Addr]; !ok {
		visited[n.Addr] = struct{}{}
		nextVisited = append(nextVisited, n.Addr)
	}

	n.mu.RLock()
	peers := append([]string(nil), n.Peers...)
	n.mu.RUnlock()

	for _, p := range peers {
		if _, seen := visited[p]; seen {
			continue
		}
		if r, ok := rpc(p, message{
			Op:      "get",
			Key:     m.Key,
			Hops:    m.Hops - 1,
			Visited: nextVisited,
			K:       m.K,
		}, 200*time.Millisecond); ok && r.Found {
			writeResp(n.conn, remote, r)
			return
		}
	}
	writeResp(n.conn, remote, response{Found: false})
}

func writeResp(c *net.UDPConn, addr *net.UDPAddr, r response) {
	b, _ := json.Marshal(r)
	_, _ = c.WriteToUDP(b, addr)
}

func rpc(addr string, m message, timeout time.Duration) (response, bool) {
	u, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return response{}, false
	}
	c, err := net.DialUDP("udp", nil, u)
	if err != nil {
		return response{}, false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	b, _ := json.Marshal(m)
	if _, err := c.Write(b); err != nil {
		return response{}, false
	}
	buf := make([]byte, 64*1024)
	n, err := c.Read(buf)
	if err != nil {
		return response{}, false
	}
	var r response
	if json.Unmarshal(buf[:n], &r) != nil {
		return response{}, false
	}
	return r, true
}

// Join asks a bootstrap node for its peers and advertises this node's actual
// listening address (not the ephemeral RPC source port).
func (n *Node) Join(bootstrap string) error {
	r, ok := rpc(bootstrap, message{Op: "join", Addr: n.Addr}, 500*time.Millisecond)
	if !ok {
		return errors.New("dhtnet: join failed")
	}
	n.mu.Lock()
	n.addPeersLocked(r.Peers)
	n.mu.Unlock()
	return nil
}

// Discover queries a bootstrap node for its peer list WITHOUT registering
// this node's ephemeral listen address in the bootstrap's peer table.
// Short-lived CLI put/get callers MUST use Discover so dead ephemeral ports
// never accumulate in persistent DHT nodes.
func (n *Node) Discover(bootstrap string) error {
	r, ok := rpc(bootstrap, message{Op: "join"}, 500*time.Millisecond)
	if !ok {
		return errors.New("dhtnet: discover failed")
	}
	n.mu.Lock()
	n.addPeersLocked(r.Peers)
	n.mu.Unlock()
	return nil
}

// PutReliable writes locally and waits for at least one peer to acknowledge.
func (n *Node) PutReliable(key string, val []byte, k int) error {
	return n.PutReliableWithTTL(key, val, k, n.defaultTTL())
}

// PutReliableWithTTL writes locally with an explicit record TTL and replicates
// concurrently to all known peers so updates never stall behind dead peers or
// leave stale values on sibling replicas.
func (n *Node) PutReliableWithTTL(key string, val []byte, k int, ttl time.Duration) error {
	if ttl <= 0 {
		ttl = n.defaultTTL()
	}
	n.putLocal(key, val, ttl)
	n.mu.RLock()
	peers := append([]string(nil), n.Peers...)
	n.mu.RUnlock()
	expSec := int64(ttl / time.Second)
	if expSec <= 0 {
		expSec = 1
	}
	var (
		wg      sync.WaitGroup
		acks    atomic.Int32
		targets int
	)
	for _, p := range peers {
		if p == n.Addr {
			continue
		}
		targets++
		peer := p
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok := rpc(peer, message{
				Op:        "put",
				Key:       key,
				Val:       val,
				TTL:       0,
				ExpireSec: expSec,
				K:         k,
			}, 500*time.Millisecond); ok {
				acks.Add(1)
			}
		}()
	}
	wg.Wait()
	if targets > 0 && acks.Load() == 0 {
		return errors.New("dhtnet: no peer acknowledged")
	}
	return nil
}

func (n *Node) Put(key string, val []byte, k int) {
	n.PutWithTTL(key, val, k, n.defaultTTL())
}

// PutWithTTL stores a record locally with an explicit expiration lifetime and
// replicates it asynchronously to the k closest peers.
func (n *Node) PutWithTTL(key string, val []byte, k int, ttl time.Duration) {
	if ttl <= 0 {
		ttl = n.defaultTTL()
	}
	n.putLocal(key, val, ttl)
	expSec := int64(ttl / time.Second)
	if expSec <= 0 {
		expSec = 1
	}
	for _, p := range n.closest(key, k) {
		if p == n.Addr {
			continue
		}
		go rpc(p, message{
			Op:        "put",
			Key:       key,
			Val:       val,
			TTL:       1,
			ExpireSec: expSec,
			K:         k,
		}, 300*time.Millisecond)
	}
}

func (n *Node) Get(key string, k int) ([]byte, error) {
	if v, ok := n.getLocal(key); ok {
		return v, nil
	}
	n.mu.RLock()
	peers := append([]string(nil), n.Peers...)
	n.mu.RUnlock()
	visited := []string{n.Addr}
	for _, p := range peers {
		if p == n.Addr {
			continue
		}
		if r, ok := rpc(p, message{
			Op:      "get",
			Key:     key,
			Hops:    defaultGetHops,
			Visited: visited,
			K:       k,
		}, 400*time.Millisecond); ok && r.Found {
			return r.Val, nil
		}
	}
	return nil, errors.New("dhtnet: key not found")
}

func (n *Node) closest(key string, k int) []string {
	if k <= 0 {
		return nil
	}
	target := sha256.Sum256([]byte(key))
	n.mu.RLock()
	seen := make(map[string]struct{}, len(n.Peers)+1)
	all := make([]string, 0, len(n.Peers)+1)
	for _, p := range n.Peers {
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			all = append(all, p)
		}
	}
	n.mu.RUnlock()
	if _, ok := seen[n.Addr]; !ok {
		all = append(all, n.Addr)
	}
	sort.Slice(all, func(i, j int) bool {
		hi := sha256.Sum256([]byte(all[i]))
		hj := sha256.Sum256([]byte(all[j]))
		for b := 0; b < 32; b++ {
			di := hi[b] ^ target[b]
			dj := hj[b] ^ target[b]
			if di != dj {
				return di < dj
			}
		}
		return false
	})
	if k > len(all) {
		k = len(all)
	}
	return all[:k]
}
