package onioncircuit

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"dvpn-sim/internal/privroute"
	"net"
	"time"
)

// Lab-only endpoint challenge. A fresh X25519 shared secret and the
// receipt signature bind both keys to the UDP socket, outside metered cells.
const probeDomain = "\xffdvpn/lab/probe/v1"

func probeMessage(secret, challenge []byte) []byte {
	h := sha256.New()
	h.Write([]byte(probeDomain))
	h.Write(secret)
	h.Write(challenge)
	return h.Sum(nil)
}
func ProbeRelay(d privroute.RelayDescriptor) bool {
	if len(d.ReceiptPub) != ed25519.PublicKeySize {
		return false
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return false
	}
	pub, err := ecdh.X25519().NewPublicKey(d.Pub)
	if err != nil {
		return false
	}
	shared, err := key.ECDH(pub)
	if err != nil {
		return false
	}
	udp, err := net.DialTimeout("udp4", d.Addr, time.Second)
	if err != nil {
		return false
	}
	defer udp.Close()
	udp.SetDeadline(time.Now().Add(450 * time.Millisecond))
	challenge := key.PublicKey().Bytes()
	if _, err = udp.Write(append([]byte(probeDomain), challenge...)); err != nil {
		return false
	}
	var reply [65]byte
	n, err := udp.Read(reply[:])
	return err == nil && ed25519.Verify(d.ReceiptPub, probeMessage(shared, challenge), reply[:n])
}

func (r *RelayNode) probe(raw []byte, addr *net.UDPAddr) bool {
	if len(raw) != len(probeDomain)+32 || !bytes.HasPrefix(raw, []byte(probeDomain)) {
		return false
	}
	if r.LoadDirectory == nil || r.Meter == nil || len(r.Meter.ReceiptPriv) != ed25519.PrivateKeySize {
		return true
	}
	challenge := raw[len(probeDomain):]
	peer, err := ecdh.X25519().NewPublicKey(challenge)
	if err != nil {
		return true
	}
	key, err := ecdh.X25519().NewPrivateKey(r.RelayPriv)
	if err != nil {
		return true
	}
	secret, err := key.ECDH(peer)
	if err == nil {
		_, _ = r.conn.WriteToUDP(ed25519.Sign(r.Meter.ReceiptPriv, probeMessage(secret, challenge)), addr)
	}
	return true
}
