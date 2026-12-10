// Command dkgexport converts a completed network DKG session into the public
// DKG file plus per-AS share files consumed by asnode/publish/verifier.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"dvpn-sim/internal/threshold"
)

func main() {
	data := flag.String("data", "", "dkgd data root containing as0/as1/as2")
	session := flag.String("session", "", "network DKG session id (hex)")
	out := flag.String("out", "", "output directory")
	flag.Parse()
	if *data == "" || *session == "" || *out == "" {
		log.Fatal("usage: dkgexport -data DIR -session HEX -out DIR")
	}
	suite := threshold.NewSuite()
	var transcript *threshold.NetDKGTranscript
	for i := 0; i < 3; i++ {
		p := filepath.Join(*data, fmt.Sprintf("as%d", i), *session, "transcript.json")
		t, err := threshold.LoadNetDKGTranscript(p)
		if err != nil {
			log.Fatalf("transcript %s: %v", p, err)
		}
		if transcript == nil {
			transcript = t
		}
	}
	pub, err := transcript.ToPublicDKG()
	if err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(*out, "as-shares"), 0o700); err != nil {
		log.Fatal(err)
	}
	if err := pub.Save(filepath.Join(*out, "dkg.json")); err != nil {
		log.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		sp := filepath.Join(*data, fmt.Sprintf("as%d", i), *session, fmt.Sprintf("as%d-share.json", i))
		s, err := threshold.LoadNetDKGShare(sp, suite)
		if err != nil {
			log.Fatalf("share %s: %v", sp, err)
		}
		a, err := s.ToASShare(transcript)
		if err != nil {
			log.Fatal(err)
		}
		dst := filepath.Join(*out, "as-shares", fmt.Sprintf("as%d-share.json", i))
		if err := threshold.SaveASShare(dst, a); err != nil {
			log.Fatal(err)
		}
	}
	fmt.Printf("dkgexport: public dkg + 3 shares -> %s\n", *out)
}
