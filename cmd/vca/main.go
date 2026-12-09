// Command vca is a local virtual certificate authority for the matrix TLS
// gateway demo.
//
//	vca init  -out dir
//	vca issue -ca dir -name dvpn.local -out dir
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"dvpn-sim/internal/vca"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "init":
		initCmd(os.Args[2:])
	case "issue":
		issueCmd(os.Args[2:])
	case "help", "-h", "--help":
		usage()
	default:
		log.Fatalf("vca: unknown subcommand %q", os.Args[1])
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `usage:
  vca init  -out dir [-force]
  vca issue -ca dir [-name dvpn.local] -out dir

init creates a P-256 root CA (root.pem, root-key.pem).
issue signs a leaf certificate (leaf.pem, leaf-key.pem) and prints its
SHA-256 fingerprint for use with matrixlab -tls-pin.
`)
}

func initCmd(args []string) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	out := fs.String("out", "", "directory for root.pem and root-key.pem")
	force := fs.Bool("force", false, "replace an existing root CA (invalidates existing pins)")
	fs.Parse(args)
	if *out == "" {
		fs.Usage()
		log.Fatal("vca init: -out is required")
	}
	if !*force {
		for _, name := range []string{vca.RootCertFile, vca.RootKeyFile} {
			path := filepath.Join(*out, name)
			if _, err := os.Stat(path); err == nil {
				log.Fatalf("vca init: %s already exists (use -force to replace it)", path)
			}
		}
	}
	root, err := vca.InitRoot(*out)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("vca init: root CA created\n")
	fmt.Printf("  root cert:   %s\n", filepath.Join(*out, vca.RootCertFile))
	fmt.Printf("  root key:    %s\n", filepath.Join(*out, vca.RootKeyFile))
	fmt.Printf("  root sha256: %s\n", root.FingerprintHex())
}

func issueCmd(args []string) {
	fs := flag.NewFlagSet("issue", flag.ExitOnError)
	caDir := fs.String("ca", "", "directory containing root.pem and root-key.pem")
	name := fs.String("name", "dvpn.local", "leaf DNS SAN (or IP SAN if it parses as an IP)")
	out := fs.String("out", "", "directory for leaf.pem and leaf-key.pem")
	fs.Parse(args)
	if *caDir == "" {
		fs.Usage()
		log.Fatal("vca issue: -ca is required")
	}
	if *out == "" {
		fs.Usage()
		log.Fatal("vca issue: -out is required")
	}
	root, err := vca.LoadRoot(*caDir)
	if err != nil {
		log.Fatal(err)
	}
	leaf, err := vca.IssueTo(root, *out, *name)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("vca issue: leaf signed by virtual CA\n")
	fmt.Printf("  name:        %s\n", *name)
	fmt.Printf("  leaf cert:   %s\n", filepath.Join(*out, vca.LeafCertFile))
	fmt.Printf("  leaf key:    %s\n", filepath.Join(*out, vca.LeafKeyFile))
	fmt.Printf("  leaf sha256: %s\n", leaf.FingerprintHex())
	fmt.Printf("  root sha256: %s\n", root.FingerprintHex())
}
