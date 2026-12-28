package web

import "embed"

// Assets embeds the static Client UI, Relay UI, Lab Console, and shared styles/JS
// into the dvpn-lab Go binary with zero external frontend build dependencies.
//
//go:embed shared/* portal/* lab/* client/* dest/* auditor/* relay/* market/*
var Assets embed.FS
