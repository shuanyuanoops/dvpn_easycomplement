#!/usr/bin/env bash
set -euo pipefail

# Stage P1 E2E verification:
#   3 independent dkgd (2-of-3 network DKG)
#   -> 3 independent asnode (auth-token + require-shuffle + /shuffle + /sign + /partial)
#   -> 2-of-3 signed RelayDirectory (RESTRICTED relay filtered out)
#   -> 2 anonymous clients (-private: encrypted subc: only, NO plaintext rcpt:)
#   -> cascaded 2-AS Neff shuffle + private route assignment
#   -> blinded EncryptedRouteEnvelope in DHT (NO plaintext matrix.json)
#   -> client fetch-route + per-relay verify-ticket + strict isolation assertions

TMP=/tmp/dvpn-p1-demo
rm -rf "$TMP"
mkdir -p "$TMP"

PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do
    kill "$p" 2>/dev/null || true
  done
}
trap cleanup EXIT

echo '== build =='
go build -o bin/dhtnode ./cmd/dhtnode
go build -o bin/dkgd ./cmd/dkgd
go build -o bin/dkgctl ./cmd/dkgctl
go build -o bin/dkgexport ./cmd/dkgexport
go build -o bin/asnode ./cmd/asnode
go build -o bin/matrixlab ./cmd/matrixlab

echo '== DHT cluster (3 nodes) =='
bin/dhtnode -addr 127.0.0.1:19401 > "$TMP/dht-1.log" 2>&1 & PIDS+=($!)
sleep .2
bin/dhtnode -addr 127.0.0.1:19402 -join 127.0.0.1:19401 > "$TMP/dht-2.log" 2>&1 & PIDS+=($!)
bin/dhtnode -addr 127.0.0.1:19403 -join 127.0.0.1:19401 > "$TMP/dht-3.log" 2>&1 & PIDS+=($!)
sleep .4

echo '== 2-of-3 network DKG (secret-derived Kyber longterm keys) =='
for i in 0 1 2; do
  bin/dkgd -index "$i" -listen "127.0.0.1:1745$i" -data "$TMP/dkgd/as$i" > "$TMP/dkgd-$i.log" 2>&1 & PIDS+=($!)
done
sleep .5
bin/dkgctl manifest -nodes "0=http://127.0.0.1:17450,1=http://127.0.0.1:17451,2=http://127.0.0.1:17452" \
  -threshold 2 -out "$TMP/dkg-manifest.json" >/dev/null
DKG_OUT=$(bin/dkgctl run -manifest "$TMP/dkg-manifest.json" -out "$TMP/dkg-report.json" 2>&1) || { echo "$DKG_OUT"; exit 1; }
DKG_SESSION=$(sed -n 's/.*session=\([0-9a-f]*\).*/\1/p' <<<"$DKG_OUT" | head -1)
[[ -n "$DKG_SESSION" ]] || { echo 'missing DKG session'; exit 1; }
bin/dkgexport -data "$TMP/dkgd" -session "$DKG_SESSION" -out "$TMP" >/dev/null

AS_TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
for i in 0 1 2; do
  bin/asnode -share "$TMP/as-shares/as$i-share.json" -dkg "$TMP/dkg.json" -listen "127.0.0.1:1748$i" \
    -auth-token "$AS_TOKEN" -require-shuffle > "$TMP/as$i.log" 2>&1 & PIDS+=($!)
done
sleep .4

echo '== init relays & anonymous clients (-private) =='
bin/matrixlab init -private -label relay-1 -kind relay -ip 10.200.0.1:18201 -as AS1 -operator-id op-1 -tier standard -stake 2000 -out "$TMP" >/dev/null
bin/matrixlab init -private -label relay-2 -kind relay -ip 10.200.0.1:18202 -as AS2 -operator-id op-2 -tier standard -stake 2000 -out "$TMP" >/dev/null
bin/matrixlab init -private -label relay-3 -kind relay -ip 10.200.0.1:18203 -as AS3 -operator-id op-3 -tier high_assurance -stake 3000 -out "$TMP" >/dev/null
bin/matrixlab init -private -label relay-4 -kind relay -ip 10.200.0.1:18204 -as AS4 -operator-id op-4 -tier standard -stake 2000 -out "$TMP" >/dev/null
bin/matrixlab init -private -label relay-bad -kind relay -ip 10.200.0.1:18205 -as AS5 -operator-id op-bad -tier standard -stake 2000 -out "$TMP" >/dev/null

bin/matrixlab init -private -label client-1 -kind client -ip 10.99.0.2 -dht 127.0.0.1:19401 -dkg "$TMP/dkg.json" -out "$TMP" >/dev/null
bin/matrixlab init -private -label client-2 -kind client -ip 10.99.0.3 -dht 127.0.0.1:19401 -dkg "$TMP/dkg.json" -out "$TMP" >/dev/null

echo '{"op-bad":"RESTRICTED"}' > "$TMP/status.json"

echo '== 2-of-3 AS committee signs RelayDirectory (filters RESTRICTED) =='
bin/matrixlab sign-directory -dir "$TMP" -dkg "$TMP/dkg.json" \
  -as0 http://127.0.0.1:17480 -as1 http://127.0.0.1:17481 -as-token "$AS_TOKEN" \
  -epoch 1 -ttl 30m -status-file "$TMP/status.json" -dht 127.0.0.1:19401 \
  -out "$TMP/directory.json"

echo '== cascaded 2-AS shuffle + private route assignment (NO plaintext matrix) =='
bin/matrixlab assign-private -dir "$TMP" -dkg "$TMP/dkg.json" -directory "$TMP/directory.json" \
  -dht 127.0.0.1:19401 -as0 http://127.0.0.1:17480 -as1 http://127.0.0.1:17481 -as-token "$AS_TOKEN" \
  -out-dir "$TMP/envelopes"

[[ ! -e "$TMP/matrix.json" ]] || { echo 'FAIL: plaintext matrix.json must not exist'; exit 1; }

echo '== clients fetch & verify encrypted route envelopes from DHT =='
bin/matrixlab fetch-route -priv "$TMP/priv-client-1.json" -dkg "$TMP/dkg.json" \
  -dht 127.0.0.1:19401 -out "$TMP/route-client-1.json"
bin/matrixlab fetch-route -priv "$TMP/priv-client-2.json" -dkg "$TMP/dkg.json" \
  -dht 127.0.0.1:19401 -out "$TMP/route-client-2.json"

echo '== assert hop isolation, unlinkability, envelope confidentiality, and per-relay ticket verification =='
python3 - "$TMP" <<'PY'
import base64, glob, json, os, subprocess, sys

tmp = sys.argv[1]
dir_doc = json.load(open(f"{tmp}/directory.json"))
assert len(dir_doc["relays"]) == 4, dir_doc
bad_pub = json.load(open(f"{tmp}/pub-relay-bad.json"))["pub"]
for r in dir_doc["relays"]:
    assert r["pub"] != bad_pub, "RESTRICTED relay leaked into directory"

# Build pub -> label map for relays.
pub2label = {}
for f in glob.glob(f"{tmp}/pub-relay-*.json"):
    lbl = os.path.basename(f)[len("pub-"):-len(".json")]
    pub2label[json.load(open(f))["pub"]] = lbl

# Envelopes must not leak client pubs or relay pubs in plaintext.
client_pubs = [json.load(open(f"{tmp}/pub-client-{i}.json"))["pub"] for i in (1, 2)]
for ef in glob.glob(f"{tmp}/envelopes/route-*.json"):
    raw = open(ef).read()
    for cp in client_pubs:
        cp_hex = base64.b64decode(cp).hex()
        assert cp not in raw and cp_hex not in raw, f"envelope leaked client pub: {ef}"
    for rp in pub2label:
        rp_hex = base64.b64decode(rp).hex()
        assert rp not in raw and rp_hex not in raw, f"envelope leaked relay pub: {ef}"

for ci in (1, 2):
    cp = client_pubs[ci - 1]
    cp_hex = base64.b64decode(cp).hex()
    bundle = json.load(open(f"{tmp}/route-client-{ci}.json"))
    hops = bundle["hops"]
    tickets = bundle["tickets"]
    assert len({h["as"] for h in hops}) == 3, "hops must span 3 distinct ASes"
    assert len({t["token"] for t in tickets}) == 3, "hop tokens must be pairwise distinct"

    t_raw = [json.dumps(t) for t in tickets]
    for i, tr in enumerate(t_raw):
        assert cp not in tr and cp_hex not in tr, f"client-{ci} ticket[{i}] leaked ClientPub"
    # Entry ticket cannot see Exit; Middle cannot see Entry; Exit cannot see Entry or Middle.
    assert hops[2]["pub"] not in t_raw[0], "Entry ticket leaked ExitPub"
    assert hops[0]["pub"] not in t_raw[1], "Middle ticket leaked EntryPub"
    assert hops[0]["pub"] not in t_raw[2] and hops[1]["pub"] not in t_raw[2], "Exit ticket leaked Entry/Middle"

    # Each relay verifies its own ticket (PASS) and rejects another hop's ticket (FAIL).
    for i in range(3):
        tpath = f"{tmp}/ticket-c{ci}-h{i}.json"
        with open(tpath, "w") as fh:
            json.dump(tickets[i], fh)
        my_lbl = pub2label[hops[i]["pub"]]
        other_lbl = pub2label[hops[(i + 1) % 3]["pub"]]
        subprocess.run(
            ["bin/matrixlab", "verify-ticket", "-priv", f"{tmp}/priv-{my_lbl}.json", "-dkg", f"{tmp}/dkg.json", "-ticket", tpath],
            check=True, stdout=subprocess.DEVNULL,
        )
        res = subprocess.run(
            ["bin/matrixlab", "verify-ticket", "-priv", f"{tmp}/priv-{other_lbl}.json", "-dkg", f"{tmp}/dkg.json", "-ticket", tpath],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        assert res.returncode != 0, f"wrong relay {other_lbl} accepted ticket for {my_lbl}"

print("OK: Stage P1 private routing passed (2-of-3 signed directory, cascaded 2-AS shuffle, blinded encrypted envelopes, hop-isolated committee tickets)")
PY
