#!/usr/bin/env bash
# Full demo: new election, honest voters, every attack, close, threshold tally,
# public verification. Run from anywhere:  bash run_demo.sh
set -u
cd "$(dirname "$0")"
PY=python3
step() { printf '\n\033[1m### %s\033[0m\n' "$*"; }

step "Setup"
$PY setup_election.py

step "Start election server"
$PY -u server.py > public/server.log 2>&1 &
SERVER=$!
trap 'kill -TERM $SERVER 2>/dev/null' EXIT
sleep 1

step "voter_1 votes Alice THROUGH the eavesdropping proxy (attack 1)"
$PY -u attacks/attack1_eavesdrop.py --once &
PROXY=$!
sleep 0.5
$PY voter.py --id voter_1 --choice 0 --port 6000
wait $PROXY

$PY attacks/attack2_malicious_ballot.py
$PY attacks/attack3_replay_tamper_copy.py
$PY attacks/attack4_double_vote.py          # voter_2's single accepted vote: Bob
$PY attacks/attack5_vote_selling.py         # voter_5's (sold) vote: Carol
$PY attacks/attack7_mitm_fake_ack.py
$PY attacks/attack11_slowloris.py

step "Remaining honest voters"
$PY voter.py --id voter_3 --choice 0
$PY voter.py --id voter_4 --choice 1 --audit
$PY voter.py --id voter_4 --choice 1

step "Close the election (server seals the board)"
kill -TERM $SERVER; wait $SERVER 2>/dev/null; trap - EXIT
tail -n 2 public/server.log

step "Trustees 1 and 3 publish decryption shares (2-of-3)"
$PY trustee.py --id 1
$PY trustee.py --id 3
step "Tally"
$PY tally.py
step "Public verification"
$PY verify.py
$PY verify.py --receipt receipts/voter_4.json

$PY attacks/attack6_trustee_oracle.py
$PY attacks/attack8_weak_fiat_shamir.py
$PY attacks/attack9_nonce_reuse.py
$PY attacks/attack10_small_group.py
