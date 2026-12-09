"""
Attack 11: Slowloris denial of service (availability).

The attacker opens many connections and never sends anything, hoping to tie up
server threads so real voters can't get through. The old server set only a
per-read timeout, so a client trickling a byte at a time could hold a thread
forever. Now:
  * at most 32 concurrent connections (extras are dropped immediately)
  * a 5 s TLS-handshake/read timeout and a 15 s budget per connection
The server is briefly saturated, then recovers on its own. This test uses a
throwaway invalid ballot as its probe, so no real vote is used up.
"""
import socket
import time

from _common import banner
from election import load_params
from voter import build_ballot, submit
from crypto_utils import new_ed_key

banner("ATTACK 11: slowloris (40 idle connections)")
params = load_params()
probe, _ = build_ballot(params, "voter_99", 0, new_ed_key())   # rejected at check 1 = server alive


def probe_server(label):
    try:
        reply = submit(probe)
        print(f"  {label:<36} server responds: {reply.get('reason')}")
    except (OSError, ConnectionError) as e:
        print(f"  {label:<36} server unavailable ({type(e).__name__})")


idle = [socket.create_connection(("127.0.0.1", 5050)) for _ in range(40)]
time.sleep(0.3)
probe_server("while 40 idle connections are open:")
print("  waiting 6 s for the server's timeouts to drop the idle connections...")
time.sleep(6)
probe_server("after the timeouts:")
for s in idle:
    s.close()
