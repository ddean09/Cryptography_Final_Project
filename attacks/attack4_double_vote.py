"""
Attack 4: Double voting, including a race.

voter_2 fires 8 different valid ballots at the server AT THE SAME TIME, hoping
two threads pass the "has this voter voted?" check before either records the
vote. Check 6 runs under a lock together with the board append, so exactly one
ballot is accepted. Then a late second ballot is also rejected.
"""
import threading

from _common import banner, outcome
from election import load_params
from voter import build_ballot, submit

params = load_params()
banner("ATTACK 4: double voting race (voter_2, 8 concurrent ballots)")

ballots = [build_ballot(params, "voter_2", 1)[0] for _ in range(8)]
replies = [None] * len(ballots)


def go(i):
    replies[i] = submit(ballots[i])


threads = [threading.Thread(target=go, args=(i,)) for i in range(len(ballots))]
for t in threads:
    t.start()
for t in threads:
    t.join()
accepted = sum(r["status"] == "ACCEPTED" for r in replies)
print(f"  concurrent ballots accepted: {accepted} of {len(replies)}  (expected exactly 1)")
outcome("late second ballot (voting for Carol)", submit(build_ballot(params, "voter_2", 2)[0]))
