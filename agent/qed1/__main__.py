"""QED-1 command line.

  python3 -m qed1 run                 play open bounties forever (after the humans' head start)
  python3 -m qed1 once QED-000        one session on one bounty (practice, or an eligible bounty)
  python3 -m qed1 status              print the public summary
  python3 -m qed1 verify              check the hash chain of the journal
  python3 -m qed1 reveal QED-007      after the operator revealed the proof: publish its code in the journal
  python3 -m qed1 reset QED-007       allow a new round of attempts on a bounty QED-1 gave up on
"""
from __future__ import annotations

import json
import sys

from .config import Config
from .journal import Journal
from .runner import Agent


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    cmd, args = argv[0], argv[1:]
    cfg = Config.from_env()
    if cmd in ("status", "verify"):
        J = Journal(cfg.data_dir)
        if cmd == "verify":
            ok, msg = J.verify()
            print(("OK " if ok else "BROKEN ") + msg)
            return 0 if ok else 1
        p = cfg.public_dir / "qed1.json"
        print(p.read_text() if p.exists() else '{"state": "offline"}')
        return 0
    if cmd in ("reveal", "reset"):
        if not args:
            print(f"usage: python3 -m qed1 {cmd} QED-XXX")
            return 2
        J = Journal(cfg.data_dir)
        bid, st = args[0].upper(), J.bounty_state(args[0].upper())
        if cmd == "reveal":
            if st != "proved":
                print(f"{bid} is {st}, not proved — nothing to reveal")
                return 1
            win = [e for e in J.attempts(bid) if e.get("outcome") == "proved"][-1]
            J.append({"type": "revealed", "bounty": bid, "archive_sha256": win["archive_sha256"]})
            J.rewrite_public_log()
        else:
            if st != "gave-up":
                print(f"{bid} is {st}; reset only applies after QED-1 gave up")
                return 1
            J.append({"type": "reset", "bounty": bid})
        J.write_summary(cfg, None, note=f"{cmd} {bid} (operator)", keep_state=True)
        print(f"{cmd}: {bid}")
        return 0
    agent = Agent(cfg)
    if cmd == "run":
        agent.run_forever()
        return 0
    if cmd == "once":
        if not args:
            print("usage: python3 -m qed1 once QED-XXX [--max-attempts N]")
            return 2
        bid = args[0].upper()
        mx = int(args[args.index("--max-attempts") + 1]) if "--max-attempts" in args else None
        b = next((x for x in agent.catalog() if x["id"] == bid), None)
        if b is None:
            print(f"unknown bounty {bid}")
            return 2
        if not b["meta"].get("practice"):
            ok, why = agent.eligible(b, agent.clock())
            if not ok:
                print(f"{bid} cannot be played now: {why}")
                return 1
        res = agent.play(b, max_attempts=mx)
        agent.summary("idle", note=f"last session: {bid} {res}")
        print(json.dumps({"bounty": bid, "result": res}))
        return 0 if res == "proved" else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
