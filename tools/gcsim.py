#!/usr/bin/env python3
"""Spec 04 §6 (CFF 2.0) value-log GC model: two streams, cost-benefit victim.

Fixed-size records, N live keys, uniform or 80/20 overwrites. The log may hold
at most `budget` x live bytes; when a new segment would exceed it, GC collects
the cost-benefit victim (§6.8) and appends its survivors, key-sorted, to the
survivor stream. Prints value-log WA = (user + GC bytes) / user bytes.

  python3 tools/gcsim.py [budget] [skew] [ratio]
ratio = stored/uncompressed record size (1.0 = incompressible). The bound is
on uncompressed live, so compression gives the log budget/ratio of stored room.
"""
import random
import sys


def run(budget=1.5, skew=False, ratio=1.0, n=200_000, seg=1000, mult=10, seed=1):
    rnd = random.Random(seed)
    loc = {}                      # key -> segment id
    segs = {}                     # id -> [records, live set, sealed_at]
    nxt = [0]
    opened = {"w": None, "s": None}
    clock = [0]
    user = gc = 0
    cap_segs = int(budget * n / ratio / seg)   # whole segments the log may hold

    def new(stream):
        nxt[0] += 1
        segs[nxt[0]] = [0, set(), None, stream]
        opened[stream] = nxt[0]
        return nxt[0]

    def append(stream, k):
        s = opened[stream]
        if s is None or segs[s][0] >= seg:
            if s is not None:
                segs[s][2] = clock[0]
            while len(segs) >= cap_segs:
                collect()
            s = new(stream)
        old = loc.get(k)
        if old is not None and old in segs:
            segs[old][1].discard(k)
        segs[s][0] += 1
        segs[s][1].add(k)
        loc[k] = s

    def collect():
        nonlocal gc
        best, bid = -1.0, None
        for i in sorted(segs):            # tie-break: lowest id
            r, live, sealed, _ = segs[i]
            if sealed is None:
                continue
            u = len(live) / r
            score = (1 - u) * (clock[0] - sealed + 1) / (1 + u)
            if score > best:
                best, bid = score, i
        live = sorted(segs.pop(bid)[1])
        for k in live:
            gc += 1
            append("s", k)

    for k in range(n):
        clock[0] += 1
        append("w", k)
        user += 1
    load_user, load_gc = user, gc
    hot = n // 5
    for _ in range(n * mult):
        clock[0] += 1
        if skew and rnd.random() < 0.8:
            k = rnd.randrange(hot)
        else:
            k = rnd.randrange(n)
        append("w", k)
        user += 1
    steady = (user - load_user + gc - load_gc) / (user - load_user)
    return steady, len(segs) * seg * ratio / n


if __name__ == "__main__":
    b = float(sys.argv[1]) if len(sys.argv) > 1 else 1.5
    skew = len(sys.argv) > 2 and sys.argv[2] == "skew"
    ratio = float(sys.argv[3]) if len(sys.argv) > 3 else 1.0
    wa, space = run(b, skew, ratio)
    print(f"budget={b} skew={skew} ratio={ratio} vlog_wa_steady={wa:.3f} vlog_space={space:.3f}")
