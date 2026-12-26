package org.dizitart.cryptand.lsm;

import org.dizitart.cryptand.container.BtreePage;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.PriorityQueue;

/**
 * F-309: the range deletes a walk in user-key order still needs, so a row is
 * tested against the ones open at its key and not against all of them. Bounds
 * and keys are in one form: all with the tree id, or all without.
 */
final class RangeSweep {
    private final List<RangeDelete> byBegin;
    private final boolean reverse;
    private int next;
    private final PriorityQueue<RangeDelete> open =
            new PriorityQueue<>(Comparator.comparingLong(RangeDelete::seq).reversed());

    RangeSweep(List<RangeDelete> rds, boolean reverse) {
        this.reverse = reverse;
        byBegin = new ArrayList<>(rds);
        byBegin.sort(reverse ? (a, b) -> BtreePage.memcmp(b.end(), a.end())
                : (a, b) -> BtreePage.memcmp(a.start(), b.start()));
    }

    /**
     * The greatest seq covering {@code key}, 0 if none. No call may go back in
     * the walk's order. CKE is prefix-free, so internal-key order is user-key order.
     */
    long seqAt(byte[] key) {
        while (next < byBegin.size() && (reverse ? before(key, byBegin.get(next).end())
                : !before(key, byBegin.get(next).start()))) {
            open.add(byBegin.get(next++));
        }
        while (!open.isEmpty() && (reverse ? before(key, open.peek().start()) : !before(key, open.peek().end()))) {
            open.poll();
        }
        return open.isEmpty() ? 0 : open.peek().seq();
    }

    private static boolean before(byte[] a, byte[] b) {
        return BtreePage.memcmp(a, b) < 0;
    }
}
