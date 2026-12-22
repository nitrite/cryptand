package org.dizitart.cryptand.lsm;

import org.dizitart.cryptand.Snapshot;
import org.dizitart.cryptand.container.Superblock;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;

/** F-261: closing a scan at a pin's seq must not remove the pin's own retention entry. */
class SnapshotRetentionTest {
    @Test
    void aScanAtAPinDoesNotReleaseThePinsClock(@TempDir Path dir) {
        AtomicLong clock = new AtomicLong(10_000);
        Engine.Options o = new Engine.Options();
        o.durability = Superblock.Durability.NONE;
        o.backgroundCompaction = false;
        o.clock = clock::get;
        Engine e = Engine.create(dir.resolve("r.cff"), o);
        byte[] k = "k".getBytes(), v = "v".getBytes();
        e.batch().putWithExpiry(1, k, v, 10_500).commit(); // expires between the two clocks
        e.commitNow(true);
        Snapshot pin = e.pin(); // clock 10 000
        clock.set(11_000);
        // Same seq and commit as the pin, a later clock; closing it must leave the pin's entry.
        try (Engine.Cursor c = e.scan(1, null, null, false, pin.seq(), clock.get())) {
            c.next();
        }
        e.compact(); // to the last level: drops what the clock floor says expired
        assertArrayEquals(v, e.get(1, k, pin.seq(), 10_000), "the pin still sees it at its own clock");
        e.unpin(pin);
        e.close();
    }
}
