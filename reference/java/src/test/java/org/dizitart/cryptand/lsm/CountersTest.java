package org.dizitart.cryptand.lsm;

import org.dizitart.cryptand.container.Profile;
import org.dizitart.cryptand.container.Superblock;
import org.dizitart.cryptand.container.TreeId;
import org.dizitart.cryptand.key.Cke;
import org.dizitart.cryptand.value.Value;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.Arrays;
import java.util.Random;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** 04 §6.7: counters move at write time and equal a recount of the live keys. */
class CountersTest {

    private static final int T = TreeId.FIRST_USER_TREE;

    @Test
    void countersMatchARecount(@TempDir Path dir) {
        Engine.Options o = new Engine.Options();
        o.profile = Profile.MOBILE;
        o.durability = Superblock.Durability.OS;
        Random rnd = new Random(7);
        TreeMap<Integer, Integer> live = new TreeMap<>(); // key -> value length
        try (Engine e = Engine.create(dir.resolve("c.cryptand"), o)) {
            for (int i = 0; i < 3000; i++) {
                int k = rnd.nextInt(400);
                int r = rnd.nextInt(20);
                if (r == 0) {
                    int hi = k + rnd.nextInt(30);
                    e.batch().removeRange(T, key(k), key(hi)).commit();
                    live.subMap(k, hi).clear();
                } else if (r < 4) {
                    e.batch().remove(T, key(k)).commit();
                    live.remove(k);
                } else {
                    int len = rnd.nextBoolean() ? 20 : 200 + rnd.nextInt(3000);
                    byte[] v = new byte[len];
                    rnd.nextBytes(v);
                    e.batch().put(T, key(k), v).commit();
                    live.put(k, len);
                }
                if (i % 500 == 0) {
                    e.commitNow(true);
                }
            }
            e.commitNow(true);
            long inline = 0, raw = 0;
            int vlogMin = (int) e.superblock().vlogMin;
            for (var en : live.entrySet()) {
                int ck = key(en.getKey()).length;
                if (en.getValue() > vlogMin) {
                    raw += ck + en.getValue();
                    inline += ck;
                } else {
                    inline += ck + en.getValue();
                }
            }
            assertEquals(inline, e.superblock().liveKeyBytes, "live_key_bytes");
            assertEquals(raw, e.liveLogicalBytes() - e.superblock().liveKeyBytes, "Σ live_raw");
        }
    }

    private static byte[] key(int i) {
        return Cke.encode(new Value.NitriteId(i));
    }
}
