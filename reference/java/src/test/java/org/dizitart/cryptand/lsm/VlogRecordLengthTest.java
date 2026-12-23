package org.dizitart.cryptand.lsm;

import org.dizitart.cryptand.CorruptionException;
import org.dizitart.cryptand.util.Crc32c;

import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertThrows;

/** F-278: an encrypted value-log record too short for its tag is corrupt, not an index error. */
class VlogRecordLengthTest {

    @Test
    void anEncryptedRecordTooShortForItsTagIsCorrupt() {
        for (int len = 0; len < 41; len++) {
            for (boolean goodCrc : new boolean[] {false, true}) {
                byte[] b = new byte[400];
                Arrays.fill(b, (byte) 0xA5);
                b[0] = (byte) len;
                if (goodCrc && len >= 12) {
                    if (len >= 25) {
                        b[21] = 0; // rflags
                    }
                    int crc = Crc32c.seeded(7, b, 9, len - 12);
                    for (int i = 0; i < 4; i++) {
                        b[len - 3 + i] = (byte) (crc >>> (8 * i));
                    }
                }
                assertThrows(CorruptionException.class,
                        () -> VlogSegment.decodeEncryptedRecord(b, 0, b.length, 1, 64, null, 7));
            }
        }
    }
}
