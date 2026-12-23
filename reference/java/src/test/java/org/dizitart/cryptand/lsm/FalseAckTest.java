package org.dizitart.cryptand.lsm;

import org.dizitart.cryptand.container.Faults;
import org.dizitart.cryptand.container.Profile;
import org.dizitart.cryptand.container.Superblock;
import org.dizitart.cryptand.container.TreeId;
import org.dizitart.cryptand.key.Cke;
import org.dizitart.cryptand.value.Value;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertThrows;

/** F-277: a commit whose save failed must not return, whatever the committer does next. */
class FalseAckTest {

    @Test
    void aFailureClearedBeforeItIsReadStillFailsTheCommit(@TempDir Path dir) {
        Path path = dir.resolve("db.cryptand");
        Engine.Options o = new Engine.Options();
        o.profile = Profile.DESKTOP;
        o.durability = Superblock.Durability.SYNC;
        o.backgroundCompaction = false;
        Engine e = Engine.create(path, o);
        try {
            Faults.Plan dead = new Faults.Plan();
            dead.crashAtWrite = 0;
            Faults.arm(path, dead);
            Engine.afterAwaitHook = () -> {
                Engine.afterAwaitHook = null;
                while (e.committerFailure != null) {
                    Thread.onSpinWait(); // the committer clears it before each retry
                }
            };
            assertThrows(RuntimeException.class, () ->
                    e.batch().put(TreeId.FIRST_USER_TREE, Cke.encode(Value.i64(1)), new byte[8]).commit());
        } finally {
            Engine.afterAwaitHook = null;
            Faults.disarm(path);
            e.abandon();
        }
    }
}
