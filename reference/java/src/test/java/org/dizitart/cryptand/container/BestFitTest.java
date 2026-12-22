package org.dizitart.cryptand.container;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** 01 §6: best fit, ties by lowest commit_id then lowest start_page, whatever the list order. */
class BestFitTest {

    @Test
    void tiesGoToLowestCommitThenLowestStart() {
        List<Pager.FreeExtent> free = new ArrayList<>();
        free.add(new Pager.FreeExtent(7, 900, 4));
        free.add(new Pager.FreeExtent(5, 800, 4));
        free.add(new Pager.FreeExtent(5, 300, 4));
        free.add(new Pager.FreeExtent(3, 100, 8)); // larger: not a best fit for 4
        free.add(new Pager.FreeExtent(9, 50, 4));  // above min_retained_commit
        assertEquals(300, free.get(Pager.bestFit(free, 4, 8)).startPage());
        assertEquals(100, free.get(Pager.bestFit(free, 5, 8)).startPage());
        assertEquals(-1, Pager.bestFit(free, 9, 8));
    }
}
