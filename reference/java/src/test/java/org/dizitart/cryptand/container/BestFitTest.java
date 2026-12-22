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

        // A split remainder keeps its commit_id and lands last in the list; it
        // still wins a tie against a later commit_id or a higher start_page.
        List<Pager.FreeExtent> split = new ArrayList<>();
        split.add(new Pager.FreeExtent(6, 50, 4));
        split.add(new Pager.FreeExtent(4, 700, 4));
        split.add(new Pager.FreeExtent(4, 604, 4)); // remainder of (4, 600, 8) after 4 pages
        assertEquals(604, split.get(Pager.bestFit(split, 4, 8)).startPage());
    }
}
