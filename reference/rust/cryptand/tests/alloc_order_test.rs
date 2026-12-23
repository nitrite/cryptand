//! 01 §6 best fit: the smallest reclaimable extent that fits; ties go to the
//! lowest (commit_id, start_page), whatever order the extents were freed in;
//! a split leaves the remainder free at the same commit id, after the taken pages.

mod support;
use support::*;

use cryptand::pager::Pager;

#[test]
fn best_fit_ties_go_to_lowest_commit_then_start() {
    let t = TempDb::new("alloc-order");
    let mut p = Pager::create(&t.path, 4096).unwrap();
    while p.page_count < 100 {
        p.alloc_extent(10).unwrap();
    }
    p.published(); // freed extents keep their commit ids
    // Freed out of (commit_id, start) order.
    p.free_extent(50, 4, 3);
    p.free_extent(10, 4, 5);
    p.free_extent(30, 4, 3);
    p.free_extent(70, 6, 1);
    p.min_retained_commit = u64::MAX;
    assert_eq!(p.alloc_extent(4).unwrap(), 30, "commit 3 before 5; start 30 before 50");
    assert_eq!(p.alloc_extent(4).unwrap(), 50);
    assert_eq!(p.alloc_extent(4).unwrap(), 10, "a later commit loses even with a lower start");
    assert_eq!(p.alloc_extent(2).unwrap(), 70, "split: the taken pages come first");
    assert_eq!(p.alloc_extent(4).unwrap(), 72, "the remainder stays free");
}
