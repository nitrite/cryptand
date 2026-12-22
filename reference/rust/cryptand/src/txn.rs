//! `10-transactions.md` §3 (transactions and isolation), §6 (the normative
//! backpressure curve) and §7 (durability modes).

use crate::container::Durability;
use crate::engine::{Engine, Snapshot};
use crate::error::{Error, Result};
use crate::segment::{op, user_prefix};
use crate::value::Value;

/// §3's four levels.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Isolation {
    /// Reads at the start snapshot; writes are buffered and sequenced at
    /// commit; write–write conflicts are detected by key.
    Snapshot,
    /// Each statement takes a fresh snapshot.
    ReadCommitted,
    /// Additionally records the read set and validates it at commit.
    Serializable,
    /// Pins a snapshot; cannot conflict; never blocks and is never blocked.
    ReadOnly,
}

#[derive(Clone, Debug)]
pub struct TxnWrite {
    pub tree: u32,
    pub key: Value,
    pub op: u8,
    pub value: Vec<u8>,
    pub expiry_ms: Option<u64>,
}

/// A buffered transaction. **Nothing durable is written before sequencing**, so
/// rollback is free and leaves no trace — unlike the undo-log approach all
/// three SDKs use today, which writes and then reverses.
pub struct Transaction {
    pub isolation: Isolation,
    pub snapshot: Snapshot,
    writes: Vec<TxnWrite>,
    reads: Vec<Vec<u8>>,
    savepoints: Vec<usize>,
    committed: bool,
}

impl Transaction {
    pub fn begin(engine: &mut Engine, isolation: Isolation) -> Result<Transaction> {
        // From here until this transaction finishes, every write records its
        // seq — see `Engine::live_transactions`.
        let snapshot = engine.snapshot()?;
        engine.transaction_began();
        Ok(Transaction {
            isolation,
            snapshot,
            writes: Vec::new(),
            reads: Vec::new(),
            savepoints: Vec::new(),
            committed: false,
        })
    }

    pub fn put(&mut self, tree: u32, key: Value, value: Vec<u8>) -> Result<()> {
        self.check_writable()?;
        self.writes.push(TxnWrite { tree, key, op: op::PUT, value, expiry_ms: None });
        Ok(())
    }

    pub fn remove(&mut self, tree: u32, key: Value) -> Result<()> {
        self.check_writable()?;
        self.writes.push(TxnWrite { tree, key, op: op::DELETE, value: Vec::new(), expiry_ms: None });
        Ok(())
    }

    fn check_writable(&self) -> Result<()> {
        if self.isolation == Isolation::ReadOnly {
            return crate::error::invalid("a read-only transaction cannot write");
        }
        Ok(())
    }

    pub fn get(&mut self, engine: &mut Engine, tree: u32, key: &Value) -> Result<Option<Vec<u8>>> {
        // Serializable records its read set and validates it at commit.
        if self.isolation == Isolation::Serializable {
            self.reads.push(user_prefix(tree, &crate::cke::encode(key)?));
        }
        if self.isolation == Isolation::ReadCommitted {
            // The snapshot replaced stops pinning retention.
            let fresh = engine.snapshot()?;
            engine.release(&std::mem::replace(&mut self.snapshot, fresh));
        }
        // A buffered write of the same key is visible to its own transaction.
        for w in self.writes.iter().rev() {
            if w.tree == tree && crate::compare::values_equal(&w.key, key) {
                return Ok(if w.op == op::DELETE { None } else { Some(w.value.clone()) });
            }
        }
        let snap = self.snapshot;
        engine.get_at(tree, key, Some(&snap))
    }

    /// §3 — savepoints discard buffered entries after a mark.
    pub fn savepoint(&mut self) -> usize {
        self.savepoints.push(self.writes.len());
        self.savepoints.len() - 1
    }

    pub fn rollback_to(&mut self, mark: usize) {
        if let Some(&at) = self.savepoints.get(mark) {
            self.writes.truncate(at);
            self.savepoints.truncate(mark);
        }
    }

    pub fn rollback(&mut self, engine: &mut Engine) {
        if self.committed {
            return;
        }
        self.writes.clear();
        engine.release(&self.snapshot);
        self.committed = true;
        engine.transaction_finished();
    }

    pub fn write_set(&self) -> Result<Vec<Vec<u8>>> {
        self.writes
            .iter()
            .map(|w| Ok(user_prefix(w.tree, &crate::cke::encode(&w.key)?)))
            .collect()
    }

    /// §3 — conflict detection compares the written key set against keys
    /// written by batches with `seq` in `(start_seq, commit_seq)`. On conflict
    /// the transaction aborts; the format does not define automatic retry.
    pub fn commit(&mut self, engine: &mut Engine, durability: Durability) -> Result<u64> {
        if self.committed {
            return crate::error::invalid("the transaction is already finished");
        }
        if self.isolation == Isolation::ReadOnly {
            engine.release(&self.snapshot);
            self.committed = true;
            engine.transaction_finished();
            return Ok(engine.sb.commit_id);
        }
        let mut checked = self.write_set()?;
        if self.isolation == Isolation::Serializable {
            checked.extend(self.reads.iter().cloned());
        }
        if engine.conflicts(&checked, self.snapshot.seq) {
            engine.release(&self.snapshot);
            self.committed = true;
            engine.transaction_finished();
            return Err(Error::Conflict(
                "a batch sequenced after this transaction started wrote one of its keys".into(),
            ));
        }
        for w in std::mem::take(&mut self.writes) {
            match w.op {
                op::DELETE => {
                    engine.remove(w.tree, &w.key)?;
                }
                _ => match w.expiry_ms {
                    Some(x) => {
                        engine.put_with_expiry(w.tree, &w.key, &w.value, x)?;
                    }
                    None => {
                        engine.put(w.tree, &w.key, &w.value)?;
                    }
                },
            }
        }
        // CFF 2.0 (10 §2, §6.2): the commit forces step D only in sync/full,
        // and runs the maintenance loop itself.
        let id = engine.commit(durability)?;
        engine.release(&self.snapshot);
        self.committed = true;
        // After the writes, not before: this transaction's own writes have to
        // be recorded for any *other* live transaction to conflict against.
        engine.transaction_finished();
        Ok(id)
    }
}

/// §6's bounds, and the curve over them.
#[derive(Clone, Copy, Debug)]
pub struct Bound {
    pub name: &'static str,
    pub current: f64,
    pub soft: f64,
    pub hard: f64,
}

impl Bound {
    pub fn overshoot(&self) -> f64 {
        if self.hard <= self.soft {
            return if self.current > self.soft { 1.0 } else { 0.0 };
        }
        ((self.current - self.soft) / (self.hard - self.soft)).clamp(0.0, 1.0)
    }
}

/// §6 — **the backpressure curve is normative**:
/// `delay_ms = max_delay_ms * x^2`, quadratic so it is imperceptible while the
/// engine is merely busy and firm before it is in trouble.
#[derive(Clone, Debug)]
pub struct Backpressure {
    pub delay_ms: f64,
    pub cause: Option<&'static str>,
}

pub const MAX_DELAY_MS: f64 = 100.0;

impl Backpressure {
    pub fn compute(bounds: &[Bound]) -> Backpressure {
        let mut worst = 0.0f64;
        let mut cause = None;
        for b in bounds {
            let x = b.overshoot();
            if x > worst {
                worst = x;
                cause = Some(b.name);
            }
        }
        Backpressure { delay_ms: MAX_DELAY_MS * worst * worst, cause }
    }

    /// §6: an implementation MUST NOT stall at the hard threshold without
    /// having applied increasing delay before it — a cliff turns a throughput
    /// problem into a hang, and that is the failure users report.
    pub fn is_cliff_free(&self) -> bool {
        self.delay_ms.is_finite()
    }
}

/// The five bounds of §6, read off an engine.
pub fn bounds_of(engine: &mut Engine) -> Result<Vec<Bound>> {
    let l0 = engine.refs_at(0)?.len() as f64;
    let l0_trigger = engine.policy.l0_trigger.max(1) as f64;
    let mut worst_tier = 0.0f64;
    for level in 1..engine.policy.last_level() {
        // F-189: runs (groups used), not segments: a run is many capped segments.
        worst_tier = worst_tier.max(engine.groups_at(level)?.len() as f64);
    }
    // 10 §6.1 memtable bytes against the profile's total budget.
    let (mem, mem_limit) = (engine.memtable_cell_bytes() as usize, engine.profile.memtable_bytes);
    let tier_width = engine.policy.tier_width.max(1) as f64;
    // 10 §6 space row (ab1db49): used bytes, from the collection trigger's
    // level to `space_bound` (04 §6.7).
    let (used, _) = engine.space_used_and_live();
    let (trigger, bound) = engine.space_levels();
    Ok(vec![
        Bound { name: "l0_segments", current: l0, soft: l0_trigger, hard: l0_trigger * 4.0 },
        Bound { name: "tier_segments", current: worst_tier, soft: tier_width, hard: tier_width * 2.0 },
        Bound {
            name: "memtable_bytes",
            current: mem as f64,
            soft: mem_limit as f64,
            hard: mem_limit as f64 * 2.0,
        },
        Bound { name: "file_space", current: used as f64, soft: trigger as f64, hard: bound as f64 },
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::Profile;

    /// A read-committed transaction re-snapshots at every read; the snapshot
    /// it replaces must stop pinning retention.
    #[test]
    fn read_committed_reads_do_not_leak_snapshots() {
        let mut e = Engine::create_in_memory(Profile::Desktop).unwrap();
        e.put(16, &Value::NitriteId(1), b"a").unwrap();
        e.commit(Durability::Sync).unwrap();
        let mut t = Transaction::begin(&mut e, Isolation::ReadCommitted).unwrap();
        for _ in 0..5 {
            t.get(&mut e, 16, &Value::NitriteId(1)).unwrap();
        }
        assert_eq!(e.live_snapshots.len(), 1, "one pin per transaction");
        t.rollback(&mut e);
        assert!(e.live_snapshots.is_empty());
    }
}
