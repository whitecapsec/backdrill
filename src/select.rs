//! Snapshot selection. Choices are driven by a recorded seed so an auditor
//! can re-derive exactly which snapshots a drill picked and why.

use rand::seq::SliceRandom;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

use crate::backend::Snapshot;
use crate::policy::Pick;

#[derive(Debug, Clone)]
pub struct Picked {
    pub pick: Pick,
    pub snapshot: Snapshot,
}

/// Candidates in selection order: oldest first, ties broken by ID.
pub fn order(snapshots: &[Snapshot]) -> Vec<&Snapshot> {
    let mut sorted: Vec<&Snapshot> = snapshots.iter().collect();
    sorted.sort_by(|a, b| a.time.cmp(&b.time).then(a.id.cmp(&b.id)));
    sorted
}

/// Pick snapshots per policy. `Random` never returns a snapshot that another
/// pick in the same run already chose, so `[latest, random]` always tests two
/// different restore points when two exist.
pub fn pick(snapshots: &[Snapshot], picks: &[Pick], seed: u64) -> Vec<Picked> {
    let sorted = order(snapshots);
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let mut chosen: Vec<Picked> = Vec::new();
    let taken = |chosen: &Vec<Picked>, id: &str| chosen.iter().any(|p| p.snapshot.id == id);

    // Deterministic picks first so `random` can avoid them.
    for p in picks.iter().filter(|p| **p != Pick::Random) {
        let s = match p {
            Pick::Latest => sorted.last(),
            Pick::Oldest => sorted.first(),
            Pick::Pinned => None,
            Pick::Random => unreachable!(),
        };
        if let Some(s) = s {
            if !taken(&chosen, &s.id) {
                chosen.push(Picked { pick: *p, snapshot: (*s).clone() });
            }
        }
    }
    for _ in picks.iter().filter(|p| **p == Pick::Random) {
        let pool: Vec<&&Snapshot> = sorted.iter().filter(|s| !taken(&chosen, &s.id)).collect();
        if let Some(s) = pool.choose(&mut rng) {
            chosen.push(Picked { pick: Pick::Random, snapshot: (**s).clone() });
        }
    }
    chosen
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};

    fn snap(i: u8) -> Snapshot {
        Snapshot {
            id: format!("{:064x}", i),
            time: Utc.timestamp_opt(1_700_000_000 + i as i64 * 3600, 0).unwrap(),
            hostname: None,
            paths: vec![],
            tags: vec![],
        }
    }

    #[test]
    fn latest_and_random_are_distinct_and_reproducible() {
        let snaps: Vec<_> = (0..10).map(snap).collect();
        let a = pick(&snaps, &[Pick::Latest, Pick::Random], 42);
        let b = pick(&snaps, &[Pick::Random, Pick::Latest], 42);
        assert_eq!(a.len(), 2);
        assert_eq!(a[0].snapshot.id, snaps[9].id);
        assert_ne!(a[1].snapshot.id, snaps[9].id);
        // Same seed, same choice regardless of declaration order.
        assert_eq!(a[1].snapshot.id, b[1].snapshot.id);
    }

    #[test]
    fn single_snapshot_tested_once() {
        let snaps = vec![snap(1)];
        let r = pick(&snaps, &[Pick::Latest, Pick::Random, Pick::Oldest], 1);
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn empty_repo_picks_nothing() {
        assert!(pick(&[], &[Pick::Latest], 1).is_empty());
    }
}
