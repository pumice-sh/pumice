use std::collections::BTreeMap;

use super::proc_stats::{
    collect_zombie_descendants_from_table, count_open_fds, diff_fd_targets,
    find_zombie_descendants, parse_proc_stat_state_and_ppid, snapshot_fd_targets,
};
use crate::gates::read_smaps_rollup;

#[test]
fn parse_proc_stat_handles_spaces_and_parens_in_comm() {
    let line = "4210 (tokio (worker 1)) Z 1001 4210 1001 0 -1 4194304 0 0 0 0 0 0 0 0 20 0";
    let (state, ppid) = parse_proc_stat_state_and_ppid(line).unwrap();
    assert_eq!(state, 'Z');
    assert_eq!(ppid, 1001);

    let running = "99 (pumiced) S 1 99 99 0 -1 4194304";
    let (state2, ppid2) = parse_proc_stat_state_and_ppid(running).unwrap();
    assert_eq!(state2, 'S');
    assert_eq!(ppid2, 1);
}

#[test]
fn collect_zombie_descendants_finds_direct_and_nested_zombies_only() {
    let table = vec![
        (100, 1, 'S'),
        (101, 100, 'S'),
        (102, 100, 'Z'),
        (103, 101, 'Z'),
        (999, 500, 'Z'),
    ];
    let zombies = collect_zombie_descendants_from_table(&[100], &table);
    assert_eq!(zombies, vec![(102, 100), (103, 101)]);
}

#[test]
fn diff_fd_targets_detects_new_and_reassigned_fds() {
    let before = BTreeMap::from([
        ("0".into(), "/dev/null".into()),
        ("3".into(), "socket:[100]".into()),
    ]);
    let after = BTreeMap::from([
        ("0".into(), "/dev/null".into()),
        ("3".into(), "socket:[200]".into()),
        ("4".into(), "anon_inode:[eventfd]".into()),
    ]);
    let diff = diff_fd_targets(&before, &after);
    assert_eq!(diff.len(), 2);
    assert_eq!(diff[0].fd, "3");
    assert_eq!(diff[0].target, "socket:[200]");
    assert_eq!(diff[1].fd, "4");
    assert_eq!(diff[1].target, "anon_inode:[eventfd]");
}

#[test]
fn self_fd_and_smaps_helpers_work_on_current_linux_process() {
    let pid = std::process::id();
    let fds = count_open_fds(pid).unwrap();
    assert!(fds >= 3);
    let targets = snapshot_fd_targets(pid).unwrap();
    assert!(targets.len() >= 3);
    let smaps = read_smaps_rollup(pid).unwrap();
    assert!(smaps.rss_kib > 0);
    assert!(smaps.pss_kib > 0);
    let zombies = find_zombie_descendants(&[pid]).unwrap();
    assert!(zombies.is_empty());
}
