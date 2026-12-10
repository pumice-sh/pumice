use std::collections::HashMap;
use std::sync::Arc;

use pumice_proto::v1::PersistentDiskConfig;
use tempfile::TempDir;

use super::*;

#[test]
fn validates_mount_paths_and_rejects_traversal_or_root() {
    let tmp = TempDir::new().unwrap();
    let mgr = DiskManager::open(tmp.path()).unwrap();

    let default_spec = mgr
        .validate_disk_config(&PersistentDiskConfig {
            disk_id: "proj-a".into(),
            ..Default::default()
        })
        .unwrap()
        .unwrap();
    assert_eq!(default_spec.mount_path, "/data");

    mgr.validate_disk_config(&PersistentDiskConfig {
        disk_id: "proj-a".into(),
        mount_path: "/".into(),
        read_only: false,
        cache_key: String::new(),
    })
    .unwrap_err();
    mgr.validate_disk_config(&PersistentDiskConfig {
        disk_id: "proj-a".into(),
        mount_path: "/data/../etc".into(),
        read_only: false,
        cache_key: String::new(),
    })
    .unwrap_err();
    mgr.validate_disk_config(&PersistentDiskConfig {
        disk_id: "proj-a".into(),
        mount_path: "/data/./sub".into(),
        read_only: false,
        cache_key: String::new(),
    })
    .unwrap_err();
    mgr.validate_disk_config(&PersistentDiskConfig {
        disk_id: "proj-a".into(),
        mount_path: "relative/path".into(),
        read_only: false,
        cache_key: String::new(),
    })
    .unwrap_err();
    mgr.validate_disk_config(&PersistentDiskConfig {
        disk_id: "".into(),
        mount_path: "/data".into(),
        read_only: false,
        cache_key: String::new(),
    })
    .unwrap_err();
    mgr.validate_disk_config(&PersistentDiskConfig {
        disk_id: "proj-a".into(),
        mount_path: "/data".into(),
        read_only: false,
        cache_key: "cargo-cache".into(),
    })
    .unwrap_err();
}

#[tokio::test]
async fn single_writer_exclusivity_ro_sharing_and_lifecycle_guards() {
    let tmp = TempDir::new().unwrap();
    let mgr = Arc::new(DiskManager::open(tmp.path()).unwrap());

    let created = mgr
        .create_disk("work", 8 * 1024 * 1024, "worklabel".into())
        .await
        .unwrap()
        .disk
        .unwrap();
    assert_eq!(created.id, "work");
    assert_eq!(created.label, "worklabel");
    assert_eq!(created.logical_bytes, 8 * 1024 * 1024);

    let rw_spec = mgr
        .validate_disk_config(&PersistentDiskConfig {
            disk_id: "work".into(),
            mount_path: "/data".into(),
            read_only: false,
            cache_key: String::new(),
        })
        .unwrap()
        .unwrap();
    let ro_spec = mgr
        .validate_disk_config(&PersistentDiskConfig {
            disk_id: "work".into(),
            mount_path: "/data".into(),
            read_only: true,
            cache_key: String::new(),
        })
        .unwrap()
        .unwrap();

    let (_p1, rw_lease) = mgr.acquire_attachment(&rw_spec, "sb-1").unwrap();
    assert!(matches!(
        mgr.acquire_attachment(&rw_spec, "sb-2").unwrap_err(),
        SandboxError::FailedPrecondition(_)
    ));
    assert!(matches!(
        mgr.acquire_attachment(&ro_spec, "sb-2").unwrap_err(),
        SandboxError::FailedPrecondition(_)
    ));
    assert!(matches!(
        mgr.delete_disk("work").await.unwrap_err(),
        SandboxError::FailedPrecondition(_)
    ));
    assert!(matches!(
        mgr.snapshot_disk("work", "s1").await.unwrap_err(),
        SandboxError::FailedPrecondition(_)
    ));
    assert!(matches!(
        mgr.clone_disk("work", "", "work-clone").await.unwrap_err(),
        SandboxError::FailedPrecondition(_)
    ));

    drop(rw_lease);

    let snap = mgr.snapshot_disk("work", "s1").await.unwrap();
    assert_eq!(snap.snapshot_id, "s1");

    let (_p2, ro_lease_1) = mgr.acquire_attachment(&ro_spec, "sb-ro-1").unwrap();
    let (_p3, ro_lease_2) = mgr.acquire_attachment(&ro_spec, "sb-ro-2").unwrap();
    assert!(matches!(
        mgr.acquire_attachment(&rw_spec, "sb-rw").unwrap_err(),
        SandboxError::FailedPrecondition(_)
    ));
    assert!(matches!(
        mgr.delete_disk("work").await.unwrap_err(),
        SandboxError::FailedPrecondition(_)
    ));
    assert!(matches!(
        mgr.rollback_disk("work", "s1").await.unwrap_err(),
        SandboxError::FailedPrecondition(_)
    ));

    let cloned = mgr
        .clone_disk("work", "s1", "work-from-snap")
        .await
        .unwrap();
    assert_eq!(cloned.disk.unwrap().id, "work-from-snap");

    drop(ro_lease_1);
    drop(ro_lease_2);

    let (_p4, rw_lease_2) = mgr.acquire_attachment(&rw_spec, "sb-rw-2").unwrap();
    let cloned_while_rw = mgr
        .clone_disk("work", "s1", "work-from-snap-while-rw")
        .await
        .unwrap();
    assert_eq!(cloned_while_rw.disk.unwrap().id, "work-from-snap-while-rw");
    drop(rw_lease_2);

    mgr.rollback_disk("work", "s1").await.unwrap();
    mgr.delete_disk("work").await.unwrap();
    mgr.delete_disk("work-from-snap").await.unwrap();
    mgr.delete_disk("work-from-snap-while-rw").await.unwrap();
}

#[test]
fn checkpoint_unmount_enforces_strict_vs_best_effort_policies() {
    let tmp = TempDir::new().unwrap();
    let mgr = DiskManager::open(tmp.path()).unwrap();
    assert_eq!(mgr.checkpoint_mode(), DiskCheckpointMode::Strict);

    let mut labels = HashMap::new();
    assert_eq!(
        mgr.resolve_checkpoint_mode(&labels).unwrap(),
        DiskCheckpointMode::Strict
    );
    labels.insert(
        LABEL_DISK_CHECKPOINT_MODE.to_string(),
        "best_effort".to_string(),
    );
    assert_eq!(
        mgr.resolve_checkpoint_mode(&labels).unwrap(),
        DiskCheckpointMode::BestEffort
    );
    labels.insert(LABEL_DISK_CHECKPOINT_MODE.to_string(), "bogus".to_string());
    assert!(matches!(
        mgr.resolve_checkpoint_mode(&labels),
        Err(SandboxError::InvalidArgument(_))
    ));

    assert_eq!(
        mgr.evaluate_checkpoint_unmount(
            DiskCheckpointMode::Strict,
            "sb-1",
            "d-1",
            "/data",
            Ok((0, "PUMICE_UNMOUNTED\n".to_string(), String::new())),
        )
        .unwrap(),
        CheckpointDiskUnmount::Unmounted
    );
    assert_eq!(
        mgr.evaluate_checkpoint_unmount(
            DiskCheckpointMode::Strict,
            "sb-1",
            "d-1",
            "/data",
            Ok((0, "PUMICE_NOT_MOUNTED\n".to_string(), String::new())),
        )
        .unwrap(),
        CheckpointDiskUnmount::AlreadyUnmounted
    );

    let busy_res = || {
        Ok((
            16,
            String::new(),
            "PUMICE_UMOUNT_BUSY|err=umount: /data: target is busy|holders=pid=123(sh):fd=/data/held.lock"
                .to_string(),
        ))
    };
    let strict_err = mgr
        .evaluate_checkpoint_unmount(
            DiskCheckpointMode::Strict,
            "sb-1",
            "d-1",
            "/data",
            busy_res(),
        )
        .unwrap_err();
    assert!(
        matches!(strict_err, SandboxError::FailedPrecondition(ref m) if m.contains("open file descriptors") && m.contains("target is busy")),
        "unexpected strict err: {strict_err:?}"
    );

    let best_effort_out = mgr
        .evaluate_checkpoint_unmount(
            DiskCheckpointMode::BestEffort,
            "sb-1",
            "d-1",
            "/data",
            busy_res(),
        )
        .unwrap();
    assert_eq!(best_effort_out, CheckpointDiskUnmount::SkippedBusy);
    assert!(!best_effort_out.did_unmount());

    mgr.set_checkpoint_mode(DiskCheckpointMode::BestEffort);
    assert_eq!(mgr.checkpoint_mode(), DiskCheckpointMode::BestEffort);

    for val in [
        "0",
        "false",
        "no",
        "off",
        "best_effort",
        "best-effort",
        " FALSE ",
    ] {
        assert_eq!(
            DiskCheckpointMode::from_env_value(Some(val)),
            DiskCheckpointMode::BestEffort,
            "env value {val:?}"
        );
    }
    for val in [
        "1", "true", "yes", "on", "strict", " STRICT ", "", "unknown",
    ] {
        assert_eq!(
            DiskCheckpointMode::from_env_value(Some(val)),
            DiskCheckpointMode::Strict,
            "env value {val:?}"
        );
    }
    assert_eq!(
        DiskCheckpointMode::from_env_value(None),
        DiskCheckpointMode::Strict
    );

    assert!(matches!(
        mgr.evaluate_checkpoint_unmount(
            DiskCheckpointMode::Strict,
            "sb-1",
            "d-1",
            "/data",
            Err(SandboxError::DeadlineExceeded("timed out".into())),
        ),
        Err(SandboxError::FailedPrecondition(_))
    ));
    assert_eq!(
        mgr.evaluate_checkpoint_unmount(
            DiskCheckpointMode::BestEffort,
            "sb-1",
            "d-1",
            "/data",
            Err(SandboxError::DeadlineExceeded("timed out".into())),
        )
        .unwrap(),
        CheckpointDiskUnmount::SkippedBusy
    );
}

#[tokio::test]
async fn cache_base_promote_anti_poisoning_ephemeral_clones_and_raii_cleanup() {
    use std::io::Write;

    let tmp = TempDir::new().unwrap();
    let mgr = Arc::new(DiskManager::open(tmp.path()).unwrap());

    mgr.create_disk("seed-deps", 8 * 1024 * 1024, "seed".into())
        .await
        .unwrap();

    let rw_spec = mgr
        .validate_disk_config(&PersistentDiskConfig {
            disk_id: "seed-deps".into(),
            mount_path: "/deps".into(),
            read_only: false,
            cache_key: String::new(),
        })
        .unwrap()
        .unwrap();
    let (_p, rw_lease) = mgr.acquire_attachment(&rw_spec, "sb-writer").unwrap();
    assert!(matches!(
        mgr.promote_cache_base("seed-deps", "rust-deps")
            .await
            .unwrap_err(),
        SandboxError::FailedPrecondition(_)
    ));
    drop(rw_lease);

    let promoted = mgr
        .promote_cache_base("seed-deps", "rust-deps")
        .await
        .unwrap()
        .cache
        .unwrap();
    assert_eq!(promoted.key, "rust-deps");
    assert_eq!(promoted.digest_sha256.len(), 64);

    let listed = mgr.list_cache_bases().await.unwrap();
    assert_eq!(listed.caches.len(), 1);
    assert_eq!(listed.caches[0].digest_sha256, promoted.digest_sha256);

    let cache_spec = mgr
        .validate_disk_config(&PersistentDiskConfig {
            disk_id: String::new(),
            mount_path: "/deps".into(),
            read_only: false,
            cache_key: "rust-deps".into(),
        })
        .unwrap()
        .unwrap();

    let att1 = mgr.attach_for_sandbox(&cache_spec, "sb-a").await.unwrap();
    let att2 = mgr.attach_for_sandbox(&cache_spec, "sb-b").await.unwrap();
    assert!(att1.info.ephemeral);
    assert!(att2.info.ephemeral);
    assert_eq!(att1.info.cache_key, "rust-deps");
    assert_ne!(att1.host_path, att2.host_path);

    let user_disks = mgr.list_disks().await.unwrap();
    assert_eq!(user_disks.disks.len(), 1);
    assert_eq!(user_disks.disks[0].id, "seed-deps");

    std::fs::OpenOptions::new()
        .write(true)
        .open(&att1.host_path)
        .unwrap()
        .write_all(b"POISON-ATTEMPT-MUTATION")
        .unwrap();
    let listed_after = mgr.list_cache_bases().await.unwrap();
    assert_eq!(listed_after.caches[0].digest_sha256, promoted.digest_sha256);

    let path1 = att1.host_path.clone();
    let path2 = att2.host_path.clone();
    assert!(path1.exists());
    assert!(path2.exists());
    drop(att1);
    drop(att2);
    assert!(!path1.exists());
    assert!(!path2.exists());

    let del = mgr.delete_cache_base("rust-deps").await.unwrap();
    assert!(del.deleted);
    assert!(mgr.list_cache_bases().await.unwrap().caches.is_empty());
}
