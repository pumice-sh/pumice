//! Adversarial Invariant I7 security tests for `pumice-cas`.

use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::process::Command;

use flate2::Compression as FlateCompression;
use flate2::write::GzEncoder;
use pumice_cas::{
    BranchName, CasError, CasLimits, CheckoutMode, CheckoutOptions, Compression, GitDirPolicy,
    GitMergeMode, IngestOptions, MergeBackOptions, WorkspaceStore,
};
use tar::{Builder, EntryType, Header};

fn make_raw_tar_entry(raw_name: &[u8], entry_type: EntryType, link: Option<&str>) -> Vec<u8> {
    let mut hdr = Header::new_gnu();
    hdr.set_size(0);
    hdr.set_mode(0o644);
    hdr.set_entry_type(entry_type);
    let bytes = hdr.as_mut_bytes();
    bytes[..raw_name.len()].copy_from_slice(raw_name);
    if let Some(target) = link {
        let tb = target.as_bytes();
        bytes[157..157 + tb.len()].copy_from_slice(tb);
    }
    hdr.set_cksum();

    let mut out = Vec::new();
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(&[0u8; 1024]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_absolute_hardlinks_and_special_nodes_in_tar() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let opts = IngestOptions::default();

        let trav = make_raw_tar_entry(b"../escape.txt", EntryType::Regular, None);
        let err = store
            .ingest_tar(&trav, Compression::None, &opts)
            .unwrap_err();
        assert!(matches!(err, CasError::UnsafePath(_)), "err={err}");

        let abs = make_raw_tar_entry(b"/etc/passwd", EntryType::Regular, None);
        let err = store
            .ingest_tar(&abs, Compression::None, &opts)
            .unwrap_err();
        assert!(matches!(err, CasError::UnsafePath(_)), "err={err}");

        let hard = make_raw_tar_entry(b"link", EntryType::Link, Some("target"));
        let err = store
            .ingest_tar(&hard, Compression::None, &opts)
            .unwrap_err();
        assert!(
            matches!(err, CasError::UnsupportedEntryType { .. }),
            "err={err}"
        );

        let fifo = make_raw_tar_entry(b"pipe", EntryType::Fifo, None);
        let err = store
            .ingest_tar(&fifo, Compression::None, &opts)
            .unwrap_err();
        assert!(
            matches!(err, CasError::UnsupportedEntryType { .. }),
            "err={err}"
        );

        let cdev = make_raw_tar_entry(b"devnull", EntryType::Char, None);
        let err = store
            .ingest_tar(&cdev, Compression::None, &opts)
            .unwrap_err();
        assert!(
            matches!(err, CasError::UnsupportedEntryType { .. }),
            "err={err}"
        );
    }

    #[test]
    fn rejects_symlink_chain_forward_chain_and_cycles() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let opts = IngestOptions::default();

        let mut b = Builder::new(Vec::new());
        let mut h1 = Header::new_gnu();
        h1.set_size(0);
        h1.set_mode(0o777);
        h1.set_entry_type(EntryType::Symlink);
        b.append_link(&mut h1, "d", ".").expect("append link 1");

        let mut h2 = Header::new_gnu();
        h2.set_size(0);
        h2.set_mode(0o777);
        h2.set_entry_type(EntryType::Symlink);
        b.append_link(&mut h2, "d/pwn", "../escaped.txt")
            .expect("append link 2");

        let raw = b.into_inner().expect("tar bytes");
        let err = store
            .ingest_tar(&raw, Compression::None, &opts)
            .unwrap_err();
        assert!(matches!(err, CasError::UnsafePath(_)), "err={err}");

        let mut b2 = Builder::new(Vec::new());
        let mut f1 = Header::new_gnu();
        f1.set_size(0);
        f1.set_mode(0o777);
        f1.set_entry_type(EntryType::Symlink);
        b2.append_link(&mut f1, "a/b/esc", "sub/../escaped.txt")
            .expect("append forward link");

        let mut f2 = Header::new_gnu();
        f2.set_size(0);
        f2.set_mode(0o777);
        f2.set_entry_type(EntryType::Symlink);
        b2.append_link(&mut f2, "a/b/sub", "../..")
            .expect("append sub link");

        let raw2 = b2.into_inner().expect("tar bytes");
        let err = store
            .ingest_tar(&raw2, Compression::None, &opts)
            .unwrap_err();
        assert!(matches!(err, CasError::UnsafePath(_)), "err={err}");

        let mut b3 = Builder::new(Vec::new());
        let mut c1 = Header::new_gnu();
        c1.set_size(0);
        c1.set_mode(0o777);
        c1.set_entry_type(EntryType::Symlink);
        b3.append_link(&mut c1, "x", "y").expect("append cycle 1");

        let mut c2 = Header::new_gnu();
        c2.set_size(0);
        c2.set_mode(0o777);
        c2.set_entry_type(EntryType::Symlink);
        b3.append_link(&mut c2, "y", "x").expect("append cycle 2");

        let raw3 = b3.into_inner().expect("tar bytes");
        let err = store
            .ingest_tar(&raw3, Compression::None, &opts)
            .unwrap_err();
        assert!(matches!(err, CasError::UnsafePath(_)), "err={err}");
    }

    #[test]
    fn rejects_dangling_symlink_overwrite_on_checkout_and_host_fifo() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");

        let src = tmp.path().join("src");
        fs::create_dir_all(&src).expect("mkdir src");
        fs::write(src.join("pwn"), b"payload").expect("write pwn");
        let snap = store
            .snapshot_directory(&src, &IngestOptions::default())
            .expect("snapshot src");

        let outer = tmp.path().join("outer");
        let dest = outer.join("dest");
        fs::create_dir_all(&dest).expect("mkdir dest");
        symlink("../escaped.txt", dest.join("pwn")).expect("plant symlink");

        let opts = CheckoutOptions {
            mode: CheckoutMode::OverlayExisting,
            ..CheckoutOptions::default()
        };
        let err = store.checkout_tree(snap.tree, &dest, &opts).unwrap_err();
        assert!(matches!(err, CasError::UnsafePath(_)), "err={err}");
        assert!(
            !outer.join("escaped.txt").exists(),
            "O_NOFOLLOW must prevent creating escaped.txt outside dest"
        );

        let fifo_dir = tmp.path().join("fifo_dir");
        fs::create_dir_all(&fifo_dir).expect("mkdir fifo_dir");
        let status = Command::new("mkfifo")
            .arg(fifo_dir.join("named_pipe"))
            .status()
            .expect("run mkfifo");
        assert!(status.success(), "mkfifo failed");

        let err = store
            .snapshot_directory(&fifo_dir, &IngestOptions::default())
            .unwrap_err();
        assert!(
            matches!(err, CasError::UnsupportedEntryType { ref kind, .. } if kind == "fifo"),
            "expected FIFO rejection, got {err}"
        );
    }

    #[test]
    fn enforces_gzip_bomb_count_and_depth_limits() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");

        let mut encoder = GzEncoder::new(Vec::new(), FlateCompression::best());
        {
            let mut tar_b = Builder::new(&mut encoder);
            let payload = vec![0u8; 128 * 1024];
            let mut hdr = Header::new_gnu();
            hdr.set_entry_type(EntryType::Regular);
            hdr.set_mode(0o644);
            hdr.set_size(u64::try_from(payload.len()).expect("len"));
            tar_b
                .append_data(&mut hdr, "bomb.bin", payload.as_slice())
                .expect("append bomb");
            tar_b.finish().expect("finish tar");
        }
        encoder.flush().expect("flush gz");
        let gz_bytes = encoder.finish().expect("finish gz");

        let strict_opts = IngestOptions {
            limits: CasLimits {
                max_bytes: 8 * 1024,
                max_file_bytes: 8 * 1024,
                max_files: 10,
                max_path_depth: 4,
                max_symlink_depth: 8,
            },
            ..IngestOptions::default()
        };

        let err = store
            .ingest_tar(&gz_bytes, Compression::Gzip, &strict_opts)
            .unwrap_err();
        assert!(matches!(err, CasError::LimitExceeded(_)), "err={err}");

        let mut deep_b = Builder::new(Vec::new());
        let mut hdr = Header::new_gnu();
        hdr.set_entry_type(EntryType::Regular);
        hdr.set_mode(0o644);
        hdr.set_size(1);
        deep_b
            .append_data(&mut hdr, "a/b/c/d/e/file.txt", &b"x"[..])
            .expect("append deep");
        let deep_tar = deep_b.into_inner().expect("deep tar");
        let err = store
            .ingest_tar(&deep_tar, Compression::None, &strict_opts)
            .unwrap_err();
        assert!(matches!(err, CasError::LimitExceeded(_)), "err={err}");
    }

    #[test]
    fn protects_git_directory_from_untrusted_archives_and_symlinks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let opts = IngestOptions::default();

        let mut b = Builder::new(Vec::new());
        let mut hdr = Header::new_gnu();
        hdr.set_entry_type(EntryType::Regular);
        hdr.set_mode(0o755);
        hdr.set_size(10);
        b.append_data(&mut hdr, ".git/hooks/post-checkout", &b"#!/bin/sh\n"[..])
            .expect("append hook");
        let hook_tar = b.into_inner().expect("tar");
        let err = store
            .ingest_tar(&hook_tar, Compression::None, &opts)
            .unwrap_err();
        assert!(matches!(err, CasError::ProtectedPath(_)), "err={err}");

        let mut b2 = Builder::new(Vec::new());
        let mut h2 = Header::new_gnu();
        h2.set_entry_type(EntryType::Regular);
        h2.set_mode(0o644);
        h2.set_size(4);
        b2.append_data(&mut h2, "sub/.GIT/config", &b"evil"[..])
            .expect("append upper git");
        let upper_tar = b2.into_inner().expect("tar");
        let err = store
            .ingest_tar(&upper_tar, Compression::None, &opts)
            .unwrap_err();
        assert!(matches!(err, CasError::ProtectedPath(_)), "err={err}");

        let mut b3 = Builder::new(Vec::new());
        let mut h3 = Header::new_gnu();
        h3.set_entry_type(EntryType::Symlink);
        h3.set_mode(0o777);
        h3.set_size(0);
        b3.append_link(&mut h3, "sneaky", ".git/config")
            .expect("append sneaky symlink");
        let sym_tar = b3.into_inner().expect("tar");
        let err = store
            .ingest_tar(&sym_tar, Compression::None, &opts)
            .unwrap_err();
        assert!(matches!(err, CasError::ProtectedPath(_)), "err={err}");

        let empty = store.objects().empty_tree().expect("empty tree");
        let bad_opts = MergeBackOptions {
            git_dir_policy: GitDirPolicy::Allow,
            ..MergeBackOptions::default()
        };
        let err = store
            .merge_back_to_git(
                empty,
                empty,
                tmp.path(),
                GitMergeMode::NewBranchCommit {
                    branch_name: BranchName::parse("pumice/test").expect("branch"),
                    base_rev: None,
                    commit_message: "nope".to_owned(),
                    author_name: "pumice".to_owned(),
                    author_email: "pumice@localhost".to_owned(),
                },
                &bad_opts,
            )
            .unwrap_err();
        assert!(matches!(err, CasError::ProtectedPath(_)), "err={err}");
    }

    #[test]
    fn rejects_cross_delta_multi_hop_symlink_escape() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = WorkspaceStore::open(tmp.path().join("cas")).expect("open store");
        let opts = IngestOptions::default();

        let mut b1 = Builder::new(Vec::new());
        let mut h1 = Header::new_gnu();
        h1.set_size(0);
        h1.set_mode(0o777);
        h1.set_entry_type(EntryType::Symlink);
        b1.append_link(&mut h1, "a/b/sub", "../..")
            .expect("append base symlink");
        let base_tar = b1.into_inner().expect("base tar");
        let base = store
            .ingest_tar(&base_tar, Compression::None, &opts)
            .expect("base tree should be valid");

        let mut b2 = Builder::new(Vec::new());
        let mut h2 = Header::new_gnu();
        h2.set_size(0);
        h2.set_mode(0o777);
        h2.set_entry_type(EntryType::Symlink);
        b2.append_link(&mut h2, "a/b/esc", "sub/../escaped.txt")
            .expect("append delta symlink");
        let delta_tar = b2.into_inner().expect("delta tar");

        let err = store
            .apply_delta_tar(base.tree, &delta_tar, &[], Compression::None, &opts)
            .unwrap_err();
        assert!(matches!(err, CasError::UnsafePath(_)), "err={err}");
    }
}
