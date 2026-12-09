use pumice_proto::v1::{WorkspaceDiffEntry, WorkspaceDriftEntry};
use serde::Serialize;

use crate::output::{WorkspaceDiffEntryView, WorkspaceDriftEntryView};

/// Bounded head+tail byte accumulator for `sandbox_run` stdout/stderr capture.
#[derive(Debug)]
pub struct BoundedCapture {
    limit: usize,
    head_limit: usize,
    tail_limit: usize,
    head: Vec<u8>,
    tail: Vec<u8>,
    total_bytes: u64,
    truncated: bool,
}

impl BoundedCapture {
    #[must_use]
    pub fn new(limit: usize) -> Self {
        let head_limit = limit / 2;
        let tail_limit = limit.saturating_sub(head_limit);
        Self {
            limit,
            head_limit,
            tail_limit,
            head: Vec::new(),
            tail: Vec::new(),
            total_bytes: 0,
            truncated: false,
        }
    }

    /// Append a chunk of raw stream bytes while keeping memory bounded to `O(limit)`.
    pub fn push(&mut self, bytes: &[u8]) {
        self.total_bytes = self
            .total_bytes
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));

        if self.limit == 0 {
            if !bytes.is_empty() {
                self.truncated = true;
            }
            return;
        }

        if !self.truncated {
            if self.head.len().saturating_add(bytes.len()) <= self.limit {
                self.head.extend_from_slice(bytes);
                return;
            }
            let mut combined = std::mem::take(&mut self.head);
            combined.extend_from_slice(bytes);
            self.head = combined[..self.head_limit].to_vec();
            let tail_start = combined.len().saturating_sub(self.tail_limit);
            self.tail = combined[tail_start..].to_vec();
            self.truncated = true;
            return;
        }

        if self.tail_limit == 0 {
            return;
        }
        if bytes.len() >= self.tail_limit {
            self.tail.clear();
            self.tail
                .extend_from_slice(&bytes[bytes.len() - self.tail_limit..]);
        } else {
            let overflow = self
                .tail
                .len()
                .saturating_add(bytes.len())
                .saturating_sub(self.tail_limit);
            if overflow > 0 {
                self.tail.drain(..overflow);
            }
            self.tail.extend_from_slice(bytes);
        }
    }

    #[must_use]
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    #[must_use]
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Render the captured stream as lossy UTF-8, inserting a truncation marker if truncated.
    #[must_use]
    pub fn into_string_lossy(self) -> String {
        if !self.truncated {
            return String::from_utf8_lossy(&self.head).into_owned();
        }
        let kept = u64::try_from(self.head.len() + self.tail.len()).unwrap_or(u64::MAX);
        let omitted = self.total_bytes.saturating_sub(kept);
        let head_str = String::from_utf8_lossy(&self.head);
        let tail_str = String::from_utf8_lossy(&self.tail);
        format!("{head_str}\n... [truncated {omitted} bytes] ...\n{tail_str}")
    }
}

pub(super) fn bound_text(text: &str, max_bytes: usize) -> (String, u64, bool) {
    let mut cap = BoundedCapture::new(max_bytes);
    cap.push(text.as_bytes());
    let total = cap.total_bytes();
    let truncated = cap.is_truncated();
    (cap.into_string_lossy(), total, truncated)
}

fn bound_serialized_entries<T, V>(raw: &[T], max_bytes: usize) -> (Vec<V>, bool)
where
    V: Serialize + for<'a> From<&'a T>,
{
    if raw.is_empty() {
        return (Vec::new(), false);
    }
    let mut out = Vec::new();
    let mut used = 0usize;
    let mut truncated = false;
    for entry in raw {
        let view = V::from(entry);
        let approx = serde_json::to_string(&view).map_or(128, |s| s.len() + 1);
        if max_bytes == 0 || used.saturating_add(approx) > max_bytes {
            truncated = true;
            break;
        }
        used = used.saturating_add(approx);
        out.push(view);
    }
    (out, truncated)
}

pub(super) fn bound_diff_entries(
    raw: &[WorkspaceDiffEntry],
    max_bytes: usize,
) -> (Vec<WorkspaceDiffEntryView>, bool) {
    bound_serialized_entries(raw, max_bytes)
}

pub(super) fn bound_drift_entries(
    raw: &[WorkspaceDriftEntry],
    max_bytes: usize,
) -> (Vec<WorkspaceDriftEntryView>, bool) {
    bound_serialized_entries(raw, max_bytes)
}
