// SPDX-License-Identifier: MIT
//
//! Present-pipe transaction model for a display pipe.
//!
//! A compositor (WindowServer through its display-pipe user client) begins a
//! transaction, submits it with the IOSurface id to show (or `None` to keep
//! the current surface), and receives its completion at a later refresh. At
//! most two transactions are outstanding; a third is refused until a refresh
//! completes the earlier ones. This clean-room state machine is the host-side
//! contract a synthetic display-pipe IOKit user client and the software
//! presenter share.

use std::collections::VecDeque;

/// Maximum number of submitted transactions awaiting a refresh completion.
pub const MAX_OUTSTANDING: usize = 2;

/// A submitted display transaction waiting for its refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transaction {
    /// Pipe-local transaction id from [`DisplayPipe::begin`].
    pub id: u32,
    /// IOSurface id to present, or `None` to keep the currently shown surface.
    pub surface: Option<u64>,
    /// Guest cookie echoed in the completion notification.
    pub cookie: u64,
}

/// A transaction completed at a refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Completion {
    /// Pipe-local transaction id.
    pub transaction: u32,
    /// Surface named by this transaction (`None` kept the previous surface).
    pub surface: Option<u64>,
    /// The surface the display showed when this completion was stamped.
    pub shown_surface: Option<u64>,
    /// Guest cookie echoed from the submission.
    pub cookie: u64,
    /// Monotonic refresh counter (starts at 1).
    pub refresh: u64,
}

/// Why a display-pipe call was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeError {
    /// `submit` named a transaction that is not the currently begun one.
    NotBegun(u32),
    /// Two transactions are already waiting for a refresh.
    TooManyOutstanding,
}

/// Host-side display-pipe transaction queue.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DisplayPipe {
    next_id: u32,
    open: Option<u32>,
    pending: VecDeque<Transaction>,
    presented: Option<u64>,
    refresh_count: u64,
}

impl DisplayPipe {
    /// Creates an empty pipe with no presented surface.
    pub fn new() -> Self {
        Self {
            next_id: 1,
            open: None,
            pending: VecDeque::new(),
            presented: None,
            refresh_count: 0,
        }
    }

    /// Begins a new transaction and returns its id. A previously begun but
    /// unsubmitted transaction is superseded.
    pub fn begin(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.open = Some(id);
        id
    }

    /// Submits the currently begun transaction. The surface becomes the
    /// presented surface immediately; completion waits for [`Self::refresh`].
    pub fn submit(&mut self, id: u32, surface: Option<u64>, cookie: u64) -> Result<(), PipeError> {
        if self.open != Some(id) {
            return Err(PipeError::NotBegun(id));
        }
        if self.pending.len() >= MAX_OUTSTANDING {
            return Err(PipeError::TooManyOutstanding);
        }
        self.pending.push_back(Transaction {
            id,
            surface,
            cookie,
        });
        self.open = None;
        if surface.is_some() {
            self.presented = surface;
        }
        Ok(())
    }

    /// Discards the currently begun but unsubmitted transaction, if any.
    pub fn cancel(&mut self) {
        self.open = None;
    }

    /// Transaction id begun and not yet submitted, if any.
    pub fn open_transaction(&self) -> Option<u32> {
        self.open
    }

    /// Submitted transactions awaiting completion, oldest first.
    pub fn pending(&self) -> impl Iterator<Item = &Transaction> {
        self.pending.iter()
    }

    /// Number of submitted transactions awaiting completion.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// The IOSurface id currently shown (last non-`None` submission).
    pub fn presented_surface(&self) -> Option<u64> {
        self.presented
    }

    /// Refresh counter: number of [`Self::refresh`] calls so far.
    pub fn refresh_count(&self) -> u64 {
        self.refresh_count
    }

    /// Advances one display refresh, completing every pending transaction in
    /// submission order. The returned completions carry the refresh number
    /// and the surface shown at this refresh.
    pub fn refresh(&mut self) -> Vec<Completion> {
        self.refresh_count = self.refresh_count.saturating_add(1);
        let refresh = self.refresh_count;
        let shown_surface = self.presented;
        self.pending
            .drain(..)
            .map(|txn| Completion {
                transaction: txn.id,
                surface: txn.surface,
                shown_surface,
                cookie: txn.cookie,
                refresh,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transactions_complete_in_order_on_refresh() {
        let mut pipe = DisplayPipe::new();
        let first = pipe.begin();
        assert_eq!(first, 1);
        assert_eq!(pipe.open_transaction(), Some(first));
        pipe.submit(first, Some(10), 0xAA).expect("submit first");
        assert_eq!(pipe.presented_surface(), Some(10));
        assert_eq!(pipe.pending_count(), 1);

        let second = pipe.begin();
        pipe.submit(second, Some(20), 0xBB).expect("submit second");
        assert_eq!(pipe.presented_surface(), Some(20));
        assert_eq!(pipe.pending_count(), 2);
        let completions = pipe.refresh();
        assert_eq!(completions.len(), 2);
        assert_eq!(
            completions[0],
            Completion {
                transaction: first,
                surface: Some(10),
                shown_surface: Some(20),
                cookie: 0xAA,
                refresh: 1,
            }
        );
        assert_eq!(completions[1].transaction, second);
        assert_eq!(completions[1].surface, Some(20));
        assert_eq!(completions[1].refresh, 1);
        assert_eq!(pipe.pending_count(), 0);
        assert!(pipe.refresh().is_empty());
        assert_eq!(pipe.refresh_count(), 2);
    }

    #[test]
    fn third_outstanding_transaction_is_refused_until_refresh() {
        let mut pipe = DisplayPipe::new();
        let a = pipe.begin();
        pipe.submit(a, Some(1), 0).expect("a");
        let b = pipe.begin();
        pipe.submit(b, Some(2), 0).expect("b");
        let c = pipe.begin();
        assert_eq!(
            pipe.submit(c, Some(3), 0),
            Err(PipeError::TooManyOutstanding)
        );
        // The refused transaction stays open and succeeds after a refresh.
        assert_eq!(pipe.open_transaction(), Some(c));
        assert_eq!(pipe.refresh().len(), 2);
        assert!(pipe.submit(c, Some(3), 0).is_ok());
        assert_eq!(pipe.presented_surface(), Some(3));
    }

    #[test]
    fn none_surface_keeps_presented_surface_and_stale_id_is_refused() {
        let mut pipe = DisplayPipe::new();
        let a = pipe.begin();
        pipe.submit(a, Some(7), 0).expect("a");
        assert_eq!(pipe.submit(a, Some(8), 0), Err(PipeError::NotBegun(a)));
        pipe.refresh();

        let b = pipe.begin();
        pipe.submit(b, None, 9).expect("b");
        assert_eq!(pipe.presented_surface(), Some(7));
        let done = pipe.refresh();
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].surface, None);
        assert_eq!(done[0].shown_surface, Some(7));
        assert_eq!(done[0].cookie, 9);
    }

    #[test]
    fn begin_supersedes_unsubmitted_transaction() {
        let mut pipe = DisplayPipe::new();
        let old = pipe.begin();
        let new = pipe.begin();
        assert_ne!(old, new);
        assert_eq!(pipe.submit(old, Some(1), 0), Err(PipeError::NotBegun(old)));
        assert!(pipe.submit(new, Some(2), 0).is_ok());
        assert_eq!(pipe.open_transaction(), None);
    }
}
