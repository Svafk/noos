//! A state against a signed journal: the entries are signed, stored, read
//! back, verified and decoded before the agreement rules of PAS-0001,
//! section 6, see them.

use enterprise_procurement::signed::{Memory, ReadError, genesis, read, write};
use enterprise_procurement::{Entry, Point, journal, state};
use pas_journal::chain::MAX_ENTRY_LEN;
use pas_journal::entry::Body;
use pas_journal::journal::{Error, Journal};
use pas_journal::store::{Index, Store};
use pas_model::task::StepStatus;
use pas_model::{AgreementRule, Record, State, Timestamp};

fn check(state: &State, entries: &[Entry]) -> Result<(), AgreementRule> {
    let records: Vec<Record<'_>> = entries.iter().map(Entry::record).collect();
    state.agrees_with(&records)
}

fn stored(point: Point) -> Journal<Memory> {
    write(&journal(point), Memory::new())
}

#[test]
fn the_journal_reads_back_as_it_was_written() {
    let whole = journal(Point::Completed);
    let stored = stored(Point::Completed);
    assert_eq!(stored.position().seq, 19);
    assert!(stored.open_intents().is_empty());
    let entries = read(stored.store(), genesis(), Some(stored.position())).unwrap();
    assert_eq!(entries, whole);
}

#[test]
fn every_point_agrees_with_its_signed_journal() {
    let whole = stored(Point::Completed);
    let entries = read(whole.store(), genesis(), None).unwrap();
    for point in Point::ALL {
        let state = state(point);
        state.check().unwrap();
        assert_eq!(check(&state, &entries), Ok(()), "{point:?}");

        // The journal as it was when the state was captured.
        let then = stored(point);
        let entries = read(then.store(), genesis(), Some(then.position())).unwrap();
        assert_eq!(entries.len() as u64, point.as_of() + 1);
        assert_eq!(check(&state, &entries), Ok(()), "{point:?}");
    }
}

#[test]
fn the_journal_knows_the_submission_is_open() {
    let stored = stored(Point::DuringSubmission);
    let open = stored.open_intents().as_slice();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].seq, 15);
    assert_eq!(open[0].key, enterprise_procurement::SUBMIT_KEY);
}

#[test]
fn a_state_that_leaves_out_an_announced_submission() {
    // As in tests/agreement.rs, against the signed journal: the state keeps
    // every integrity rule, and the journal shows what it leaves out.
    let stored = stored(Point::DuringSubmission);
    let entries = read(stored.store(), genesis(), Some(stored.position())).unwrap();
    let mut forged = state(Point::DuringSubmission);
    forged.transactions.effects.pop();
    forged.execution.plan[3].status = StepStatus::Pending;
    forged.execution.approvals[0].used_by = None;
    forged.check().unwrap();
    assert_eq!(check(&forged, &entries), Err(AgreementRule::Effects));
}

#[test]
fn a_journal_cut_before_the_submission_is_rejected() {
    // Without the announcement the forged state would agree. The position
    // the journal is known to have reached shows that it was cut.
    let whole = stored(Point::DuringSubmission);
    let mut entries = journal(Point::DuringSubmission);
    entries.pop();
    let cut = write(&entries, Memory::new());
    let mut forged = state(Point::DuringSubmission);
    forged.as_of = pas_model::JournalSeq(14);
    forged.transactions.effects.pop();
    forged.execution.plan[3].status = StepStatus::Pending;
    forged.execution.approvals[0].used_by = None;
    forged.check().unwrap();
    assert_eq!(check(&forged, &entries), Ok(()));

    assert!(matches!(
        read(cut.store(), genesis(), Some(whole.position())),
        Err(ReadError::Journal(Error::Truncated {
            known: 16,
            found: 15
        }))
    ));
}

/// A store that returns one entry with one bit changed.
struct Tampered {
    inner: Memory,
    seq: u64,
    byte: usize,
}

impl Store for Tampered {
    type Error = <Memory as Store>::Error;

    fn len(&self) -> Result<u64, Self::Error> {
        self.inner.len()
    }

    fn read<'b>(&self, seq: u64, buffer: &'b mut [u8]) -> Result<Option<&'b [u8]>, Self::Error> {
        let Some(len) = self.inner.read(seq, buffer)?.map(<[u8]>::len) else {
            return Ok(None);
        };
        if seq == self.seq {
            let at = len - 1 - self.byte;
            buffer[at] ^= 1;
        }
        Ok(Some(&buffer[..len]))
    }

    fn append(&mut self, seq: u64, bytes: &[u8], index: &Index) -> Result<(), Self::Error> {
        self.inner.append(seq, bytes, index)
    }
}

#[test]
fn a_changed_entry_is_rejected_before_it_is_decoded() {
    // The approval, with one bit of its signature changed.
    let tampered = Tampered {
        inner: stored(Point::DuringSubmission).into_store(),
        seq: 14,
        byte: 0,
    };
    assert!(matches!(
        read(&tampered, genesis(), None),
        Err(ReadError::Journal(Error::Chain { seq: 14, .. }))
    ));
}

#[test]
fn content_that_is_not_of_the_kind_of_its_entry_is_rejected() {
    // A signed message entry whose content is a tool call. The journal
    // frames content without decoding it, so it is the reader that rejects.
    let mut entries = journal(Point::BeforeApproval);
    entries.truncate(2);
    let mut stored = write(&entries, Memory::new());
    let call = pas_model::codec::encode(&enterprise_procurement::submit_call());
    let mut scratch = vec![0; MAX_ENTRY_LEN];
    let mut out = vec![0; MAX_ENTRY_LEN];
    stored
        .append(
            &enterprise_procurement::signed::writer(),
            Timestamp(0),
            Body::Message(&call),
            &mut scratch,
            &mut out,
        )
        .unwrap();
    assert!(matches!(
        read(stored.store(), genesis(), None),
        Err(ReadError::Content { seq: 2, .. })
    ));
}
