//! Cross-worker job-control routing through the VFS process broker:
//! published process records, unpublish/ownership cleanup and queued signal
//! requests.

use crate::broker::{BrokerServer, ProcessSignal};

#[test]
fn process_records_publish_list_unpublish_and_session_cleanup() {
    let server = BrokerServer::start().expect("broker start");
    let a = server.client().expect("client a");
    let b = server.client().expect("client b");

    a.publish_process(1001, b"record-1001").unwrap();
    a.publish_process(1002, b"record-1002").unwrap();
    let listed = b.list_processes().unwrap();
    assert_eq!(listed.len(), 2);
    assert!(listed.contains(&b"record-1001".to_vec()));
    assert!(listed.contains(&b"record-1002".to_vec()));

    // An unrelated client dropping must not remove another session's record.
    {
        let observer = server.client().expect("client observer");
        assert_eq!(observer.list_processes().unwrap().len(), 2);
    }
    assert_eq!(b.list_processes().unwrap().len(), 2);

    // Updating replaces the latest blob for that pid.
    a.publish_process(1001, b"record-1001-v2").unwrap();
    let listed = b.list_processes().unwrap();
    assert_eq!(listed.len(), 2);
    assert!(listed.contains(&b"record-1001-v2".to_vec()));
    assert!(!listed.contains(&b"record-1001".to_vec()));

    // Explicit unpublish removes the record.
    a.unpublish_process(1002).unwrap();
    let listed = b.list_processes().unwrap();
    assert_eq!(listed, vec![b"record-1001-v2".to_vec()]);

    // Records are owned by the publishing session: closing it drops the
    // remaining record so a dead worker does not leave a stale process.
    drop(a);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        if b.list_processes().unwrap().is_empty() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "publisher session close did not remove its process record"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[test]
fn signal_requests_are_queued_per_target_and_drained() {
    let server = BrokerServer::start().expect("broker start");
    let target = server.client().expect("target client");
    let other = server.client().expect("other client");
    let sender = server.client().expect("sender client");

    target.publish_process(2000, b"target-record").unwrap();
    other.publish_process(2001, b"other-record").unwrap();

    let request = ProcessSignal {
        target_pid: 2000,
        signal: 15,
        sender_pid: 2001,
        sender_uid: 501,
        sender_euid: 501,
        sender_suid: 501,
        sender_sid: 1000,
        privileged: false,
    };
    // Unknown target is ESRCH (kill(pid, 0) existence semantics rely on the
    // published process record existing).
    let missing = ProcessSignal {
        target_pid: 4242,
        ..request.clone()
    };
    assert_eq!(
        sender.send_process_signal(&missing).unwrap_err().errno(),
        crate::abi::ESRCH
    );
    sender.send_process_signal(&request).unwrap();

    // Only the addressed pid drains the request.
    assert!(other.take_process_signals(2001).unwrap().is_empty());
    let mut signal = request.clone();
    signal.signal = 17; // SIGSTOP, privileged (tty/supervisor generated)
    signal.sender_pid = 0;
    signal.privileged = true;
    sender.send_process_signal(&signal).unwrap();

    let drained = target.take_process_signals(2000).unwrap();
    assert_eq!(drained, vec![request.clone(), signal]);
    assert!(target.take_process_signals(2000).unwrap().is_empty());
    // Invalid signal numbers are rejected.
    let bad = ProcessSignal {
        target_pid: 2000,
        signal: 32,
        sender_pid: 1,
        sender_uid: 0,
        sender_euid: 0,
        sender_suid: 0,
        sender_sid: 1,
        privileged: true,
    };
    assert_eq!(
        sender.send_process_signal(&bad).unwrap_err().errno(),
        crate::abi::EINVAL
    );
    // Unpublishing the target also clears any queued signal for it.
    sender.send_process_signal(&request).unwrap();
    target.unpublish_process(2000).unwrap();
    assert!(sender.send_process_signal(&request).is_err());
    assert!(target.take_process_signals(2000).unwrap().is_empty());
}

#[test]
fn broker_allocates_unique_guest_pids_across_clients() {
    let server = BrokerServer::start().expect("broker start");
    let a = server.client().expect("client a");
    let b = server.client().expect("client b");
    let first = a.allocate_process_pid().unwrap();
    let second = b.allocate_process_pid().unwrap();
    assert_ne!(first, second);
    assert!(first > 1 && second > 1);

    // A published PID is skipped even if it is the next sequence candidate.
    let reserved = a.allocate_process_pid().unwrap();
    a.publish_process(reserved, b"reserved-record").unwrap();
    let next = b.allocate_process_pid().unwrap();
    assert_ne!(next, reserved);
    assert_ne!(next, first);
    assert_ne!(next, second);
}
