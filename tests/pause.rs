// A paused build (SIGUSR1) is stopped in place and does not use up its timeout; SIGUSR2 resumes it.

use std::time::{Duration, Instant};

use toboggan::build::{self, BuildOutcome};

#[test]
fn time_paused_does_not_count_against_the_timeout() {
    build::install_pause_handlers();
    let tmp = tempfile::tempdir().unwrap();
    let log = tmp.path().join("b.log");
    let me = std::process::id() as i32;
    let signaller = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        unsafe { libc::kill(me, libc::SIGUSR1) };
        std::thread::sleep(Duration::from_millis(2500));
        unsafe { libc::kill(me, libc::SIGUSR2) };
    });
    let start = Instant::now();
    // One second of work against a two-second budget, with 2.5 s spent paused in between.
    let out = build::run("sleep 1", tmp.path(), &[], &log, Duration::from_secs(2)).unwrap();
    signaller.join().unwrap();
    assert_eq!(out, BuildOutcome::Ok);
    assert!(
        start.elapsed() >= Duration::from_millis(2800),
        "{:?}",
        start.elapsed()
    );
    assert!(!build::paused());
}
