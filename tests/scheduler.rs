use matd::dag::Dag;
use matd::scheduler::ReplayScheduler;
use serde_json::json;
use std::sync::{Arc, Mutex};

fn racing_dag() -> Dag {
    // A writes, B reads because of A; C runs concurrently with both;
    // D joins B and C.
    let mut dag = Dag::new();
    let a = dag.record("A", "file:write", &[], json!({"version": 2}));
    let c = dag.record("C", "message:send", &[], json!({"text": "hi"}));
    let b = dag.record("B", "file:read", &[a], json!({"sawVersion": 2}));
    dag.record("D", "message:send", &[b, c], json!({"text": "done"}));
    dag
}

#[test]
fn racing_threads_replay_in_deterministic_order() {
    let dag = racing_dag();
    let expected = dag.deterministic_order();
    for _ in 0..50 {
        let scheduler = Arc::new(ReplayScheduler::new(&dag));
        let executed = Arc::new(Mutex::new(Vec::new()));
        // Spawn in reverse order to maximize racing.
        let handles: Vec<_> = expected
            .iter()
            .rev()
            .map(|event_id| {
                let scheduler = Arc::clone(&scheduler);
                let executed = Arc::clone(&executed);
                let event_id = *event_id;
                std::thread::spawn(move || {
                    scheduler.run_gated(event_id, || {
                        executed.lock().unwrap().push(event_id);
                    });
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(*executed.lock().unwrap(), expected);
        assert!(scheduler.is_finished());
    }
}

#[test]
fn fork_scheduler_replays_only_ancestors() {
    let dag = racing_dag();
    // Fork at B (id 2): history is A -> B. C and D never caused B.
    let scheduler = ReplayScheduler::for_fork(&dag, 2);
    assert_eq!(scheduler.order(), &[0, 2]);
    assert_eq!(scheduler.total(), 2);
}

#[test]
fn out_of_turn_completion_is_ignored() {
    let dag = racing_dag();
    let scheduler = ReplayScheduler::new(&dag);
    let first = scheduler.order()[0];
    let second = scheduler.order()[1];
    scheduler.complete(second);
    assert_eq!(scheduler.completed_count(), 0);
    assert!(scheduler.is_turn(first));
    scheduler.complete(first);
    assert!(scheduler.is_turn(second));
}

#[test]
fn wait_turn_timeout_and_abandon_unblock_replay() {
    let dag = racing_dag();
    let scheduler = ReplayScheduler::new(&dag);
    let second = scheduler.order()[1];
    // First event never completes (agent died): timeout, not deadlock.
    assert!(!scheduler.wait_turn_timeout(second, std::time::Duration::from_millis(50)));
    let abandoned = scheduler.abandon_current();
    assert_eq!(abandoned, Some(scheduler.order()[0]));
    assert!(scheduler.wait_turn_timeout(second, std::time::Duration::from_millis(50)));
}

#[test]
fn duplicate_waiters_never_execute_event_twice() {
    let dag = racing_dag();
    let scheduler = Arc::new(ReplayScheduler::new(&dag));
    let executed = Arc::new(Mutex::new(Vec::new()));
    let mut handles = Vec::new();
    // Every event gets two competing waiters.
    for event_id in scheduler.order().to_vec() {
        for _ in 0..2 {
            let scheduler = Arc::clone(&scheduler);
            let executed = Arc::clone(&executed);
            handles.push(std::thread::spawn(move || {
                scheduler.run_gated(event_id, || {
                    executed.lock().unwrap().push(event_id);
                });
            }));
        }
    }
    for handle in handles {
        handle.join().unwrap();
    }
    assert_eq!(*executed.lock().unwrap(), dag.deterministic_order());
}
