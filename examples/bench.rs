use matd::dag::Dag;
use serde_json::json;
use std::time::Instant;
fn main() {
    for n in [5_000usize, 20_000, 50_000] {
        let mut dag = Dag::new();
        for i in 0..n {
            dag.record(&format!("agent-{}", i % 8), "step", &[], json!({"i": i}));
        }
        let start = Instant::now();
        let order = dag.deterministic_order();
        println!(
            "independent n={n} order={} in {:?}",
            order.len(),
            start.elapsed()
        );
    }
    let mut dag = Dag::new();
    let mut parent = None;
    for i in 0..50_000 {
        let parents: Vec<u64> = parent.into_iter().collect();
        parent = Some(dag.record("A", "step", &parents, json!({"i": i})));
    }
    let start = Instant::now();
    println!(
        "chain order={} in {:?}",
        dag.deterministic_order().len(),
        start.elapsed()
    );
    let start = Instant::now();
    println!(
        "ancestors={} in {:?}",
        dag.ancestors(49_999).len(),
        start.elapsed()
    );
}
