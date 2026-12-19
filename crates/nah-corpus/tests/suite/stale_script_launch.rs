//! A launch of a script that an earlier step of the call may have rewritten
//! (`git pull; ./tools/benign`) runs bytes Nah never read, so it carries the
//! stale execution-input gap (`unrecoverable-source`) instead of walking the
//! bytes the fixture shows. The same launch with no such write walks them.
//! Every row here is partial for other reasons, so the corpus coverage
//! expectation alone cannot tell the two apart: this reads the gap itself.

use nah_corpus::{corpus_dir, decision_shape, load_cases, load_fixtures};

/// Rows of `stale-script-launch-linux-v1`, and whether an earlier step
/// rewrites the launched script.
const ROWS: &[(&str, bool)] = &[
    ("exec.stale-script-launch.unchanged-walks", false),
    ("exec.stale-script-launch.after-git-pull", true),
    ("exec.stale-script-launch.after-branch-checkout", true),
    ("exec.stale-script-launch.after-path-checkout", true),
    (
        "exec.stale-script-launch.unrelated-path-checkout-walks",
        false,
    ),
    (
        "exec.stale-script-launch.shell-operand-unchanged-walks",
        false,
    ),
    (
        "exec.stale-script-launch.shell-operand-after-git-pull",
        true,
    ),
    (
        "exec.stale-script-launch.path-selected-unchanged-walks",
        false,
    ),
    ("exec.stale-script-launch.path-selected-after-sync", true),
    (
        "exec.stale-script-launch.assigned-path-unchanged-walks",
        false,
    ),
    ("exec.stale-script-launch.assigned-path-after-extract", true),
    (
        "exec.stale-script-launch.bound-path-modeled-name-unwritten",
        false,
    ),
    (
        "exec.stale-script-launch.bound-path-modeled-name-after-extract",
        true,
    ),
    (
        "exec.stale-script-launch.bound-path-modeled-name-after-file-write",
        true,
    ),
    (
        "exec.stale-script-launch.modeled-name-after-git-pull-moves-home",
        true,
    ),
];

#[test]
fn a_script_rewritten_before_its_launch_carries_the_stale_input_gap() {
    let dir = corpus_dir();
    let cases = load_cases(&dir).expect("corpus");
    let fixtures = load_fixtures(&dir.join("FIXTURES.json")).expect("fixtures");
    for (id, rewritten) in ROWS {
        let case = cases
            .iter()
            .find(|case| case.id == *id)
            .unwrap_or_else(|| panic!("missing {id}"));
        let shape = decision_shape(case, &fixtures).unwrap_or_else(|error| panic!("{id}: {error}"));
        let stale = shape
            .gaps
            .iter()
            .any(|(category, code)| category == "Unmodeled" && code == "unrecoverable-source");
        assert_eq!(stale, *rewritten, "{id} gaps {:?}", shape.gaps);
    }
}
