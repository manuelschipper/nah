use super::support::request;
use crate::descendants::DescendantBudget;
use crate::nested_repository::{NestedSearches, observe_nested_repository};
use nah_proto::ctx::SchemaVersion;
use nah_proto::observation::{
    NestedRepositoryObservation, ObservationFailure, ObservationQuery, ObservationRequest,
    ObservationValue, Observed,
};
use std::fs;
use std::path::Path;

/// What the search below `directory` answers, drawing on `budget`.
fn search(
    directory: &Path,
    budget: &mut DescendantBudget,
) -> Observed<NestedRepositoryObservation> {
    recorded_search(directory, budget, &mut NestedSearches::default())
}

/// `search`, answered from `searches` where an earlier one settles it.
fn recorded_search(
    directory: &Path,
    budget: &mut DescendantBudget,
    searches: &mut NestedSearches,
) -> Observed<NestedRepositoryObservation> {
    let cwd = super::support::absolute(directory.parent().unwrap());
    observe_nested_repository(
        &crate::observe_path(&cwd, directory.to_str().unwrap()),
        budget,
        None,
        searches,
        &crate::ignored_entries::Listings::new(),
    )
}

const FOUND: Observed<NestedRepositoryObservation> = Observed::Ok {
    value: NestedRepositoryObservation::Found,
};
const ABSENT: Observed<NestedRepositoryObservation> = Observed::Ok {
    value: NestedRepositoryObservation::Absent,
};
const UNAVAILABLE: Observed<NestedRepositoryObservation> = Observed::Error {
    error: ObservationFailure::Unavailable,
};

/// A `.git` directory or file at any depth, past the descendant walk's
/// depth limit too, is found. An uppercase spelling counts where the
/// filesystem resolves it as `.git`. A tree without a marker is
/// absent only once every entry was listed, and a search its budget cuts
/// short is unavailable, never absent.
#[test]
fn a_nested_marker_is_found_and_absence_needs_the_whole_tree() {
    let temp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    let group = root.join("group");
    fs::create_dir_all(group.join("a/b/repo/.git")).unwrap();
    let linked = root.join("linked");
    fs::create_dir_all(linked.join("vendor/lib")).unwrap();
    fs::write(linked.join("vendor/lib/.git"), "gitdir: /elsewhere\n").unwrap();
    let deep = root.join("deep");
    let mut repository = deep.clone();
    for level in 0..=nah_proto::observation::MAX_DESCENDANT_DEPTH {
        repository.push(level.to_string());
    }
    fs::create_dir_all(repository.join(".git")).unwrap();
    let upper = root.join("upper");
    fs::create_dir_all(upper.join("repo/.GIT")).unwrap();
    let plain = root.join("plain");
    fs::create_dir_all(plain.join("notes")).unwrap();
    for index in 0..8 {
        fs::write(plain.join(format!("notes/{index}")), "").unwrap();
    }

    assert_eq!(search(&group, &mut DescendantBudget::default()), FOUND);
    assert_eq!(search(&linked, &mut DescendantBudget::default()), FOUND);
    let upper_expected = if upper.join("repo/.git").is_dir() {
        FOUND
    } else {
        ABSENT
    };
    assert_eq!(
        search(&upper, &mut DescendantBudget::default()),
        upper_expected
    );
    fs::create_dir_all(upper.join("repo/.GIT/inside/.git")).unwrap();
    assert_eq!(search(&upper, &mut DescendantBudget::default()), FOUND);
    assert_eq!(search(&deep, &mut DescendantBudget::default()), FOUND);
    let mut budget = DescendantBudget::default();
    assert_eq!(search(&plain, &mut budget), ABSENT);
    assert_eq!(budget.entries, DescendantBudget::default().entries - 9);
    assert_eq!(
        search(&plain, &mut DescendantBudget::limited(4)),
        UNAVAILABLE
    );
    // A file target holds nothing below it.
    assert_eq!(
        search(&plain.join("notes/0"), &mut DescendantBudget::default()),
        ABSENT
    );

    let mut queries = request(&root, &[]).queries().to_vec();
    queries.push(ObservationQuery::NestedRepository {
        key: "nested".into(),
        requested: "group".into(),
        cwd_key: "cwd".into(),
    });
    let request = ObservationRequest::new(SchemaVersion::V1, "request", queries).unwrap();
    let observation = crate::fulfill_observation_request(&request).unwrap();
    assert!(observation.facts().iter().any(|fact| matches!(
        fact.value(),
        ObservationValue::NestedRepository { observed } if *observed == FOUND
    )));
}

/// A link is not followed: deleting it leaves the repository it leads to.
/// A link given as the target itself is unavailable, since `rm -r link/`
/// empties what it leads to.
#[cfg(unix)]
#[test]
fn links_below_the_target_are_not_followed() {
    let temp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    fs::create_dir_all(root.join("repo/.git")).unwrap();
    fs::create_dir(root.join("tree")).unwrap();
    std::os::unix::fs::symlink(root.join("repo"), root.join("tree/repo")).unwrap();
    std::os::unix::fs::symlink(root.join("repo"), root.join("link")).unwrap();

    assert_eq!(
        search(&root.join("tree"), &mut DescendantBudget::default()),
        ABSENT
    );
    assert_eq!(
        search(&root.join("link"), &mut DescendantBudget::default()),
        UNAVAILABLE
    );
}

/// A dataless File Provider folder is neither opened nor counted as holding
/// no repository.
#[cfg(target_os = "macos")]
#[test]
fn a_dataless_folder_leaves_the_search_unavailable() {
    let temp = tempfile::tempdir().unwrap();
    let tree = fs::canonicalize(temp.path()).unwrap().join("tree");
    fs::create_dir_all(tree.join("cloud/repo/.git")).unwrap();
    crate::io_paths::simulated::make_dataless(&tree.join("cloud"));

    assert_eq!(search(&tree, &mut DescendantBudget::default()), UNAVAILABLE);
}

/// A second search of a folder in one decision, such as the one a recursive
/// delete asks after Git's check of the same folder, answers and charges
/// its budget as a search of its own would, whatever budget either had.
#[test]
fn a_repeated_search_answers_as_a_fresh_one() {
    let temp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    let plain = root.join("plain");
    for index in 0..8 {
        fs::create_dir_all(plain.join(format!("notes/{index}"))).unwrap();
    }
    let group = root.join("group");
    fs::create_dir_all(group.join("a/b/repo/.git")).unwrap();
    fs::write(group.join("a/note"), "").unwrap();
    let budgets = [1, 3, 4, 8, 9, 10, 20];
    for tree in [&plain, &group] {
        for first in budgets {
            for second in budgets {
                let mut fresh = DescendantBudget::limited(second);
                let expected = search(tree, &mut fresh);
                let mut searches = NestedSearches::default();
                recorded_search(tree, &mut DescendantBudget::limited(first), &mut searches);
                let mut repeated = DescendantBudget::limited(second);
                assert_eq!(
                    recorded_search(tree, &mut repeated, &mut searches),
                    expected,
                    "{} {first} {second}",
                    tree.display()
                );
                assert_eq!(
                    repeated.entries,
                    fresh.entries,
                    "{} {first} {second}",
                    tree.display()
                );
            }
        }
    }
}

/// A search takes each directory the decision's listing read whole, as a
/// `find … -exec rm -rf` has the engine list the tree a delete's search then
/// looks through, rather than reading it again: a `.git` made after the
/// listing is not seen, and the listing's entries are charged to the budget
/// as a read's would be.
#[test]
fn a_search_takes_the_directories_the_decision_listed() {
    let temp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(temp.path()).unwrap().join("root");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/listed.js"), "").unwrap();
    let cwd = super::support::absolute(&root);
    let listings = crate::DecisionListings::default();
    crate::observe_listing(&cwd, root.to_str().unwrap(), None, &listings).unwrap();
    fs::create_dir_all(root.join("src/.git")).unwrap();
    let mut budget = DescendantBudget::limited(10);
    let observed = observe_nested_repository(
        &crate::observe_path(&cwd, root.to_str().unwrap()),
        &mut budget,
        None,
        &mut NestedSearches::default(),
        &crate::ignored_entries::Listings::within(listings),
    );
    assert_eq!(observed, ABSENT);
    assert_eq!(budget.entries, 10 - 2);
    assert_eq!(search(&root, &mut DescendantBudget::limited(10)), FOUND);
}
