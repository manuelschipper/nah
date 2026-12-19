use effinterp_engine::Engine;
use effinterp_model_schema::FactAssertionFixture;
use effinterp_proto::{Plan, Subject, canonical_json, validate_plan};
use serde_json::Value;

const FIXTURES: &[(&str, &str)] = &[
    (
        "cat",
        include_str!("../fixtures/model_equivalence/cat.json"),
    ),
    (
        "chmod-chown",
        include_str!("../fixtures/model_equivalence/chmod_chown.json"),
    ),
    ("cp", include_str!("../fixtures/model_equivalence/cp.json")),
    ("ln", include_str!("../fixtures/model_equivalence/ln.json")),
    (
        "mkdir",
        include_str!("../fixtures/model_equivalence/mkdir.json"),
    ),
    ("mv", include_str!("../fixtures/model_equivalence/mv.json")),
    ("rm", include_str!("../fixtures/model_equivalence/rm.json")),
    (
        "rmdir",
        include_str!("../fixtures/model_equivalence/rmdir.json"),
    ),
    (
        "touch",
        include_str!("../fixtures/model_equivalence/touch.json"),
    ),
    (
        "truncate",
        include_str!("../fixtures/model_equivalence/truncate.json"),
    ),
];

#[test]
fn reviewed_matrix_subjects_produce_valid_plans() {
    for (model, fixture) in FIXTURES {
        let fixture: FactAssertionFixture = serde_json::from_str(fixture).unwrap();
        fixture.validate().unwrap();
        for (case, expected) in fixture.cases.into_iter().enumerate() {
            let actual = Engine::new()
                .with_causality_detail(true)
                .analyze(&expected.subject)
                .unwrap();
            validate_plan(&actual).unwrap_or_else(|errors| {
                panic!("{model} case {case} produced an invalid plan: {errors:?}")
            });
        }
    }
}

#[test]
fn equivalence_matrix_covers_every_required_axis() {
    let plans = FIXTURES
        .iter()
        .flat_map(|(_, fixture)| {
            serde_json::from_str::<FactAssertionFixture>(fixture)
                .unwrap()
                .cases
                .into_iter()
                .map(|case| {
                    Engine::new()
                        .with_causality_detail(true)
                        .analyze(&case.subject)
                        .unwrap()
                })
        })
        .collect::<Vec<_>>();
    assert_eq!(plans.len(), 55);
    assert!(
        plans
            .iter()
            .any(|plan| matches!(plan.subject, effinterp_proto::Subject::Shell { .. }))
    );
    assert!(
        plans
            .iter()
            .any(|plan| { plan.effects.iter().any(|effect| !effect.realm.is_host()) })
    );
    assert!(plans.iter().any(|plan| !plan.boundaries.is_empty()));
    assert!(plans.iter().any(|plan| {
        matches!(
            &plan.subject,
            effinterp_proto::Subject::Exec { cwd: None, .. }
        )
    }));
    assert!(plans.iter().any(|plan| {
        plan.effects
            .iter()
            .any(|effect| !effect.attributes.is_empty())
    }));
}

#[test]
fn bun_install_single_owner_preserves_the_promoted_plan() {
    let fixtures: Vec<Value> =
        serde_json::from_str(include_str!("../fixtures/model_equivalence/bun.json")).unwrap();
    for mut expected in fixtures {
        let subject: Subject = serde_json::from_value(expected["subject"].clone()).unwrap();
        let actual = Engine::new()
            .with_causality_detail(true)
            .analyze(&subject)
            .unwrap();
        validate_plan(&actual).unwrap();
        expected["analysis"]["model_set"] = Value::String(actual.analysis.model_set.clone());
        for node in expected["provenance"].as_array_mut().unwrap() {
            if node["kind"] == "model_application" {
                node["model"] = Value::String("pkg/manager@v1".to_string());
            }
        }
        let expected: Plan = serde_json::from_value(expected).unwrap();
        assert_eq!(actual, expected);
    }
}

#[test]
fn kubectl_reviewed_subjects_produce_valid_plans() {
    let fixture: FactAssertionFixture = serde_json::from_str(include_str!(
        "../fixtures/model_equivalence/kubectl_target.json"
    ))
    .unwrap();
    fixture.validate().unwrap();
    assert_eq!(fixture.cases.len(), 34);
    for (case, expected) in fixture.cases.into_iter().enumerate() {
        let actual = Engine::new()
            .with_causality_detail(true)
            .analyze(&expected.subject)
            .unwrap();
        validate_plan(&actual)
            .unwrap_or_else(|errors| panic!("kubectl case {case} is invalid: {errors:?}"));
    }
}

#[test]
fn cryptsetup_golden_pins_plan_protocol_serialization() {
    #[derive(serde::Serialize)]
    struct ProjectedAnalysis<'a> {
        engine_version: &'a str,
        limits: &'a effinterp_proto::Limits,
    }

    #[derive(serde::Serialize)]
    struct ProjectedPlan<'a> {
        schema: &'a str,
        subject: &'a Subject,
        analysis: ProjectedAnalysis<'a>,
        effects: &'a [effinterp_proto::Effect],
        execution_graph: &'a effinterp_proto::ExecutionGraph,
        #[serde(skip_serializing_if = "<[effinterp_proto::ProvenanceNode]>::is_empty")]
        provenance: &'a [effinterp_proto::ProvenanceNode],
        #[serde(skip_serializing_if = "<[effinterp_proto::Boundary]>::is_empty")]
        boundaries: &'a [effinterp_proto::Boundary],
        coverage: &'a effinterp_proto::Coverage,
        causality: &'a effinterp_proto::Causality,
    }

    let subject = Subject::Shell {
        source: "cryptsetup erase /dev/sda".to_string(),
        cwd: Some("/workspace/project".to_string()),
        context: effinterp_proto::HostContext {
            env: [("HOME".to_string(), "/home/test".to_string())].into(),
            ..Default::default()
        },
    };
    let plan = Engine::new()
        .with_causality_detail(true)
        .analyze(&subject)
        .unwrap();
    let projected = ProjectedPlan {
        schema: &plan.schema,
        subject: &plan.subject,
        analysis: ProjectedAnalysis {
            engine_version: &plan.analysis.engine_version,
            limits: &plan.analysis.limits,
        },
        effects: &plan.effects,
        execution_graph: &plan.execution_graph,
        provenance: &plan.provenance,
        boundaries: &plan.boundaries,
        coverage: &plan.coverage,
        causality: &plan.causality,
    };
    let mut actual = serde_json::to_string_pretty(&vec![projected]).unwrap();
    actual.push('\n');
    assert_eq!(
        actual.as_bytes(),
        include_bytes!("../fixtures/model_equivalence/cryptsetup.json"),
        "this byte comparison pins effinterp/plan/v2 serialization, not model semantics"
    );
}

// Plans from target 628908ab (before the scanner refactor) catch symbolic options
// being discarded or resolved and separators shifting operands (QA-251-1/2).
// Model provenance hashes are repinned when the bundled declaration document
// changes, and every hash when the plan schema version does.
#[test]
fn argument_scanning_preserves_canonical_plans() {
    let cases = [
        (
            r#"sudo -u"$U" rm -rf /x"#,
            "f499655a796aaf368f7e7632decb00231637bd55cef9b47c61f72782dc0a1828",
        ),
        (
            r#"sudo --userx rm /x"#,
            // Bare target selection also records the unread sudoers policy.
            "b255617b84b931e979bcdafc2cb06dc3c583e63f9924cf3858ed035d780ade85",
        ),
        (
            r#"nice --adjustmentx rm /x"#,
            // The unknown option is reported without changing the child argv.
            "91d687249f6be291b370181988ddc7aef71519ff970ea54d59c9fa0290170ffe",
        ),
        (
            r#"rsync -- -a host:/b"#,
            "42e2660d48411eeda5b17c60f5e8c7c8900236c8e0f9ecb8558deb2e60622887",
        ),
        (
            r#"git checkout -f x -- --"#,
            "485e76219f486a934d7f79915c4cb4664b13f23f01aceb78bc26310ac0af1230",
        ),
        (
            r#"git --"$F" rm x"#,
            // The unknown global prefix leaves a boundary without losing rm's selection.
            "1e5479d1e742d4a7ca9505f6c6438138b7b921a7c6f345b7eaec1151f924b6cf",
        ),
        (
            r#"doas --"$F" rm -rf /x"#,
            "02873bc37ba8ee748c0321fe154a1e37085e7afe0028fcd5a4a7f366f0a67967",
        ),
        (
            r#"nice --"$F" rm /x"#,
            "b0150bc80782ce30a2b1f3ce2339abd496f84ed5446abb99ec58750b9460802e",
        ),
        (
            r#"nohup --"$F" rm /x"#,
            "45b5f598471621997941f310fb8e65c3e91a37d9244fff9b17688d3919b5b081",
        ),
        (
            r#"setsid --"$F" rm /x"#,
            "96c7a2624afb7ce2befe6bbcf384fce488475b99b6acafaab8bb11b784912d3d",
        ),
        (
            r#"stdbuf --"$F" rm /x"#,
            "fac3e24ca38695f540f08195796ff41d1a58822201eea2a508e5109fc5fdf566",
        ),
        (
            r#"timeout --"$F" 3 rm /x"#,
            "932ea2c73fab3149fbd91ad22e3c23e321c0b20f818973a00d27905b94c3095f",
        ),
        (
            r#"env --"$F" rm /x"#,
            "d4a4f01f890142d9f95ef921868e0d88b6a3fcdbe3a05ff9d12dc94103bfa10b",
        ),
        (
            r#"sshpass --"$F" ssh host rm /x"#,
            "a3a9027065bca04c201aa24d465e996bed9581b54af69b1cd1e684e789a5ef83",
        ),
        (
            r#"runuser -c"$C" root rm /x"#,
            "a102f3f2eb14f1dba9d6a07c77109f1e54dde23e14748ab5bd85f5c9685ef97d",
        ),
        (
            r#"runuser -u -c"$C" root rm /x"#,
            "695839c6b2370d433b5bb407efc8d7fca07e4d0d4542edc07a3cc822703a71c2",
        ),
        (
            r#"runuser -fl root rm /x"#,
            "a8abf68f49da8b0cf7dd36b914a59dacf8a8f6e41de435d6ee279eee4198fd9d",
        ),
        (
            r#"su --user= root -c "rm /x""#,
            "ec4e63cd7c3eb1730589a74f2b1b526e69088fa6dffbf9e16a1f51fbb7017362",
        ),
        (
            r#"docker exec - box rm /x"#,
            "5cc8e0ee3480540a05770dd5d8e335d12f00887788e67327a2e0e6425102d7ba",
        ),
        (
            r#"docker build - ."#,
            "4a924dfe451ccc39cae93750ae8cfadb730af3011c623fa10895a1062ad8aa2a",
        ),
        (
            r#"docker run - alpine rm /x"#,
            "574b13ca95906b5ab737b7c80e785f62a36302e4da30949d0865ce8a57fad029",
        ),
        (
            r#"docker --"$F" run alpine rm /x"#,
            "ed51ffe8ab92aa8df47eef18aac5744301a50ee6ea301e7edd1173303eaa36fc",
        ),
        (
            r#"git push --"$F" origin main"#,
            "3ead7e7017364477642497d6d4ae9db2d6bb432470153901ed68a7502e1f80f3",
        ),
        (
            r#"wipefs --"$F" -a /dev/x"#,
            "c3561fb7ed99ae5937d6c0a4901fd4d0ddf1f6285979f5fd605751b4176d0941",
        ),
        (
            r#"git rm x --"$F""#,
            "d3b799f6c9d0f8e450931525c1c75b75c6e72967d880643ad5cdf0736b1dd856",
        ),
        (
            r#"rsync a host:/b -- --"#,
            "00a4b04ad8d70c2f4f5d3e2ecc4a4dff46536ebfe0903d87a2e44b5260cb8b68",
        ),
        (
            r#"scp a host:/b -- --"#,
            "dc71a18dfcc5d2ca3e9e392c08e888b1556f5a0cc1d2acb4a018cc45bd46e9dd",
        ),
        (
            r#"rsync --"$F" a host:/b"#,
            "3cc05f7a8620b9d5a3ff1563cfc5b2028a6859666089a0dd876df019090c12ea",
        ),
        (
            r#"scp --"$F" a host:/b"#,
            "6a0e51bb9168b8f25fe8379be57df6aa0f7a1f5b9a4cc764177643d0a58a5f15",
        ),
        (
            r#"aws -- -- s3 cp a s3://bucket/b"#,
            "130f597b18086972f48d53978e3340a1dedc35b78946f96d6a54ba89ec114755",
        ),
        (
            r#"gcloud -- -- storage cp a gs://bucket/b"#,
            "fdb166818272fed9939e9b5aa9e79da30685a2a5378d14d20300e47ba64786a8",
        ),
        (
            r#"nats -- -- pub topic msg"#,
            "54548104b78ed1b54b5d6e77a312238542cbbaac58747e10a8a72c7ebee4c6a8",
        ),
        (
            r#"rabbitmqadmin -- -- delete queue name=q"#,
            "4cf6038b7bb315f51f10235417a245ea364770d99e3c03cdf7b53386f5898888",
        ),
        (
            r#"redis-cli -- -- DEL k"#,
            "fbaf1c3cc5f86a15e316964581fd80d4d00602e8069f425d3c1d82c89810a679",
        ),
        (
            r#"git reset -- --hard"#,
            "b8e3c87a278dbfc543e328deadef502206abe1dcbadc8d43d6e99c2950f154cf",
        ),
        (
            r#"git - rm x"#,
            // The leading dash leaves the invocation uncertain, but rm still names x.
            "e84dbe08858c44042b93caab9e6a787f26ba3c443d13b026d075ab7c27b4c786",
        ),
        (
            r#"psql -c --"$F" "DELETE FROM x""#,
            "f019ae91ac7d9d4b0acf83f8e48c9639ec0b5297bbe572d1025c068c28931e9e",
        ),
        (
            r#"psql --command="$C" -c "DELETE FROM x""#,
            "f8e7b3a72768845571e946eb8ddc8cfa40833516b8a208b6043e20aeb68fae61",
        ),
        (
            r#"mysql -e --"$F" "DELETE FROM x""#,
            "049878457c761abd2aef977e02569b32c5ef6092bcfedaee0bc5421486ba56d3",
        ),
        (
            r#"wipefs -za /dev/x"#,
            "bb4ed3fe261503007ed9d24c9020524c453759f17ad1ffd27e737c2368a0f777",
        ),
        (
            r#"gzip -zk x"#,
            "e65f2c45d2d51b35649a0dd061acbda720e67914f7c0982a93d4b9088cc05518",
        ),
        (
            r#"wipefs --all=x /dev/x"#,
            "f40d58c05a3683847dd82b53ba679d56e28b7474b28064b05cccec874dabc2d7",
        ),
        (
            r#"gzip --stdout=x x"#,
            "4fb2d4979675b6894d780a43c39269fb5742bee9ea6825fa8f02bfc6ffc7e5e6",
        ),
        (
            r#"git push -of origin main"#,
            "473dbbc5fef02a4a9c1e1068dc8842bc677d5bbf1ccb462dccc0baa5f785a648",
        ),
        (
            r#"rsync a host:/b -- --rsync-path="rm /x""#,
            "c89b79e714e294254b4ff338d5f5efdcaaebd8406c3745029183f277fed55ac0",
        ),
    ];
    let engine = Engine::new();
    for (source, expected) in cases {
        let subject = Subject::Shell {
            source: source.into(),
            cwd: Some("/work".into()),
            context: Default::default(),
        };
        let mut plan = engine.analyze(&subject).unwrap();
        validate_plan(&plan).unwrap();
        plan.analysis.model_set = "argument-parser-baseline".into();
        assert_eq!(
            blake3::hash(canonical_json(&plan).as_bytes())
                .to_hex()
                .as_str(),
            expected,
            "argument scanning changed the plan for {source}",
        );
    }
}
