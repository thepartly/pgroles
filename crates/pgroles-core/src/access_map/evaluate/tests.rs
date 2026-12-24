//! The rules one at a time. `access_map_live` in `pgroles-inspect` compares all
//! of them at once with PostgreSQL.

use serde_json::json;

use super::*;
use crate::access_map::{
    GroupKind, MapRole, MapSchema, NewTables, ObjectGroup, RecordedState, from_review,
};

fn role(name: &str, login: bool) -> MapRole {
    MapRole {
        name: name.to_string(),
        login,
        superuser: false,
        inherit: true,
        createrole: false,
        connect: true,
    }
}

fn member(member: &str, role: &str, inherit: bool, set: bool, admin: bool) -> MapMembership {
    MapMembership {
        member: member.to_string(),
        role: role.to_string(),
        inherit,
        set,
        admin,
    }
}

/// `ana` logs in. `reader` may read the one table of `shop`, which `owner` owns.
fn map(memberships: Vec<MapMembership>) -> AccessMap {
    let of = |names: &[&str]| names.iter().map(|name| Some(name.to_string())).collect();
    AccessMap {
        owner: Some("owner".to_string()),
        server_version: 17,
        roles: vec![
            role("ana", true),
            role("owner", false),
            role("reader", false),
            role("visitor", false),
        ],
        memberships,
        schemas: vec![MapSchema {
            name: "shop".to_string(),
            owner: Some("owner".to_string()),
            usage: of(&["owner", "visitor"]),
            create: of(&["owner"]),
            grantable_usage: BTreeSet::new(),
            grantable_create: BTreeSet::new(),
            groups: vec![ObjectGroup {
                kind: GroupKind::Tables,
                names: vec!["orders".to_string()],
                owner: Some("owner".to_string()),
                grants: vec![MapGrant {
                    role: Some("reader".to_string()),
                    privileges: ["SELECT".to_string()].into(),
                    grantable: BTreeSet::new(),
                    columns: false,
                }],
                row_security: false,
                as_owner: false,
            }],
            future: Vec::new(),
        }],
        servers: Vec::new(),
        vague: false,
        recorded: None,
    }
}

fn cell(map: AccessMap) -> Cell {
    let view = Access::new(map).view();
    let reach = view.logins[0].reach.get(&0);
    reach.map(|reach| reach.places[0]).unwrap_or_default()
}

#[test]
fn a_privilege_needs_usage_on_the_schema() {
    let reads = member("ana", "reader", true, true, false);
    let visits = member("ana", "visitor", true, true, false);
    let access = Access::new(map(vec![reads.clone()]));
    assert_eq!(cell(map(vec![reads.clone()])).now, 0);
    let why = access.explain(0, 0, None, Lens::Access).expect("a report");
    assert!(why.blocked && why.reasons.is_empty());
    assert_eq!(cell(map(vec![reads, visits])).now, bits::SELECT);
}

#[test]
fn usage_and_the_privilege_have_to_come_from_one_role() {
    // Switching to `reader` leaves the USAGE of `visitor` behind.
    let reads = member("ana", "reader", false, true, false);
    let visits = member("ana", "visitor", true, true, false);
    assert_eq!(cell(map(vec![reads.clone(), visits])).set, 0);
    let reader_visits = member("reader", "visitor", true, true, false);
    let map = map(vec![reads, reader_visits]);
    let found = cell(map.clone());
    assert_eq!((found.now, found.set), (0, bits::SELECT));
    let why = Access::new(map).explain(0, 0, None, Lens::Access);
    let [reason] = &why.expect("a report").reasons[..] else {
        panic!("one reason");
    };
    assert_eq!(reason.route.path, ["ana", "reader"]);
    assert_eq!(reason.route.set.as_deref(), Some("reader"));
}

#[test]
fn admin_alone_gives_no_access_but_could() {
    let hands_out = member("ana", "owner", false, false, true);
    let found = cell(map(vec![hands_out.clone()]));
    assert_eq!(
        (found.now, found.set, found.could),
        (0, 0, bits::ANY_TABLE_USE)
    );
    assert_eq!(found.control, bits::HANDS_OUT);
    let report = Access::new(map(vec![hands_out])).report(0, Lens::Control);
    let hands = report.expect("a report").hands;
    assert_eq!(hands.len(), 1);
    assert_eq!((hands[0].role.as_str(), hands[0].others), ("owner", false));
}

#[test]
fn createrole_hands_out_roles_only_before_postgresql_16() {
    let mut map = map(Vec::new());
    map.roles[0].createrole = true;
    let hands = |map: AccessMap| {
        let report = Access::new(map).report(0, Lens::Control);
        report.expect("a report").hands.len()
    };
    assert_eq!(hands(map.clone()), 0);
    map.server_version = 15;
    // Also the predefined roles that the rules name.
    assert_eq!(hands(map), 6);
}

/// Adds a group that everyone may use, and the owner may let others use.
fn add_public(groups: &mut Vec<ObjectGroup>, kind: GroupKind, privilege: &str, as_owner: bool) {
    let held = BTreeSet::from([privilege.to_string()]);
    let grant = |role: Option<&str>, grantable| MapGrant {
        role: role.map(str::to_string),
        privileges: held.clone(),
        grantable,
        columns: false,
    };
    groups.push(ObjectGroup {
        kind,
        names: vec!["thing".to_string()],
        owner: Some("owner".to_string()),
        grants: vec![
            grant(None, BTreeSet::new()),
            grant(Some("owner"), held.clone()),
        ],
        row_security: false,
        as_owner,
    });
}

#[test]
fn functions_need_usage_on_the_schema_and_are_shown_apart_from_tables() {
    let functions = |memberships| {
        let mut map = map(memberships);
        let groups = &mut map.schemas[0].groups;
        add_public(groups, GroupKind::Functions, "EXECUTE", false);
        add_public(groups, GroupKind::Functions, "EXECUTE", true);
        add_public(groups, GroupKind::TriggerFunctions, "EXECUTE", true);
        add_public(groups, GroupKind::EventTriggerFunctions, "EXECUTE", true);
        Access::new(map)
    };
    let outside = functions(Vec::new());
    assert!(outside.view().logins[0].reach.is_empty());
    let why = outside.explain(0, 0, None, Lens::Functions);
    assert!(!why.expect("a report").blocked);

    let inside = functions(vec![member("ana", "visitor", true, true, false)]);
    let masks: Vec<u16> = inside.view().logins[0].reach[&0]
        .places
        .iter()
        .map(|cell| cell.now)
        .collect();
    let as_owner = bits::EXECUTE | bits::AS_OWNER;
    assert_eq!(masks, [0, bits::EXECUTE, as_owner, bits::IN_TRIGGERS, 0]);
    let of = |lens| {
        let why = inside.explain(0, 0, None, lens).expect("a report");
        why.reasons
            .iter()
            .flat_map(|why| why.places.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(of(Lens::Functions), [1, 2, 3]);
    assert!(of(Lens::Access).is_empty());
}

#[test]
fn reading_all_data_calls_no_functions() {
    let mut map = map(vec![member("ana", "pg_read_all_data", true, true, false)]);
    let groups = &mut map.schemas[0].groups;
    add_public(groups, GroupKind::Functions, "EXECUTE", false);
    groups[1].grants.remove(0);
    let view = Access::new(map).view();
    let places = &view.logins[0].reach[&0].places;
    assert_eq!((places[0].now, places[1].now), (bits::SELECT, 0));
}

#[test]
fn a_foreign_server_needs_no_schema() {
    let mut map = map(vec![member("ana", "owner", false, false, true)]);
    add_public(&mut map.servers, GroupKind::ForeignServers, "USAGE", false);
    map.servers[0].grants.remove(0);
    let access = Access::new(map);
    let view = access.view();
    assert_eq!(view.schemas[1].name, None);
    let found = view.logins[0].reach[&1].places[0];
    assert_eq!((found.now, found.could), (0, bits::USAGE));
    assert_eq!(found.control, bits::HANDS_OUT);
    let why = access.explain(0, 1, Some(0), Lens::Functions);
    assert_eq!(why.expect("a report").control.hands.len(), 1);
}

#[test]
fn nothing_outside_the_map_is_explained() {
    let access = Access::new(map(Vec::new()));
    assert!(access.explain(1, 0, None, Lens::Access).is_none());
    assert!(access.explain(0, 1, None, Lens::Access).is_none());
    assert!(access.explain(0, 0, Some(1), Lens::Access).is_none());
    assert!(access.report(1, Lens::Access).is_none());
}

#[test]
fn a_review_file_says_which_role_holds_what() {
    let file = json!({"recorded": {"visual": {
        "nodes": [
            {"id": "role:reader", "label": "reader", "kind": "role", "login": false},
            {"id": "external:ana", "label": "ana", "kind": "external_principal"},
        ],
        "edges": [
            {"source": "external:ana", "target": "role:reader", "kind": "membership", "label": "member, ADMIN"},
            {"source": "role:reader", "target": "grant:table:shop:*", "kind": "grant", "label": "SELECT, INSERT"},
            {"source": "role:reader", "target": "grant:foreign_table:shop:*", "kind": "grant", "label": "SELECT"},
            {"source": "role:reader", "target": "grant:function:shop:*", "kind": "grant", "label": "EXECUTE"},
        ],
    }}});
    let map = from_review(file).expect("a review");
    assert!(map.vague && map.memberships[0].admin && map.memberships[0].inherit);
    assert_eq!(map.schemas.len(), 1);
    let kinds: Vec<_> = map.schemas[0]
        .groups
        .iter()
        .map(|group| group.kind)
        .collect();
    assert_eq!(kinds, [GroupKind::Tables, GroupKind::ForeignTables]);
    assert_eq!(cell(map).now, bits::SELECT | bits::INSERT);
    assert!(from_review(json!({"nodes": 1})).is_err());
}

#[test]
fn unusual_names_survive_a_review_file() {
    let manifest = "\
roles: [{name: Public, login: true}, {name: regular, login: true}]
grants:
  - {role: Public, privileges: [SELECT], object: {type: table, schema: vault, name: audit}}
  - {role: regular, privileges: [SELECT], object: {type: table, schema: 'line:blue', name: t}}
  - {role: regular, privileges: [INSERT], object: {type: table, schema: line, name: t}}
  - {role: PUBLIC, privileges: [SELECT], object: {type: view, schema: open, name: v}}
";
    let manifest = crate::manifest::parse_manifest(manifest).expect("a manifest");
    let expanded = crate::manifest::expand_manifest(&manifest).expect("a policy");
    let graph = crate::model::RoleGraph::from_expanded(&expanded, None).expect("a graph");
    let file = crate::visual::build_visual_graph(&graph, crate::visual::VisualSource::Desired);
    let map = from_review(serde_json::to_value(file).expect("JSON")).expect("a review");
    let mut found = Vec::new();
    for schema in &map.schemas {
        for grant in schema.groups.iter().flat_map(|group| &group.grants) {
            let privileges: Vec<&str> = grant.privileges.iter().map(String::as_str).collect();
            let to = grant.role.as_deref();
            found.push((schema.name.as_str(), to, privileges.join(" ")));
        }
    }
    found.sort();
    let expected = [
        ("line", Some("regular"), "INSERT"),
        ("line:blue", Some("regular"), "SELECT"),
        ("open", None, "SELECT"),
        ("vault", Some("Public"), "SELECT"),
    ];
    assert_eq!(
        found,
        expected.map(|(s, to, what)| (s, to, what.to_string()))
    );
    let names: Vec<_> = Access::new(map).view().logins;
    let names: Vec<_> = names.iter().map(|login| login.name.as_str()).collect();
    assert_eq!(names, ["Public", "regular"]);
}

fn control(map: AccessMap) -> Control {
    let why = Access::new(map).explain(0, 0, None, Lens::Control);
    why.expect("a report").control
}

#[test]
fn a_grant_option_only_counts_where_it_is_held() {
    let mut map = map(vec![member("ana", "visitor", true, true, false)]);
    let group = map.schemas[0].groups[0].clone();
    let with = |name: &str, role: &str, privilege: &str, columns| ObjectGroup {
        names: vec![name.to_string()],
        grants: vec![MapGrant {
            role: Some(role.to_string()),
            privileges: [privilege.to_string()].into(),
            grantable: [privilege.to_string()].into(),
            columns,
        }],
        ..group.clone()
    };
    map.schemas[0].groups = vec![
        with("t1", "ana", "SELECT", false),
        with("t2", "ana", "UPDATE", false),
        with("t3", "ana", "SELECT", true),
        with("t4", "ana", "SELECT", false),
    ];
    let grants = control(map).grants.into_iter();
    let found: Vec<_> = grants
        .map(|grant| (grant.mask, grant.columns, grant.places))
        .collect();
    assert_eq!(
        found,
        [
            (bits::SELECT, false, vec![0, 3]),
            (bits::UPDATE, false, vec![1]),
            (bits::SELECT, true, vec![2]),
        ]
    );
}

#[test]
fn a_second_way_to_a_grant_option_adds_what_the_first_lacks() {
    let mut map = map(vec![
        member("ana", "visitor", true, true, false),
        member("ana", "reader", true, true, false),
    ]);
    let grant = |role: &str, privilege: &str| MapGrant {
        role: Some(role.to_string()),
        privileges: [privilege.to_string()].into(),
        grantable: [privilege.to_string()].into(),
        columns: false,
    };
    map.schemas[0].groups[0].grants = vec![grant("ana", "SELECT"), grant("reader", "UPDATE")];
    let masks: Vec<u16> = control(map).grants.iter().map(|grant| grant.mask).collect();
    assert_eq!(masks, [bits::SELECT, bits::UPDATE]);
}

#[test]
fn grant_options_on_functions_and_servers_keep_to_their_object() {
    let with = |kind: GroupKind, name: &str, privilege: &str, grantable: bool| {
        let privileges = std::collections::BTreeSet::from([privilege.to_string()]);
        ObjectGroup {
            kind,
            names: vec![name.to_string()],
            owner: Some("owner".to_string()),
            row_security: false,
            as_owner: false,
            grants: vec![MapGrant {
                role: Some("ana".to_string()),
                grantable: if grantable {
                    privileges.clone()
                } else {
                    Default::default()
                },
                privileges,
                columns: false,
            }],
        }
    };
    let mut map = map(vec![member("ana", "visitor", true, true, false)]);
    map.schemas[0].groups = vec![
        with(GroupKind::Tables, "t", "SELECT", true),
        with(GroupKind::Functions, "f()", "EXECUTE", false),
        with(GroupKind::Functions, "g()", "EXECUTE", true),
    ];
    map.servers = vec![
        with(GroupKind::ForeignServers, "one", "USAGE", true),
        with(GroupKind::ForeignServers, "two", "USAGE", false),
    ];
    let access = Access::new(map);
    let grants = |schema| {
        let why = access.explain(0, schema, None, Lens::Control);
        let grants = why.expect("a report").control.grants.into_iter();
        grants
            .map(|grant| (grant.mask, grant.places))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        grants(0),
        [(bits::SELECT, vec![0]), (bits::EXECUTE, vec![2])]
    );
    assert_eq!(grants(1), [(bits::USAGE, vec![0])]);
}

#[test]
fn whoever_is_given_a_role_may_bring_the_rest() {
    let needs = |map: AccessMap| {
        let hands = control(map).hands;
        hands.first().map(|hand| (hand.role.clone(), hand.needs))
    };
    // `reader` has no USAGE, but `visitor` does and can be made a member.
    let hands_out_reader = map(vec![member("ana", "reader", false, false, true)]);
    assert_eq!(
        cell(hands_out_reader.clone()).control,
        bits::HANDS_OUT,
        "the square has to say so too"
    );
    assert_eq!(
        needs(hands_out_reader.clone()),
        Some(("reader".to_string(), Some(Needs::Usage)))
    );
    // Without anyone to bring it, the role gives nothing.
    let mut nobody = hands_out_reader;
    nobody.schemas[0].usage.clear();
    assert_eq!(needs(nobody), None);

    // The other way around, `visitor` gives `reader` the USAGE it lacks.
    let hands_out_visitor = map(vec![member("ana", "visitor", false, false, true)]);
    assert_eq!(
        needs(hands_out_visitor),
        Some(("visitor".to_string(), Some(Needs::Privileges)))
    );
    let hands_out_owner = map(vec![member("ana", "owner", false, false, true)]);
    assert_eq!(
        needs(hands_out_owner),
        Some(("owner".to_string(), Some(Needs::Nothing)))
    );
}

#[test]
fn a_grant_option_on_the_schema_hands_out_access() {
    let visits = |set: bool| member("ana", "visitor", !set, set, false);
    for (is_create, set) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut map = map(vec![visits(set)]);
        let schema = &mut map.schemas[0];
        let options = if is_create {
            &mut schema.grantable_create
        } else {
            &mut schema.grantable_usage
        };
        options.insert("visitor".to_string());
        let found = cell(map.clone());
        let expected = if set {
            (0, bits::HANDS_OUT)
        } else {
            (bits::HANDS_OUT, 0)
        };
        assert_eq!((found.control, found.control_set), expected);
        let found = control(map);
        let route = Route {
            path: vec!["ana".to_string(), "visitor".to_string()],
            set: set.then(|| "visitor".to_string()),
        };
        let expected = if is_create {
            (None, Some(route))
        } else {
            (Some(route), None)
        };
        assert_eq!((found.grants_usage, found.grants_create), expected);
    }
}

#[test]
fn a_login_can_open_the_schema_to_itself() {
    // Without USAGE as itself, it can still give itself that as `visitor`.
    let reads = member("ana", "reader", true, false, false);
    let visits = member("ana", "visitor", false, true, false);
    let mut map = map(vec![reads, visits]);
    assert_eq!(cell(map.clone()).could, 0);
    map.schemas[0].grantable_usage.insert("visitor".to_string());
    let found = cell(map);
    assert_eq!((found.now, found.set, found.could), (0, 0, bits::SELECT));
}

#[test]
fn a_role_that_only_creates_tables_counts() {
    let mut map = map(vec![member("ana", "maker", false, false, true)]);
    map.roles.push(role("maker", false));
    assert_eq!(cell(map.clone()).control, 0);
    map.schemas[0].create.insert(Some("maker".to_string()));
    assert_eq!(cell(map.clone()).control, bits::HANDS_OUT);
    let [hand] = &control(map).hands[..] else {
        panic!("one role");
    };
    assert_eq!((hand.role.as_str(), hand.creates), ("maker", true));
    assert_eq!(hand.needs, None);
}

#[test]
fn creators_without_default_privileges_are_named() {
    let mut map = map(vec![member("ana", "visitor", true, true, false)]);
    map.schemas[0].create.insert(Some("visitor".to_string()));
    map.schemas[0].future = vec![NewTables {
        creator: "owner".to_string(),
        grants: Vec::new(),
    }];
    let others = |map| Access::new(map).view().schemas.remove(0).other_creators;
    assert_eq!(others(map.clone()).names, ["ana", "visitor"]);
    map.schemas[0].create.insert(None);
    assert_eq!(others(map).count, 3);
}

#[test]
fn a_review_file_says_which_access_it_is_about() {
    let state = |mut file: serde_json::Value, source: &str| {
        let graph = json!({"meta": {"source": source}, "nodes": [], "edges": []});
        if file.is_null() {
            file = graph;
        } else {
            file["recorded"] = json!({"visual": graph});
        }
        from_review(file)
            .expect("a graph")
            .recorded
            .expect("a source")
    };
    let review = json!({
        "provenance": {"target_label": "orders", "captured_at": "2026-12-16T02:06:23Z"},
        "context": {"mode": "additive"},
    });
    let after = state(review.clone(), "desired");
    assert_eq!(after.state, RecordedState::AfterPlan);
    assert_eq!(after.target.as_deref(), Some("orders"));
    assert_eq!(after.mode.as_deref(), Some("additive"));
    assert_eq!(state(review, "current").state, RecordedState::Current);
    // What `pgroles graph` writes.
    assert_eq!(state(json!(null), "desired").state, RecordedState::Declared);
    assert_eq!(state(json!(null), "current").state, RecordedState::Current);
    assert_eq!(state(json!(null), "else").state, RecordedState::Unknown);
}
