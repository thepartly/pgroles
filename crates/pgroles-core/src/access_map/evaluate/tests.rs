//! The rules one at a time. `access_map_live` in `pgroles-inspect` compares all
//! of them at once with PostgreSQL.

use serde_json::json;

use super::*;
use crate::access_map::{GroupKind, MapRole, MapSchema, ObjectGroup, from_review};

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
    assert_eq!(masks, [0, bits::EXECUTE, as_owner, bits::IN_TRIGGERS]);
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
            {"source": "role:reader", "target": "grant:foreign_table:shop:rates", "kind": "grant", "label": "SELECT"},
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
