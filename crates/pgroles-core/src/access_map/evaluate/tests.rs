//! The rules one at a time. `access_map_live` in `pgroles-inspect` compares all
//! of them at once with PostgreSQL.

use serde_json::json;

use super::*;
use crate::access_map::{MapRole, MapSchema, TableGroup, from_review};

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
            groups: vec![TableGroup {
                kind: "tables",
                names: vec!["orders".to_string()],
                owner: Some("owner".to_string()),
                grants: vec![MapGrant {
                    role: Some("reader".to_string()),
                    privileges: ["SELECT".to_string()].into(),
                    grantable: BTreeSet::new(),
                    columns: false,
                }],
                row_security: false,
            }],
            future: Vec::new(),
        }],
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
    assert_eq!((found.now, found.set, found.could), (0, 0, u8::MAX));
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
            {"source": "role:reader", "target": "grant:function:shop:*", "kind": "grant", "label": "EXECUTE"},
        ],
    }}});
    let map = from_review(file).expect("a review");
    assert!(map.vague && map.memberships[0].admin && map.memberships[0].inherit);
    assert_eq!(map.schemas.len(), 1);
    assert_eq!(cell(map).now, bits::SELECT | bits::INSERT);
    assert!(from_review(json!({"nodes": 1})).is_err());
}
