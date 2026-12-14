//! Known-answer tests: normalization, dedupe, the matrix truth table,
//! parser malformed inputs, and the graph bridge.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic
)] // test code: panics are the signal

use sec_graph::EdgeKind;
use sec_inventory::{
    AuthKind, EntryPoint, Inventory, Method, ParseError, PentheraFinding, PentheraReport, Severity,
    SourceKind, UnauthenticatedMatrix, exposure_graph, normalize_route,
};

fn entry(route: &str, methods: &[Method], auth: AuthKind) -> EntryPoint {
    EntryPoint::new("entry", route, methods, auth, SourceKind::Static)
}

#[test]
fn normalization_rules() {
    let cases = [
        ("/", "/"),
        ("", "/"),
        ("//", "/"),
        ("/Users/Alice/", "/users/alice"),
        ("/api/items?page=2", "/api/items"),
        ("/api/items#frag", "/api/items"),
        ("https://API.Example.com/Admin/Users/?q=1", "/admin/users"),
        ("https://example.com", "/"),
        ("/users/:id", "/users/{param}"),
        ("/users/{userId}", "/users/{param}"),
        ("/users/<id>", "/users/{param}"),
        ("/users/123", "/users/{param}"),
        (
            "/users/550e8400-e29b-41d4-a716-446655440000",
            "/users/{param}",
        ),
        ("/a//b/", "/a/b"),
        ("/v1/123abc", "/v1/123abc"),
    ];
    for (input, expected) in cases {
        assert_eq!(normalize_route(input), expected, "input: {input}");
        assert_eq!(
            normalize_route(&normalize_route(input)),
            expected,
            "not idempotent: {input}"
        );
    }
}

#[test]
fn inventory_dedupes_route_and_method() {
    let mut inventory = Inventory::new();
    inventory.add(entry("/admin/", &[Method::Get], AuthKind::None));
    inventory.add(entry("/ADMIN", &[Method::Get], AuthKind::None));
    assert_eq!(inventory.len(), 1);
    assert_eq!(inventory.method_count(), 1);
    inventory.add(entry("/admin", &[Method::Post], AuthKind::None));
    assert_eq!(inventory.len(), 1);
    assert_eq!(inventory.method_count(), 2);
    let only = inventory.entries().first().expect("one entry");
    assert_eq!(only.methods(), &[Method::Get, Method::Post]);
    assert_eq!(only.route(), "/admin");
}

#[test]
fn inventory_merge_is_union() {
    let mut a = Inventory::new();
    a.add(entry("/admin", &[Method::Get], AuthKind::Required));
    a.add(entry("/api", &[Method::Get], AuthKind::None));
    let mut b = Inventory::new();
    b.add(entry("/admin", &[Method::Post], AuthKind::None));
    let mut merged = a.clone();
    merged.merge(b.clone());
    let mut reversed = b;
    reversed.merge(a);
    assert_eq!(merged, reversed);
    assert_eq!(merged.len(), 2);
    assert_eq!(merged.method_count(), 3);
    let admin = merged
        .entries()
        .iter()
        .find(|candidate| candidate.route() == "/admin")
        .expect("admin route");
    assert_eq!(admin.auth(), AuthKind::None, "conservative auth merge");
}

#[test]
fn merge_precedence_is_deterministic() {
    let mut a = Inventory::new();
    a.add(EntryPoint::new(
        "zeta",
        "/x",
        &[Method::Get],
        AuthKind::Required,
        SourceKind::Static,
    ));
    let mut b = Inventory::new();
    b.add(EntryPoint::new(
        "alpha",
        "/x",
        &[Method::Get],
        AuthKind::Optional,
        SourceKind::Manual,
    ));
    a.merge(b);
    let only = a.entries().first().expect("one entry");
    assert_eq!(only.auth(), AuthKind::Optional);
    assert_eq!(only.source(), SourceKind::Manual);
    assert_eq!(only.name(), "alpha");
}

#[test]
fn empty_methods_mean_any() {
    let only = EntryPoint::new("any", "/x", &[], AuthKind::Unknown, SourceKind::Static);
    assert_eq!(only.methods(), &[Method::Any]);
}

#[test]
fn matrix_truth_table() {
    let mut inventory = Inventory::new();
    inventory.add(entry("/required", &[Method::Get], AuthKind::Required));
    inventory.add(entry("/none", &[Method::Get, Method::Post], AuthKind::None));
    inventory.add(entry("/optional", &[Method::Get], AuthKind::Optional));
    inventory.add(entry("/unknown", &[Method::Get], AuthKind::Unknown));
    inventory.add(entry("/internal", &[Method::Get], AuthKind::None));
    let matrix =
        UnauthenticatedMatrix::cross(&inventory, |candidate| candidate.route() != "/internal");
    let flagged: Vec<&str> = matrix
        .rows()
        .iter()
        .filter(|row| row.flagged())
        .map(|row| row.entry().route())
        .collect();
    assert_eq!(flagged, vec!["/none"]);
    assert_eq!(matrix.len(), 5);
    assert_eq!(matrix.internet_facing(), 4);
    assert_eq!(matrix.flagged_entries(), 1);
    assert_eq!(matrix.findings(), 2);
    assert_eq!(matrix.methods_examined(), 6);
    assert_eq!(matrix.finding_fraction(), Some(2.0 / 6.0));

    let row = matrix
        .rows()
        .iter()
        .find(|row| row.entry().route() == "/none")
        .expect("none row");
    assert_eq!(row.findings()[0].method(), &Method::Get);
    assert_eq!(row.findings()[0].severity(), Severity::High);
    assert_eq!(row.findings()[1].method(), &Method::Post);
    assert_eq!(row.findings()[1].severity(), Severity::Critical);

    let required = matrix
        .rows()
        .iter()
        .find(|row| row.entry().route() == "/required")
        .expect("required row");
    assert_eq!(required.findings().len(), 0);
}

#[test]
fn parser_accepts_minimal_and_documented_shapes() {
    let minimal = PentheraReport::parse(r#"{"findings":[{"url":"/admin","severity":"high"}]}"#)
        .expect("minimal report");
    assert_eq!(minimal.len(), 1);
    let finding = minimal.findings().first().expect("one finding");
    assert_eq!(finding.method(), &Method::Any);
    assert_eq!(finding.auth_state(), AuthKind::Unknown);
    assert_eq!(finding.severity(), Severity::High);
    assert_eq!(finding.evidence(), "");

    let documented = PentheraReport::parse(
        r#"{
            "timestamp": "2026-12-14T00:00:00Z",
            "findings": [{
                "severity": "medium",
                "title": "missing header",
                "description": "CSP absent",
                "url": "https://api.example.com/Admin/42/",
                "category": "headers",
                "source": "passive",
                "wstg": ["WSTG-CONF-07"]
            }]
        }"#,
    )
    .expect("documented report");
    let finding = documented.findings().first().expect("one finding");
    assert_eq!(finding.severity(), Severity::Medium);
    assert_eq!(finding.evidence(), "missing header: CSP absent");
    assert_eq!(finding.auth_state(), AuthKind::Unknown);
    let points = documented.entry_points();
    assert_eq!(points[0].route(), "/admin/{param}");
    assert_eq!(points[0].source(), SourceKind::Penthera);

    let extended = PentheraReport::parse(
        r#"{"findings":[{
            "url": "/login",
            "method": "post",
            "auth_state": "none",
            "severity": "critical",
            "evidence": "200 without session"
        }]}"#,
    )
    .expect("extended report");
    let finding = extended.findings().first().expect("one finding");
    assert_eq!(finding.method(), &Method::Post);
    assert_eq!(finding.auth_state(), AuthKind::None);
    assert_eq!(finding.severity(), Severity::Critical);
    assert_eq!(finding.evidence(), "200 without session");
}

#[test]
fn parser_maps_tokens() {
    let report = PentheraReport::parse(
        r#"{"findings":[
            {"url":"/a","method":"propfind"},
            {"url":"/b","auth_state":"required"},
            {"url":"/c","auth_state":"optional"},
            {"url":"/d","auth_state":"weird"},
            {"url":"/e","severity":"INFO"}
        ]}"#,
    )
    .expect("tokens");
    let methods: Vec<&Method> = report
        .findings()
        .iter()
        .map(PentheraFinding::method)
        .collect();
    assert_eq!(methods[0], &Method::Other("PROPFIND".to_string()));
    let auths: Vec<AuthKind> = report
        .findings()
        .iter()
        .map(PentheraFinding::auth_state)
        .collect();
    assert_eq!(auths[1], AuthKind::Required);
    assert_eq!(auths[2], AuthKind::Optional);
    assert_eq!(auths[3], AuthKind::Unknown);
    assert_eq!(report.findings()[4].severity(), Severity::Info);
}

#[test]
fn parser_rejects_malformed_reports() {
    let cases: [(&str, ParseError); 10] = [
        ("{", ParseError::Json(String::new())),
        ("[]", ParseError::NotAnObject),
        ("{}", ParseError::MissingFindings),
        (r#"{"findings":{}}"#, ParseError::FindingsNotArray),
        (
            r#"{"findings":[1]}"#,
            ParseError::FindingNotObject { index: 0 },
        ),
        (r#"{"findings":[{}]}"#, ParseError::MissingUrl { index: 0 }),
        (
            r#"{"findings":[{"url":""}]}"#,
            ParseError::MissingUrl { index: 0 },
        ),
        (
            r#"{"findings":[{"url":"/x","method":1}]}"#,
            ParseError::InvalidMethod { index: 0 },
        ),
        (
            r#"{"findings":[{"url":"/x","severity":"bogus"}]}"#,
            ParseError::InvalidSeverity { index: 0 },
        ),
        (
            r#"{"findings":[{"url":"/x","severity":1}]}"#,
            ParseError::InvalidSeverity { index: 0 },
        ),
    ];
    for (json, expected) in cases {
        match PentheraReport::parse(json) {
            Err(ParseError::Json(_)) => assert!(matches!(expected, ParseError::Json(_))),
            Err(error) => assert_eq!(error, expected, "input: {json}"),
            Ok(_) => panic!("accepted malformed report: {json}"),
        }
    }
}

#[test]
fn inventory_ingests_reports() {
    let report = PentheraReport::parse(
        r#"{"findings":[
            {"url":"/admin","method":"get","auth_state":"none","severity":"high"},
            {"url":"/admin/","method":"post","auth_state":"required","severity":"medium"}
        ]}"#,
    )
    .expect("report");
    let mut inventory = Inventory::new();
    inventory.ingest(&report);
    assert_eq!(inventory.len(), 1);
    assert_eq!(inventory.method_count(), 2);
    let only = inventory.entries().first().expect("one entry");
    assert_eq!(only.auth(), AuthKind::None, "conservative auth merge");
}

#[test]
fn bridge_exposes_entries_to_surfaces() {
    let mut inventory = Inventory::new();
    inventory.add(entry("/admin/users", &[Method::Get], AuthKind::None));
    inventory.add(entry(
        "/admin/roles/42",
        &[Method::Post],
        AuthKind::Required,
    ));
    inventory.add(entry("/api/health", &[Method::Get], AuthKind::None));
    let bridged = exposure_graph(&inventory).expect("non-empty inventory");
    let graph = bridged.graph();
    assert_eq!(graph.node_count(), 5);

    let admin = bridged.service_node("admin").expect("admin surface");
    let api = bridged.service_node("api").expect("api surface");
    let radius = bridged.blast_radius(admin);
    assert_eq!(radius.total(), graph.node_count());
    assert!(radius.contains(bridged.entry_node("/admin/users").expect("admin users")));
    assert!(radius.contains(bridged.entry_node("/ADMIN/roles/42/").expect("admin roles")));
    assert!(!radius.contains(bridged.entry_node("/api/health").expect("api health")));
    assert!(
        !bridged
            .blast_radius(api)
            .contains(bridged.entry_node("/admin/users").expect("admin users"))
    );

    let users = bridged.entry_node("/admin/users").expect("admin users");
    let kinds: Vec<EdgeKind> = graph.out_edges(users).map(|edge| edge.kind).collect();
    assert_eq!(kinds, vec![EdgeKind::Exposure]);

    let matrix = UnauthenticatedMatrix::cross(&inventory, |candidate| {
        candidate.route().starts_with("/admin")
    });
    assert_eq!(matrix.findings(), 1);
    assert_eq!(matrix.flagged_entries(), 1);
}
