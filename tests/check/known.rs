//! What `check_with()` finds with what a message does not hold: the features that the two
//! functions announced.

use oxirush_pfcp::*;

/// The message `name` of `ies`.
fn message(name: &str, ies: tree::Value) -> Message<'static> {
    let header = match name.contains("Session") {
        true => tree!({"SEID": 1, "Sequence Number": 1}),
        false => tree!({"Sequence Number": 1}),
    };
    let written = tree!({"message": name.to_string(), "header": header, "ies": ies});
    Message::from_tree(&written).unwrap_or_else(|error| panic!("{error}"))
}

/// What `check_with()` finds in `message` on N4 with `known`: the path, the clause and the
/// kind of each deviation.
fn told(message: &Message, known: &Known<'_>) -> Vec<(String, &'static str, DeviationKind)> {
    let found = message.check_with(Interfaces::N4, known).into_iter();
    found
        .map(|found| (found.path, found.clause, found.kind))
        .collect()
}

/// "This IE may be present if the UP function supports the NORP feature" (Table
/// 7.5.2.4-1): a Number of Reports is told where the UP function is known not to have
/// announced NORP, and not where it announced it, or where what it announced is not known.
#[test]
fn an_ie_of_a_feature_that_was_not_announced() {
    let urr = tree!({
        "URR ID": 1, "Measurement Method": {"EVENT": true}, "Reporting Triggers": {"PERIO": true},
        "Measurement Period": 60, "Number of Reports": 2,
    });
    let request = message(
        "PFCP Session Modification Request",
        tree!({"Create URR": [urr]}),
    );
    assert_eq!(request.check(Interfaces::N4), []);
    let none = UpFunctionFeatures::default();
    let norp = UpFunctionFeatures {
        norp: true,
        ..Default::default()
    };
    let excluded = DeviationKind::Excluded { ie_type: 182 };
    assert_eq!(
        told(&request, &Known::default().with_up_features(&none)),
        [(
            "/pfcp/Create URR/0/Number of Reports".to_string(),
            "Table 7.5.2.4-1",
            excluded
        )]
    );
    assert_eq!(
        told(&request, &Known::default().with_up_features(&norp)),
        []
    );
    // The features of the CP function say nothing of those of the UP function
    let cp = CpFunctionFeatures::default();
    assert_eq!(told(&request, &Known::default().with_cp_features(&cp)), []);
}

/// "In the 5GC, several IEs with the same IE type may be present to represent multiple UE
/// IP addresses, if the UPF indicated support of the IP6PL feature" (Table 7.5.2.2-2): a
/// second UE IP address of a PDI is told without IP6PL, and one is not.
#[test]
fn several_ies_of_a_feature_that_was_not_announced() {
    let address = |last: u8| tree!({"V4": true, "IPv4 address": format!("10.0.0.{last}")});
    let pdr = |addresses: tree::Value| {
        tree!({"Create PDR": [{
            "PDR ID": 1, "Precedence": 1, "FAR ID": 1,
            "PDI": {"Source Interface": "Core", "UE IP address": addresses},
        }]})
    };
    let modification = "PFCP Session Modification Request";
    let two = message(modification, pdr(tree!([address(1), address(2)])));
    let one = message(modification, pdr(tree!([address(1)])));
    let none = UpFunctionFeatures::default();
    let ip6pl = UpFunctionFeatures {
        ip6pl: true,
        ..Default::default()
    };
    assert_eq!(two.check(Interfaces::N4), []);
    let repeated = DeviationKind::Repeated { ie_type: 93 };
    assert_eq!(
        told(&two, &Known::default().with_up_features(&none)),
        [(
            "/pfcp/Create PDR/0/PDI/UE IP address".to_string(),
            "Table 7.5.2.2-2",
            repeated
        )]
    );
    assert_eq!(told(&two, &Known::default().with_up_features(&ip6pl)), []);
    assert_eq!(told(&one, &Known::default().with_up_features(&none)), []);
}

/// "This IE may be present if the (MB-)SMF advertises the support of the SSET and/or MPAS
/// feature in the CP Function Features IE" (Tables 7.4.4.1-1 to 7.4.4.3-1): the features
/// of an association setup are those of the message, which check() reads, and either of
/// the two has the IE there. An association update has its own where it changes them, and
/// those that are known otherwise.
#[test]
fn the_cp_features_of_an_association_message() {
    let setup = |features: Option<tree::Value>| {
        let mut ies = tree!({
            "Node ID": "10.0.0.1", "Recovery Time Stamp": 1,
            "Alternative SMF IP Address": [{"V4": true, "IPv4 Address": "10.0.0.2"}],
        });
        if let Some(features) = features {
            ies["CP Function Features"] = features;
        }
        let request = message("PFCP Association Setup Request", ies);
        told(&request, &Known::default())
    };
    let excluded = |table| {
        let kind = DeviationKind::Excluded { ie_type: 178 };
        [("/pfcp/Alternative SMF IP Address".to_string(), table, kind)]
    };
    assert_eq!(setup(None), excluded("Table 7.4.4.1-1"));
    assert_eq!(
        setup(Some(tree!({"LOAD": true}))),
        excluded("Table 7.4.4.1-1")
    );
    assert_eq!(setup(Some(tree!({"SSET": true}))), []);
    assert_eq!(setup(Some(tree!({"LOAD": true, "SSET": true}))), []);

    let update = |features: Option<tree::Value>, known: &Known<'_>| {
        let mut ies = tree!({
            "Node ID": "10.0.0.1",
            "Alternative SMF IP Address": [{"V4": true, "IPv4 Address": "10.0.0.2"}],
        });
        if let Some(features) = features {
            ies["CP Function Features"] = features;
        }
        told(&message("PFCP Association Update Request", ies), known)
    };
    let none = CpFunctionFeatures::default();
    let mpas = CpFunctionFeatures {
        mpas: true,
        ..Default::default()
    };
    assert_eq!(update(None, &Known::default()), []);
    assert_eq!(
        update(None, &Known::default().with_cp_features(&none)),
        excluded("Table 7.4.4.3-1")
    );
    assert_eq!(update(None, &Known::default().with_cp_features(&mpas)), []);
    let load = Some(tree!({"LOAD": true}));
    assert_eq!(
        update(load, &Known::default().with_cp_features(&mpas)),
        excluded("Table 7.4.4.3-1")
    );
}

/// What `check_with()` reports with `known` that `check()` does not.
fn more(message: &Message, known: &Known<'_>) -> Vec<(String, &'static str, DeviationKind)> {
    let alone = message.check(Interfaces::N4);
    let found = message.check_with(Interfaces::N4, known).into_iter();
    let found = found.filter(|found| !alone.contains(found));
    found
        .map(|found| (found.path, found.clause, found.kind))
        .collect()
}

/// The message `name` with `header` and `ies`.
fn message_of(name: &str, header: tree::Value, ies: tree::Value) -> Message<'static> {
    let written = tree!({"message": name.to_string(), "header": header, "ies": ies});
    Message::from_tree(&written).unwrap_or_else(|error| panic!("{error}"))
}

const ESTABLISHMENT: &str = "PFCP Session Establishment Request";
const ESTABLISHED: &str = "PFCP Session Establishment Response";
const MODIFICATION: &str = "PFCP Session Modification Request";
const MODIFIED: &str = "PFCP Session Modification Response";

/// A Session Establishment Request with CP F-SEID 0x1001 and sequence number 7, and `more`
/// IEs.
fn establishment_with(more: tree::Value) -> Message<'static> {
    let mut ies = tree!({
        "Node ID": "10.0.0.1",
        "CP F-SEID": {"V4": true, "SEID": 0x1001, "IPv4 address": "10.0.0.1"},
    });
    for (name, value) in more.as_object().unwrap() {
        ies[name] = value.clone();
    }
    message_of(ESTABLISHMENT, tree!({"SEID": 0, "Sequence Number": 7}), ies)
}

/// A response `name` with `cause`, SEID 0x1001, sequence number 7, and `more` IEs.
fn response_with(name: &str, cause: &str, more: tree::Value) -> Message<'static> {
    let mut ies = tree!({"Cause": cause.to_string()});
    for (name, value) in more.as_object().unwrap() {
        ies[name] = value.clone();
    }
    message_of(name, tree!({"SEID": 0x1001, "Sequence Number": 7}), ies)
}

const ACCEPTED: &str = "Request accepted (success)";
const REJECTED: &str = "No resources available";

/// A response has the message type that follows the type of its request (Table 7.3-1) and
/// "A Request and its Response message shall have the same Sequence Number value" (§6.4).
/// A Version Not Supported Response answers any request.
#[test]
fn the_type_and_the_sequence_number_of_a_response() {
    let request = establishment_with(tree!({}));
    let known = Known::default().with_request(&request);
    let rule =
        |path: &str, clause, rule| vec![(path.to_string(), clause, DeviationKind::Rule(rule))];

    let response = response_with(ESTABLISHED, REJECTED, tree!({}));
    assert_eq!(more(&response, &known), []);
    let modified = response_with(MODIFIED, REJECTED, tree!({}));
    let not_the_response = "the message is not the response to this request";
    assert_eq!(
        more(&modified, &known),
        rule("/message", "7.3", not_the_response)
    );
    // A request is not the response to a request
    assert_eq!(
        more(&request, &known),
        rule("/message", "7.3", not_the_response)
    );

    let header = tree!({"SEID": 0x1001, "Sequence Number": 8});
    let late = message_of(ESTABLISHED, header, tree!({"Cause": REJECTED}));
    let sequence = "the Sequence Number is not the one of the request";
    assert_eq!(
        more(&late, &known),
        rule("/header/Sequence Number", "6.4", sequence)
    );

    let version = message_of(
        "PFCP Version Not Supported Response",
        tree!({"Sequence Number": 7}),
        tree!({}),
    );
    assert_eq!(more(&version, &known), []);
}

/// "The Session Endpoint Identifier is set by the sending entity ... to the SEID value
/// provided by the corresponding receiving entity" (§7.2.2.4.1): a Session Establishment
/// Response has the SEID of the CP F-SEID of its request. A response that rejects the
/// request may have a SEID of 0 instead (§7.2.2.4.2).
#[test]
fn the_seid_of_an_establishment_response() {
    let request = establishment_with(tree!({}));
    let known = Known::default().with_request(&request);
    let response = |seid: u64, cause: &str| {
        let header = tree!({"SEID": seid, "Sequence Number": 7});
        more(
            &message_of(ESTABLISHED, header, tree!({"Cause": cause.to_string()})),
            &known,
        )
    };
    let rule = DeviationKind::Rule("the SEID is not the one of the CP F-SEID of the request");
    let told = [("/header/SEID".to_string(), "7.2.2.4.1", rule)];
    assert_eq!(response(0x1001, ACCEPTED), []);
    assert_eq!(response(0x2002, ACCEPTED), told);
    assert_eq!(response(0, ACCEPTED), told);
    assert_eq!(response(0, REJECTED), []);
    assert_eq!(response(0x1001, REJECTED), []);
    assert_eq!(response(0x2002, REJECTED), told);
}

/// A Created PDR "shall be present if the cause is set to "success" and the UP function
/// was requested to allocate a local F-TEID or a UE IP address/prefix" (Table 7.5.3.1-1),
/// and holds what was allocated (Table 7.5.3.2-1): one for each PDR that asks.
#[test]
fn a_created_pdr_for_each_pdr_that_asks_for_an_allocation() {
    let pdr = |id: u16, pdi: tree::Value| {
        let mut pdr = tree!({"PDR ID": id, "Precedence": 1, "FAR ID": 1, "PDI": {"Source Interface": "Access"}});
        for (name, value) in pdi.as_object().unwrap() {
            pdr["PDI"][name] = value.clone();
        }
        pdr
    };
    let choose = tree!({"Local F-TEID": {"CH": true, "V4": true}});
    let address = tree!({"UE IP address": [{"CHV4": true, "V4": true}]});
    let fixed = tree!({"Local F-TEID": {"V4": true, "TEID": 9, "IPv4 address": "10.0.0.2"}});
    let request =
        establishment_with(tree!({"Create PDR": [pdr(1, choose), pdr(2, fixed), pdr(3, address)]}));
    let known = Known::default().with_request(&request);
    let missing = |path: &str, clause, ie_type| {
        (
            path.to_string(),
            clause,
            DeviationKind::ConditionalMissing { ie_type },
        )
    };
    let teid = tree!({"V4": true, "TEID": 5, "IPv4 address": "10.0.0.2"});
    let created =
        |pdrs: tree::Value| response_with(ESTABLISHED, ACCEPTED, tree!({"Created PDR": pdrs}));

    // No Created PDR for PDR 1 nor for PDR 3; PDR 2 asked for nothing
    let none = response_with(ESTABLISHED, ACCEPTED, tree!({}));
    let absent = missing("/pfcp/Created PDR", "Table 7.5.3.1-1", 8);
    assert_eq!(more(&none, &known), [absent.clone(), absent.clone()]);
    assert_eq!(more(&none, &Known::default()), []);
    // A response that rejects the request creates nothing
    assert_eq!(
        more(&response_with(ESTABLISHED, REJECTED, tree!({})), &known),
        []
    );
    // One for each, with what was asked
    let both = created(tree!([
        {"PDR ID": 3, "UE IP Address": [{"V4": true, "IPv4 address": "10.1.0.1"}]},
        {"PDR ID": 1, "F-TEID": [teid.clone()]},
    ]));
    assert_eq!(more(&both, &known), []);
    // One that lacks the F-TEID of PDR 1, and none for PDR 3
    let empty = created(tree!([{"PDR ID": 2, "F-TEID": [teid]}, {"PDR ID": 1}]));
    assert_eq!(
        more(&empty, &known),
        [
            missing("/pfcp/Created PDR/1/F-TEID", "Table 7.5.3.2-1", 21),
            absent
        ]
    );
}

/// The same in a modification (Table 7.5.5.1-1): a Created PDR for a Create PDR, a
/// Created/Updated Traffic Endpoint for a Create or an Update Traffic Endpoint, and an
/// Updated PDR for an Update PDR, when each asks for an allocation.
#[test]
fn what_a_modification_response_returns_for_an_allocation() {
    let choose = tree!({"CH": true, "V4": true});
    let request = message_of(
        MODIFICATION,
        tree!({"SEID": 0x2001, "Sequence Number": 7}),
        tree!({
            "Create Traffic Endpoint": [{"Traffic Endpoint ID": 1, "Local F-TEID": choose.clone()}],
            "Update Traffic Endpoint": [{"Traffic Endpoint ID": 2, "UE IP address": [{"CHV6": true, "V6": true}]}],
            "Update PDR": [{"PDR ID": 4, "PDI": {"Source Interface": "Core", "UE IP address": [{"CHV6": true, "V6": true}]}}],
        }),
    );
    let known = Known::default().with_request(&request);
    let missing = |path: &str, clause, ie_type| {
        (
            path.to_string(),
            clause,
            DeviationKind::ConditionalMissing { ie_type },
        )
    };
    let none = response_with(MODIFIED, ACCEPTED, tree!({}));
    let endpoint = missing(
        "/pfcp/Created~1Updated Traffic Endpoint",
        "Table 7.5.5.1-1",
        128,
    );
    assert_eq!(
        more(&none, &known),
        [
            endpoint.clone(),
            endpoint,
            missing("/pfcp/Updated PDR", "Table 7.5.5.1-1", 256)
        ]
    );
    let prefix = tree!({"V6": true, "IPv6 address": "2001:db8::"});
    let all = response_with(
        MODIFIED,
        ACCEPTED,
        tree!({
            "Created/Updated Traffic Endpoint": [
                {"Traffic Endpoint ID": 1, "F-TEID": [{"V4": true, "TEID": 5, "IPv4 address": "10.0.0.2"}]},
                {"Traffic Endpoint ID": 2},
            ],
            "Updated PDR": [{"PDR ID": 4, "UE IP Address": [prefix]}],
        }),
    );
    assert_eq!(
        more(&all, &known),
        [missing(
            "/pfcp/Created~1Updated Traffic Endpoint/1/UE IP Address",
            "Table 7.5.3.5-1",
            93
        )]
    );
}

/// A Created Bridge/Router Info "shall be present if the UPF was requested to provide
/// Bridge/Router information" (Table 7.5.3.1-1), with its Port Number and its 5GS User
/// Plane Node ID "If the BII bit or the RII bit was set to "1" in the Create Bridge/Router
/// Info IE" (Table 7.5.3.6-1). With BII, the Port Number is an Unsigned16 and "Octets 5 and
/// 6 shall be set to all zeros" (§8.2.141).
#[test]
fn the_bridge_information_that_a_request_asks_for() {
    let request =
        |flag: &'static str| establishment_with(tree!({"Create Bridge/Router Info": {flag: true}}));
    let bridge = request("BII");
    let known = Known::default().with_request(&bridge);
    let missing = |path: &str, clause, ie_type| {
        (
            path.to_string(),
            clause,
            DeviationKind::ConditionalMissing { ie_type },
        )
    };
    let info = "/pfcp/Created Bridge~1Router Info";
    let none = response_with(ESTABLISHED, ACCEPTED, tree!({}));
    assert_eq!(more(&none, &known), [missing(info, "Table 7.5.3.1-1", 195)]);
    let created = |info: tree::Value| {
        response_with(
            ESTABLISHED,
            ACCEPTED,
            tree!({"Created Bridge/Router Info": info}),
        )
    };
    let node = tree!({"BID": true, "User Plane Node ID value": 7});
    // An IE of no length reads as an IE that is absent (§8.1.2)
    assert_eq!(
        more(&created(tree!({})), &known),
        [missing(info, "Table 7.5.3.1-1", 195)]
    );
    assert_eq!(
        more(&created(tree!({"Port Number": 7})), &known),
        [missing(
            &format!("{info}/5GS User Plane Node ID"),
            "Table 7.5.3.6-1",
            198
        )]
    );
    assert_eq!(
        more(
            &created(tree!({"5GS User Plane Node ID": node.clone()})),
            &known
        ),
        [missing(
            &format!("{info}/Port Number"),
            "Table 7.5.3.6-1",
            196
        )]
    );
    let whole = created(tree!({"Port Number": 7, "5GS User Plane Node ID": node.clone()}));
    assert_eq!(more(&whole, &known), []);
    // A 5GS User Plane Node ID that does not decode is there, and the Port Number is not
    let kept = created(tree!({"5GS User Plane Node ID": {"octets": "00"}}));
    assert_eq!(
        more(&kept, &known),
        [missing(
            &format!("{info}/Port Number"),
            "Table 7.5.3.6-1",
            196
        )]
    );
    let wide = created(tree!({"Port Number": 0x1_0000, "5GS User Plane Node ID": node}));
    let rule = DeviationKind::Rule("the Port Number of a bridge is more than 16 bits");
    assert_eq!(
        more(&wide, &known),
        [(format!("{info}/Port Number"), "8.2.141", rule)]
    );
    // A router has a Port Number of 32 bits
    let router = request("RII");
    assert_eq!(more(&wide, &Known::default().with_request(&router)), []);
}

/// The state of a session after an establishment of `ies` that was accepted.
fn established(ies: tree::Value) -> SessionRules {
    let request = establishment_with(ies);
    let mut rules = SessionRules::new();
    rules.apply(&request, &response_with(ESTABLISHED, ACCEPTED, tree!({})));
    rules
}

/// A modification of `ies`.
fn modification_of(ies: tree::Value) -> Message<'static> {
    message_of(
        MODIFICATION,
        tree!({"SEID": 0x2001, "Sequence Number": 8}),
        ies,
    )
}

/// What `check_with()` reports with `rules` that `check()` does not: the path and the
/// text of each deviation.
fn with_rules(message: &Message, rules: &SessionRules) -> Vec<(String, String)> {
    let found = more(message, &Known::default().with_session(rules)).into_iter();
    let text = |kind: DeviationKind| match kind {
        DeviationKind::Rule(rule) => rule.to_string(),
        other => format!("{other:?}"),
    };
    found.map(|(path, _, kind)| (path, text(kind))).collect()
}

fn deviation(path: &str, text: &str) -> (String, String) {
    (path.to_string(), text.to_string())
}

/// A PDR, an uplink one with FAR 1, and `pdi` added to its PDI.
fn pdr_with(id: u16, pdi: tree::Value) -> tree::Value {
    let mut pdr =
        tree!({"PDR ID": id, "Precedence": 1, "FAR ID": 1, "PDI": {"Source Interface": "Access"}});
    for (name, value) in pdi.as_object().unwrap() {
        pdr["PDI"][name] = value.clone();
    }
    pdr
}

/// An SDF Filter with a definition and an ID, which other PDRs can name.
fn sdf_filter(id: u32) -> tree::Value {
    tree!({"FD": true, "Flow Description": "permit out ip from any to assigned", "BID": true, "SDF Filter ID": id})
}

fn far_with(id: u32) -> tree::Value {
    tree!({"FAR ID": id, "Apply Action": {"FORW": true}})
}

/// A rule ID "shall uniquely identify" its rule in the session (§5.2.1): a rule that a
/// request updates or removes exists, and one that it creates does not. The state
/// changes only with a request that the response accepts.
#[test]
fn a_rule_that_a_request_updates_exists() {
    let mut rules =
        established(tree!({"Create PDR": [pdr_with(1, tree!({}))], "Create FAR": [far_with(1)]}));
    let update =
        modification_of(tree!({"Update FAR": [{"FAR ID": 1}], "Remove PDR": [{"PDR ID": 1}]}));
    assert_eq!(with_rules(&update, &rules), []);
    let wrong = modification_of(
        tree!({"Update FAR": [{"FAR ID": 2}], "Create FAR": [far_with(1)], "Remove QER": [{"QER ID": 4}]}),
    );
    assert_eq!(
        with_rules(&wrong, &rules),
        [
            deviation(
                "/pfcp/Create FAR/0/FAR ID",
                "the session already has a FAR with this ID"
            ),
            deviation(
                "/pfcp/Update FAR/0/FAR ID",
                "the session has no FAR with this ID"
            ),
            deviation(
                "/pfcp/Remove QER/0/QER ID",
                "the session has no QER with this ID"
            ),
        ]
    );
    // A rejected modification changes nothing; an accepted one removes PDR 1
    rules.apply(&update, &response_with(MODIFIED, REJECTED, tree!({})));
    let again = modification_of(tree!({"Remove PDR": [{"PDR ID": 1}]}));
    assert_eq!(with_rules(&again, &rules), []);
    rules.apply(&update, &response_with(MODIFIED, ACCEPTED, tree!({})));
    assert_eq!(
        with_rules(&again, &rules),
        [deviation(
            "/pfcp/Remove PDR/0/PDR ID",
            "the session has no PDR with this ID"
        )]
    );
}

/// An ID that a rule names is the ID of a rule of the session or of the message: the FAR
/// ID of a PDR, the BAR ID of a FAR, the Linked URR ID of a URR, the FAR IDs of a MAR. A
/// predefined rule (the high bit of a FAR ID, §8.2.74) is configured in the UP function,
/// and is not reported.
#[test]
fn an_id_that_a_rule_names_exists() {
    let rules =
        established(tree!({"Create PDR": [pdr_with(1, tree!({}))], "Create FAR": [far_with(1)]}));
    let mut pdr = pdr_with(2, tree!({}));
    pdr["FAR ID"] = tree!(5);
    let unknown = modification_of(
        tree!({"Create PDR": [pdr.clone()], "Update FAR": [{"FAR ID": 1, "BAR ID": 3}]}),
    );
    assert_eq!(
        with_rules(&unknown, &rules),
        [
            deviation(
                "/pfcp/Create PDR/0/FAR ID",
                "the ID refers to no FAR of the session"
            ),
            deviation(
                "/pfcp/Update FAR/0/BAR ID",
                "the ID refers to no BAR of the session"
            ),
        ]
    );
    let created =
        modification_of(tree!({"Create PDR": [pdr.clone()], "Create FAR": [far_with(5)]}));
    assert_eq!(with_rules(&created, &rules), []);
    pdr["FAR ID"] = tree!(1);
    let removed =
        modification_of(tree!({"Create PDR": [pdr.clone()], "Remove FAR": [{"FAR ID": 1}]}));
    assert_eq!(
        with_rules(&removed, &rules),
        [deviation(
            "/pfcp/Create PDR/0/FAR ID",
            "the ID refers to no FAR of the session"
        )]
    );
    pdr["FAR ID"] = tree!(0x8000_0001u32);
    assert_eq!(
        with_rules(&modification_of(tree!({"Create PDR": [pdr]})), &rules),
        []
    );
    let linked = modification_of(tree!({"Create URR": [{
        "URR ID": 2, "Measurement Method": {"VOLUM": true}, "Reporting Triggers": {"PERIO": true},
        "Measurement Period": 60, "Linked URR ID": [9],
    }]}));
    assert_eq!(
        with_rules(&linked, &rules),
        [deviation(
            "/pfcp/Create URR/0/Linked URR ID/0",
            "the ID refers to no URR of the session"
        )]
    );
}

/// "It shall uniquely identify an SDF Filter among all the SDF Filters provisioned for a
/// given PFCP Session" (§8.2.5): another PDR may not have the SDF Filter ID of a PDR of
/// the session, unless the message removes that PDR or replaces its PDI.
#[test]
fn an_sdf_filter_id_is_unique_in_its_session() {
    let filter = tree!({"SDF Filter": [sdf_filter(9)]});
    let rules = established(
        tree!({"Create PDR": [pdr_with(1, filter.clone())], "Create FAR": [far_with(1)]}),
    );
    let other = modification_of(tree!({"Create PDR": [pdr_with(2, filter.clone())]}));
    let text = "another PDR of the session defines this SDF Filter ID";
    assert_eq!(
        with_rules(&other, &rules),
        [deviation(
            "/pfcp/Create PDR/0/PDI/SDF Filter/0/SDF Filter ID",
            text
        )]
    );
    let removed = modification_of(
        tree!({"Create PDR": [pdr_with(2, filter.clone())], "Remove PDR": [{"PDR ID": 1}]}),
    );
    assert_eq!(with_rules(&removed, &rules), []);
    let same = modification_of(
        tree!({"Update PDR": [{"PDR ID": 1, "PDI": {"Source Interface": "Access", "SDF Filter": [sdf_filter(9)]}}]}),
    );
    assert_eq!(with_rules(&same, &rules), []);
}

/// "if the BII flag was set to 1 in the Create Bridge/Router Info IE ... Octets 5 and 6
/// shall be set to all zeros" (§8.2.142): the NW-TT Port Number of a later message of a
/// bridge has 16 bits. A usage report is for a URR of the session. A PDI has no QFI when
/// a traffic endpoint created earlier has QFIs (Table 7.5.2.2-2).
#[test]
fn what_a_later_message_of_the_session_holds() {
    let rules = |bridge: bool| {
        let mut ies = tree!({
            "Create PDR": [pdr_with(1, tree!({}))], "Create FAR": [far_with(1)],
            "Create URR": [{"URR ID": 1, "Measurement Method": {"VOLUM": true}, "Reporting Triggers": {"PERIO": true}, "Measurement Period": 60}],
            "Create Traffic Endpoint": [{"Traffic Endpoint ID": 4, "QFI": [5]}],
        });
        if bridge {
            ies["Create Bridge/Router Info"] = tree!({"BII": true});
        }
        established(ies)
    };
    let port = |value: u32| {
        modification_of(
            tree!({"TSC Management Information": [{"Port Management Information Container": "00", "NW-TT Port Number": value}]}),
        )
    };
    let at = "/pfcp/TSC Management Information/0/NW-TT Port Number";
    assert_eq!(
        with_rules(&port(0x1_0000), &rules(true)),
        [deviation(
            at,
            "the NW-TT Port Number of a bridge is more than 16 bits"
        )]
    );
    assert_eq!(with_rules(&port(7), &rules(true)), []);
    assert_eq!(with_rules(&port(0x1_0000), &rules(false)), []);

    let report = |urr: u32| {
        message_of(
            "PFCP Session Report Request",
            tree!({"SEID": 0x1001, "Sequence Number": 3}),
            tree!({"Report Type": {"USAR": true}, "Usage Report": [{"URR ID": urr, "UR-SEQN": 0, "Usage Report Trigger": {"PERIO": true}}]}),
        )
    };
    assert_eq!(with_rules(&report(1), &rules(false)), []);
    assert_eq!(
        with_rules(&report(3), &rules(false)),
        [deviation(
            "/pfcp/Usage Report/0/URR ID",
            "the usage report is for no URR of the session"
        )]
    );

    let pdi = tree!({"Traffic Endpoint ID": [4], "QFI": [5]});
    let later = modification_of(tree!({"Create PDR": [pdr_with(2, pdi)]}));
    assert_eq!(
        with_rules(&later, &rules(false)),
        [deviation(
            "/pfcp/Create PDR/0/PDI/QFI",
            "Excluded { ie_type: 124 }"
        )]
    );
}

/// A rule of a list that has an entry kept as octets before it is at its position in the
/// tree, which `paths::select` takes; an entry kept as octets is not checked.
#[test]
fn a_rule_after_an_entry_kept_as_octets() {
    let far = super::ie(108, &[0, 0, 0, 1]);
    let octets = super::session_message(52, 0x2001, &[super::ie(10, &[0, 1]), super::ie(10, &far)]);
    let message = Message::decode(&octets).unwrap();
    let rules = SessionRules::new();
    let found = with_rules(&message, &rules);
    let path = "/pfcp/Update FAR/1/FAR ID";
    assert_eq!(
        found,
        [deviation(path, "the session has no FAR with this ID")]
    );
    assert_eq!(paths::select(&message.to_tree(), path).unwrap().len(), 1);
}

/// `ies` with `kept` at the end of the content of each grouped IE, at any depth.
fn ies_with(mut ies: &[u8], kept: &[u8]) -> Vec<u8> {
    let mut all = Vec::new();
    while let [t0, t1, l0, l1, rest @ ..] = ies {
        let ie_type = u16::from_be_bytes([*t0, *t1]);
        let (content, after) = rest.split_at(u16::from_be_bytes([*l0, *l1]).into());
        let grouped = ie_type_info(ie_type).is_some_and(|info| !info.tables.is_empty());
        all.extend(match grouped {
            true => super::ie(ie_type, &[&ies_with(content, kept)[..], kept].concat()),
            false => super::ie(ie_type, content),
        });
        ies = after;
    }
    all
}

/// `message`, a session related one, with `kept` at the end of each of its grouped IEs, as
/// its receiver decodes it.
fn message_with(message: &Message, kept: &[u8]) -> Message<'static> {
    let octets = message.encode().unwrap();
    let seid = message.header.seid.unwrap();
    let octets = super::session_message(octets[1], seid, &[ies_with(&octets[16..], kept)]);
    Message::decode_owned(&octets).unwrap()
}

/// The IEs that a rule keeps as octets, and with which its receiver takes it: a vendor's,
/// one of a later release (§7.6.1), one of no length, which removes a parameter of a rule
/// that an update changes (§5.6.3), and one that its table does not have (§7.6.9).
fn kept_ies() -> [Vec<u8>; 4] {
    [
        super::ie(0x8001, &[0x16, 0x8b, 1]),
        super::ie(500, &[1]),
        super::ie(73, &[]),
        super::ie(96, &super::RTS),
    ]
}

/// A session with one rule of each type, and a modification that breaks it in each way: a
/// rule that it creates again, that it updates or removes and that is not there, an ID that
/// refers to nothing, an SDF Filter ID of another PDR, a QFI beside a traffic endpoint that
/// has QFIs, and an NW-TT Port Number of a bridge above 16 bits.
fn session_and_broken_modification() -> (Message<'static>, Message<'static>) {
    let filter = |id: u32| tree!([sdf_filter(id)]);
    let mar = |id: u16, far: u32| {
        tree!({
            "MAR ID": id,
            "3GPP Access Forwarding Action Information": {"FAR ID": far},
            "Non-3GPP Access Forwarding Action Information": {"FAR ID": far},
        })
    };
    let session = establishment_with(tree!({
        "Create PDR": [pdr_with(1, tree!({"SDF Filter": filter(9)}))],
        "Create FAR": [far_with(1)],
        "Create URR": [urr_with(1)],
        "Create QER": [{"QER ID": 1}],
        "Create BAR": {"BAR ID": 1},
        "Create Traffic Endpoint": [{"Traffic Endpoint ID": 1, "QFI": [5]}],
        "Create MAR": [mar(1, 1)],
        "Create SRR": [{"SRR ID": 1}],
        "Create Bridge/Router Info": {"BII": true},
    }));
    let mut pdr = pdr_with(
        1,
        tree!({"Traffic Endpoint ID": [7, 1], "QFI": [5], "SDF Filter": filter(8)}),
    );
    pdr["FAR ID"] = tree!(7);
    pdr["URR ID"] = tree!([1, 7]);
    pdr["QER ID"] = tree!([7]);
    pdr["MAR ID"] = tree!(7);
    let mut far = far_with(1);
    far["BAR ID"] = tree!(7);
    let mut urr = urr_with(1);
    urr["Linked URR ID"] = tree!([7]);
    urr["FAR ID for Quota Action"] = tree!(7);
    let modification = modification_of(tree!({
        "Create PDR": [pdr, pdr_with(2, tree!({"SDF Filter": filter(9)}))],
        "Create FAR": [far],
        "Create URR": [urr],
        "Create QER": [{"QER ID": 1}],
        "Create BAR": {"BAR ID": 1},
        "Create Traffic Endpoint": [{"Traffic Endpoint ID": 1, "QFI": [5]}, {"Traffic Endpoint ID": 2}],
        "Create MAR": [mar(1, 7)],
        "Create SRR": [{"SRR ID": 1}],
        "Update PDR": [{
            "PDR ID": 7, "FAR ID": 7, "URR ID": [7], "QER ID": [7],
            "PDI": {"Source Interface": "Core", "Traffic Endpoint ID": [7], "SDF Filter": filter(8)},
        }],
        "Update FAR": [{"FAR ID": 7, "BAR ID": 7}],
        "Update URR": [{"URR ID": 7, "Linked URR ID": [7], "FAR ID for Quota Action": 7}],
        "Update QER": [{"QER ID": 7}],
        "Update BAR": {"BAR ID": 7},
        "Update Traffic Endpoint": [{"Traffic Endpoint ID": 7}],
        "Update MAR": [{"MAR ID": 7}],
        "Update SRR": [{"SRR ID": 7}],
        "Remove PDR": [{"PDR ID": 8}],
        "Remove FAR": [{"FAR ID": 8}],
        "Remove URR": [{"URR ID": 8}],
        "Remove QER": [{"QER ID": 8}],
        "Remove BAR": {"BAR ID": 8},
        "Remove Traffic Endpoint": [{"Traffic Endpoint ID": 8}],
        "Remove MAR": [{"MAR ID": 8}],
        "Remove SRR": [{"SRR ID": 8}],
        "TSC Management Information": [{"NW-TT Port Number": 0x1_0000}],
    }));
    (session, modification)
}

/// A rule that keeps an IE as octets is a rule as any other, as its receiver takes it: the
/// session has it, and what breaks the state of the session is reported at the same paths,
/// which `paths::select` takes, as with the rules that keep nothing.
#[test]
fn a_rule_that_keeps_an_ie_is_a_rule_of_the_session() {
    let (session, broken) = session_and_broken_modification();
    let accepted = response_with(ESTABLISHED, ACCEPTED, tree!({}));
    let mut rules = SessionRules::new();
    rules.apply(&session, &accepted);
    let found = with_rules(&broken, &rules);
    assert_eq!(found.len(), 43, "{found:#?}");
    for kept in kept_ies() {
        let session = message_with(&session, &kept);
        assert_eq!(with_rules(&session, &SessionRules::new()), [], "{kept:?}");
        let mut of_kept = SessionRules::new();
        of_kept.apply(&session, &accepted);
        assert_eq!(of_kept, rules, "{kept:?}");
        let broken = message_with(&broken, &kept);
        assert_eq!(with_rules(&broken, &rules), found, "{kept:?}");
        let tree = broken.to_tree();
        for (path, _) in &found {
            assert_eq!(paths::select(&tree, path).unwrap().len(), 1, "{path}");
        }
    }
}

/// §5.2.9: a UP function that accepts a request in part names the rules that it could not
/// activate. The session does not have one that the request creates, nor its SDF Filter IDs,
/// and keeps one that the request updates or removes as it was. The rest of the request is
/// recorded.
#[test]
fn a_rule_that_a_partial_acceptance_names_is_as_before() {
    let partly = |name: &str, kind: &str, id: &str| {
        let failure = tree!({
            "Failed Rule ID": {"Rule ID Type": kind.to_string(), "Rule ID value": id.to_string()},
            "Failure Cause": "No resources available",
            "Offending IE Information": [{"Type of the offending IE": 21, "Value of the offending IE": "05"}],
        });
        let failures = tree!({"Partial Failure Information": [failure]});
        response_with(name, "Request partially accepted", failures)
    };
    let filter = |id: u32| tree!({"SDF Filter": [sdf_filter(id)]});
    let pdr = |id: u16| pdr_with(id, filter(u32::from(id) + 10));
    for (kind, id, row, both, one) in [
        (
            "PDR",
            "0002",
            "Create PDR",
            tree!([pdr(1), pdr(2)]),
            tree!([pdr(1)]),
        ),
        (
            "FAR",
            "00000002",
            "Create FAR",
            tree!([far_with(1), far_with(2)]),
            tree!([far_with(1)]),
        ),
        (
            "QER",
            "00000002",
            "Create QER",
            tree!([{"QER ID": 1}, {"QER ID": 2}]),
            tree!([{"QER ID": 1}]),
        ),
        (
            "URR",
            "00000002",
            "Create URR",
            tree!([urr_with(1), urr_with(2)]),
            tree!([urr_with(1)]),
        ),
        ("BAR", "02", "Create BAR", tree!({"BAR ID": 2}), tree!({})),
        (
            "MAR",
            "0002",
            "Create MAR",
            tree!([{"MAR ID": 1}, {"MAR ID": 2}]),
            tree!([{"MAR ID": 1}]),
        ),
        (
            "SRR",
            "02",
            "Create SRR",
            tree!([{"SRR ID": 1}, {"SRR ID": 2}]),
            tree!([{"SRR ID": 1}]),
        ),
    ] {
        let creates = |rules: tree::Value| {
            let mut ies = tree!({});
            ies[row] = rules;
            ies
        };
        let mut rules = SessionRules::new();
        rules.apply(
            &establishment_with(creates(both)),
            &partly(ESTABLISHED, kind, id),
        );
        assert_eq!(rules, established(creates(one)), "{kind}");
    }
    let session = |fars: tree::Value| {
        established(tree!({"Create PDR": [pdr(1), pdr(2)], "Create FAR": fars}))
    };
    let (before, after) = (
        session(tree!([far_with(1)])),
        session(tree!([far_with(1), far_with(2)])),
    );
    let mut update = tree!({"PDR ID": 2, "PDI": {"Source Interface": "Access"}});
    update["PDI"]["SDF Filter"] = filter(19)["SDF Filter"].clone();
    for change in [
        tree!({"Update PDR": [update], "Create FAR": [far_with(2)]}),
        tree!({"Remove PDR": [{"PDR ID": 2}], "Create FAR": [far_with(2)]}),
    ] {
        let mut rules = before.clone();
        rules.apply(
            &modification_of(change.clone()),
            &partly(MODIFIED, "PDR", "0002"),
        );
        assert_eq!(rules, after, "{change}");
    }
}

/// So is a usage report, and a TSC Management Information, of each message that has them,
/// and a Created PDR, a Created Traffic Endpoint and an Updated PDR of a response, which
/// lacks what its request asked for whatever else it keeps.
#[test]
fn a_report_that_keeps_an_ie_is_checked_as_any_other() {
    let (session, _) = session_and_broken_modification();
    let accepted = response_with(ESTABLISHED, ACCEPTED, tree!({}));
    let mut rules = SessionRules::new();
    rules.apply(&session, &accepted);
    let ies = tree!({
        "Usage Report": [usage_report(1), usage_report(7)],
        "TSC Management Information": [{"NW-TT Port Number": 0x1_0000}],
    });
    let mut report = ies.clone();
    report["Report Type"] = tree!({"USAR": true, "TMIR": true});
    let header = tree!({"SEID": 0x1001, "Sequence Number": 3});
    let reports = tree!({"Usage Report": ies["Usage Report"].clone()});
    let messages = [
        (response_with(MODIFIED, ACCEPTED, ies), 2),
        (message_of("PFCP Session Report Request", header, report), 2),
        (
            response_with("PFCP Session Deletion Response", ACCEPTED, reports),
            1,
        ),
    ];
    for (message, count) in &messages {
        let found = with_rules(message, &rules);
        assert_eq!(found.len(), *count, "{found:?}");
        for kept in kept_ies() {
            let message = message_with(message, &kept);
            assert_eq!(with_rules(&message, &rules), found, "{kept:?}");
        }
    }
    let choose = tree!({"CH": true, "V4": true});
    let address = tree!([{"CHV4": true, "V4": true}]);
    let asked = tree!({"Local F-TEID": choose.clone(), "UE IP address": address.clone()});
    let endpoint =
        tree!({"Traffic Endpoint ID": 2, "Local F-TEID": choose, "UE IP address": address.clone()});
    let creates = establishment_with(tree!({
        "Create PDR": [pdr_with(1, asked)],
        "Create Traffic Endpoint": [endpoint.clone()],
        "Create Bridge/Router Info": {"BII": true},
    }));
    let updates = message_of(
        MODIFICATION,
        tree!({"SEID": 0x2001, "Sequence Number": 7}),
        tree!({
            "Update Traffic Endpoint": [endpoint],
            "Update PDR": [{"PDR ID": 1, "PDI": {"Source Interface": "Core", "UE IP address": address}}],
        }),
    );
    let created = tree!({
        "Created PDR": [{"PDR ID": 1}], "Created Traffic Endpoint": [{"Traffic Endpoint ID": 2}],
        "Created Bridge/Router Info": {"Port Number": 1},
    });
    let updated = tree!({
        "Updated PDR": [{"PDR ID": 1}],
        "Created/Updated Traffic Endpoint": [{"Traffic Endpoint ID": 2}],
    });
    for (request, response, count) in [
        (&creates, response_with(ESTABLISHED, ACCEPTED, created), 5),
        (&updates, response_with(MODIFIED, ACCEPTED, updated), 3),
    ] {
        let known = Known::default().with_request(request);
        let found = more(&response, &known);
        assert_eq!(found.len(), count, "{found:?}");
        for kept in kept_ies() {
            let response = message_with(&response, &kept);
            assert_eq!(more(&response, &known), found, "{kept:?}");
        }
    }
}

/// An ID after one that its rule keeps as octets, as its value does not decode, is at its
/// position in the tree of the rule: that of a list, and that of a row that is there once
/// and that the message has again.
#[test]
fn an_id_after_one_kept_as_octets() {
    let id = |ie_type: u16, id: u32| super::ie(ie_type, &id.to_be_bytes());
    let short = |ie_type: u16| super::ie(ie_type, &[]);
    let (one, two) = (super::ie(131, &[1]), super::ie(131, &[2]));
    // The PDI has two Traffic Endpoint IDs and two SDF Filters: TTC and BID, a ToS and the ID
    let filter = super::ie(23, &[0x12, 0, 0x10, 0xfc, 0, 0, 0, 9]);
    let pdi = [super::ie(20, &[0]), short(131), one, two, short(23), filter];
    let pdr = |number: u8, pdi: &[Vec<u8>]| {
        let own = [super::ie(56, &[0, number]), super::ie(29, &[0, 0, 0, 1])];
        let ids = [
            short(81),
            id(81, 7),
            short(109),
            id(109, 7),
            id(108, 7),
            id(108, 1),
        ];
        super::ie(
            1,
            &[own.concat(), super::ie(2, &pdi.concat()), ids.concat()].concat(),
        )
    };
    let urr = [
        id(81, 1),
        super::ie(62, &[2]),
        super::ie(37, &[1, 0]),
        short(82),
        id(82, 7),
    ];
    let bar = |id: u8| super::ie(85, &super::ie(88, &[id]));
    let octets = super::session_message(
        52,
        0x2001,
        &[pdr(3, &pdi), super::ie(6, &urr.concat()), bar(1), bar(2)],
    );
    let message = Message::decode(&octets).unwrap();
    let rules = established(tree!({
        "Create PDR": [pdr_with(1, tree!({"SDF Filter": [sdf_filter(9)]}))],
        "Create FAR": [far_with(1)],
        "Create BAR": {"BAR ID": 1},
        "Create Traffic Endpoint": [{"Traffic Endpoint ID": 1}],
    }));
    let found = with_rules(&message, &rules);
    let paths: Vec<&str> = found.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/pfcp/Create BAR/0/BAR ID",
            "/pfcp/Create PDR/0/FAR ID/0",
            "/pfcp/Create PDR/0/URR ID/1",
            "/pfcp/Create PDR/0/QER ID/1",
            "/pfcp/Create PDR/0/PDI/Traffic Endpoint ID/2",
            "/pfcp/Create URR/0/Linked URR ID/1",
            "/pfcp/Create PDR/0/PDI/SDF Filter/1/SDF Filter ID",
        ]
    );
    let tree = message.to_tree();
    for path in paths {
        assert_eq!(paths::select(&tree, path).unwrap().len(), 1, "{path}");
    }
}

/// What `check_with()` reports with `rules` and the request that `message` answers.
fn with_rules_and_request(
    message: &Message,
    rules: &SessionRules,
    request: &Message,
) -> Vec<(String, String)> {
    let known = Known::default().with_session(rules).with_request(request);
    let text = |kind: DeviationKind| match kind {
        DeviationKind::Rule(rule) => rule.to_string(),
        other => format!("{other:?}"),
    };
    let found = more(message, &known).into_iter();
    found.map(|(path, _, kind)| (path, text(kind))).collect()
}

/// A URR of the session, which measures volume and reports each minute.
fn urr_with(id: u32) -> tree::Value {
    tree!({"URR ID": id, "Measurement Method": {"VOLUM": true}, "Reporting Triggers": {"PERIO": true}, "Measurement Period": 60})
}

/// A usage report of a response, or of a report request, for URR `urr`.
fn usage_report(urr: u32) -> tree::Value {
    tree!({"URR ID": urr, "UR-SEQN": 0, "Usage Report Trigger": {"PERIO": true}})
}

/// The state of a session follows the requests that were accepted: a PDR that goes takes
/// its SDF Filter IDs with it, a PDI that is replaced takes those of its PDR, and a
/// traffic endpoint that goes, or that is created or updated without QFIs, has none.
#[test]
fn the_state_of_a_session_follows_its_accepted_requests() {
    let filter = |id: u32| tree!({"SDF Filter": [sdf_filter(id)]});
    let accepted = response_with(MODIFIED, ACCEPTED, tree!({}));
    let text = "another PDR of the session defines this SDF Filter ID";
    // PDR 1 goes: its SDF Filter ID is free for PDR 2
    let mut rules = established(
        tree!({"Create PDR": [pdr_with(1, filter(9)), pdr_with(3, filter(8))], "Create FAR": [far_with(1)]}),
    );
    rules.apply(
        &modification_of(tree!({"Remove PDR": [{"PDR ID": 1}]})),
        &accepted,
    );
    let reuse = modification_of(tree!({"Create PDR": [pdr_with(2, filter(9))]}));
    assert_eq!(with_rules(&reuse, &rules), []);
    // and the IDs of PDR 3 stay its own
    let taken = modification_of(tree!({"Create PDR": [pdr_with(2, filter(8))]}));
    assert_eq!(
        with_rules(&taken, &rules),
        [deviation(
            "/pfcp/Create PDR/0/PDI/SDF Filter/0/SDF Filter ID",
            text
        )]
    );
    // PDR 1 has a new PDI: its old SDF Filter ID is free
    let mut rules = established(
        tree!({"Create PDR": [pdr_with(1, filter(9)), pdr_with(3, filter(8))], "Create FAR": [far_with(1)]}),
    );
    let replaced =
        tree!({"PDR ID": 1, "PDI": {"Source Interface": "Access", "SDF Filter": [sdf_filter(7)]}});
    rules.apply(
        &modification_of(tree!({"Update PDR": [replaced]})),
        &accepted,
    );
    assert_eq!(with_rules(&reuse, &rules), []);
    assert_eq!(
        with_rules(&taken, &rules),
        [deviation(
            "/pfcp/Create PDR/0/PDI/SDF Filter/0/SDF Filter ID",
            text
        )]
    );
    // Traffic endpoint 4 goes: a PDI of it has no QFI to be excluded, and refers to nothing
    let qfi = |endpoint: u32| tree!({"Traffic Endpoint ID": [endpoint], "QFI": [5]});
    let mut rules = established(tree!({
        "Create PDR": [pdr_with(1, tree!({}))], "Create FAR": [far_with(1)],
        "Create Traffic Endpoint": [{"Traffic Endpoint ID": 4, "QFI": [5]}],
    }));
    rules.apply(
        &modification_of(tree!({"Remove Traffic Endpoint": [{"Traffic Endpoint ID": 4}]})),
        &accepted,
    );
    let later = modification_of(tree!({"Create PDR": [pdr_with(2, qfi(4))]}));
    assert_eq!(
        with_rules(&later, &rules),
        [deviation(
            "/pfcp/Create PDR/0/PDI/Traffic Endpoint ID/0",
            "the ID refers to no Traffic Endpoint of the session"
        )]
    );
    // A traffic endpoint created without QFIs, and one updated without them, has none
    let mut rules = established(tree!({
        "Create PDR": [pdr_with(1, tree!({}))], "Create FAR": [far_with(1)],
        "Create Traffic Endpoint": [{"Traffic Endpoint ID": 4}],
    }));
    let later = modification_of(tree!({"Create PDR": [pdr_with(2, qfi(4))]}));
    assert_eq!(with_rules(&later, &rules), []);
    rules.apply(
        &modification_of(tree!({"Update Traffic Endpoint": [{"Traffic Endpoint ID": 4}]})),
        &accepted,
    );
    assert_eq!(with_rules(&later, &rules), []);
    rules.apply(
        &modification_of(tree!({"Create Traffic Endpoint": [{"Traffic Endpoint ID": 6}]})),
        &accepted,
    );
    let later = modification_of(tree!({"Create PDR": [pdr_with(2, qfi(6))]}));
    assert_eq!(with_rules(&later, &rules), []);
}

/// A request that creates a rule and removes it, which §6.3.3.2 forbids, leaves the session
/// without it, as "the UP function shall ... remove all rules identified by a Rule ID to be
/// removed" (§6.3.3.3): without the SDF Filter IDs of a PDR and the QFIs of a traffic
/// endpoint too.
#[test]
fn a_rule_that_a_request_creates_and_removes_is_gone() {
    let filter = tree!({"SDF Filter": [sdf_filter(9)]});
    let mut rules =
        established(tree!({"Create PDR": [pdr_with(1, tree!({}))], "Create FAR": [far_with(1)]}));
    let before = rules.clone();
    let both = modification_of(tree!({
        "Create PDR": [pdr_with(2, filter)],
        "Create FAR": [far_with(2)],
        "Create Traffic Endpoint": [{"Traffic Endpoint ID": 4, "QFI": [5]}],
        "Remove PDR": [{"PDR ID": 2}],
        "Remove FAR": [{"FAR ID": 2}],
        "Remove Traffic Endpoint": [{"Traffic Endpoint ID": 4}],
    }));
    let found = both.check(Interfaces::N4);
    let twice = |kind: &DeviationKind| matches!(kind, DeviationKind::RuleChangedTwice { .. });
    assert_eq!(found.iter().filter(|d| twice(&d.kind)).count(), 2);
    rules.apply(&both, &response_with(MODIFIED, ACCEPTED, tree!({})));
    assert_eq!(rules, before);
}

/// "This cause shall be used by the UP function if a received Rule failed to be stored and be
/// applied" (Table 8.2.1-1), with the Failed Rule ID of the rule: the one that a request
/// creates or changes, or the one whose IDs name no rule. A traffic endpoint is no rule, so its ID
/// is an incorrect mandatory IE. The answer that this makes has no deviation.
#[test]
fn a_rule_that_does_not_fit_the_session_has_a_cause() {
    let rules = established(tree!({
        "Create PDR": [pdr_with(1, tree!({"SDF Filter": [sdf_filter(8)]}))],
        "Create FAR": [far_with(1)], "Create Traffic Endpoint": [{"Traffic Endpoint ID": 4}],
    }));
    let failure = Some(CauseValue::RuleCreationModificationFailure);
    let told = |message: &Message| {
        let known = Known::default().with_session(&rules);
        let plain = message.check(Interfaces::N4);
        let found = message.check_with(Interfaces::N4, &known).into_iter();
        let mut found = found.filter(|deviation| !plain.contains(deviation));
        let first = found.next().unwrap();
        assert_eq!(found.next(), None);
        let rejection = first.answer().unwrap();
        let mut response = SessionModificationResponse::new(rejection.cause);
        response.offending_ie = rejection.offending_ie;
        response.failed_rule_id = rejection.failed_rule_id;
        let answer = Message::session(0x1001, 8, response);
        assert_eq!(answer.check(Interfaces::N4), []);
        (first.cause, first.offending_ie(), first.failed_rule_id())
    };
    let mut pdr = pdr_with(2, tree!({}));
    pdr["FAR ID"] = tree!(9);
    let filter = tree!({"SDF Filter": [sdf_filter(8)]});
    let access = tree!({"FAR ID": 9});
    let cases = [
        (tree!({"Create PDR": [pdr]}), FailedRuleId::pdr(2)),
        (
            tree!({"Create PDR": [pdr_with(2, filter)]}),
            FailedRuleId::pdr(2),
        ),
        (
            tree!({"Create PDR": [pdr_with(2, tree!({"Traffic Endpoint ID": [5]}))]}),
            FailedRuleId::pdr(2),
        ),
        (tree!({"Create FAR": [far_with(1)]}), FailedRuleId::far(1)),
        (
            tree!({"Update FAR": [{"FAR ID": 1, "BAR ID": 3}]}),
            FailedRuleId::far(1),
        ),
        (tree!({"Update URR": [{"URR ID": 5}]}), FailedRuleId::urr(5)),
        (tree!({"Remove QER": [{"QER ID": 6}]}), FailedRuleId::qer(6)),
        (tree!({"Query URR": [{"URR ID": 9}]}), FailedRuleId::urr(9)),
        (
            tree!({"Query Packet Rate Status": [{"QER ID": 9}]}),
            FailedRuleId::qer(9),
        ),
        (tree!({"Remove BAR": {"BAR ID": 7}}), FailedRuleId::bar(7)),
        (tree!({"Remove SRR": [{"SRR ID": 7}]}), FailedRuleId::srr(7)),
        (
            tree!({"Create MAR": [{
                "MAR ID": 3, "Steering Functionality": "ATSSS-LL",
                "Steering Mode": "Smallest Delay",
                "3GPP Access Forwarding Action Information": access,
            }]}),
            FailedRuleId::mar(3),
        ),
    ];
    for (ies, failed) in cases {
        let message = modification_of(ies);
        assert_eq!(told(&message), (failure, None, Some(failed)), "{message:?}");
    }
    let created = tree!({"Create URR": [urr_with(9)], "Query URR": [{"URR ID": 9}]});
    assert_eq!(with_rules(&modification_of(created), &rules), []);
    let incorrect = Some(CauseValue::MandatoryIeIncorrect);
    for ies in [
        tree!({"Create Traffic Endpoint": [{"Traffic Endpoint ID": 4}]}),
        tree!({"Remove Traffic Endpoint": [{"Traffic Endpoint ID": 5}]}),
    ] {
        let message = modification_of(ies);
        assert_eq!(told(&message), (incorrect, Some(131), None), "{message:?}");
    }
    // Neither is the port of a bridge a rule (§8.2.142)
    let ports =
        tree!([{"Port Management Information Container": "00", "NW-TT Port Number": 0x1_0000}]);
    let message = modification_of(tree!({"TSC Management Information": ports}));
    let bridge = established(tree!({
        "Create PDR": [pdr_with(1, tree!({}))], "Create FAR": [far_with(1)],
        "Create Bridge/Router Info": {"BII": true},
    }));
    let found = message.check_with(Interfaces::N4, &Known::default().with_session(&bridge));
    let causes: Vec<_> = found
        .iter()
        .map(|deviation| (deviation.cause, deviation.offending_ie()))
        .collect();
    assert_eq!(causes, [(incorrect, Some(197))]);
}

/// "the CP function may then provision a PDR for the same PFCP/N4 session but the opposite
/// direction, by provisioning the SDF Filter ID [...] without provisioning again the SDF filter
/// definition" (§5.2.1A.3): with the first PDR or in a later request. A second definition with the
/// ID is an error in both.
#[test]
fn a_pdr_names_the_sdf_filter_of_another() {
    let define = |pdr| pdr_with(pdr, tree!({"SDF Filter": [sdf_filter(9)]}));
    let name = pdr_with(
        2,
        tree!({"SDF Filter": [{"BID": true, "SDF Filter ID": 9}]}),
    );
    let establishment = |second: &tree::Value| {
        let rules = tree!({"Create PDR": [define(1), second.clone()], "Create FAR": [far_with(1)]});
        establishment_with(rules)
    };
    let none = SessionRules::new();
    assert_eq!(with_rules(&establishment(&name), &none), []);
    let rules = established(tree!({"Create PDR": [define(1)], "Create FAR": [far_with(1)]}));
    let later = |second: &tree::Value| modification_of(tree!({"Create PDR": [second.clone()]}));
    assert_eq!(with_rules(&later(&name), &rules), []);
    let again = define(2);
    for (request, rules, path) in [
        (establishment(&again), &none, "/pfcp/Create PDR/1"),
        (later(&again), &rules, "/pfcp/Create PDR/0"),
    ] {
        let plain = request.check(Interfaces::N4);
        let known = Known::default().with_session(rules);
        let mut found = request.check_with(Interfaces::N4, &known);
        found.retain(|deviation| !plain.contains(deviation));
        let cause = CauseValue::RuleCreationModificationFailure;
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            found[0].path,
            format!("{path}/PDI/SDF Filter/0/SDF Filter ID")
        );
        assert_eq!(found[0].cause, Some(cause));
        assert_eq!(found[0].failed_rule_id(), Some(FailedRuleId::pdr(2)));
    }
}

/// The receiver discards an IE that its table does not have on the interface (§7.6.9), so an ID
/// in it names nothing: the MAR ID of a PDR, the BAR ID of a FAR and a Remove BAR on Sxb.
#[test]
fn an_id_that_is_not_on_the_interface_is_discarded() {
    let rules = established(tree!({"Create PDR": [pdr_with(1, tree!({}))]}));
    let (mut pdr, mut far) = (pdr_with(2, tree!({})), far_with(1));
    pdr["MAR ID"] = tree!(3);
    far["BAR ID"] = tree!(4);
    let message = modification_of(tree!({
        "Create PDR": [pdr], "Create FAR": [far], "Remove BAR": {"BAR ID": 5},
    }));
    let told = |interface| -> Vec<String> {
        let plain = message.check(interface);
        let known = Known::default().with_session(&rules);
        let found = message.check_with(interface, &known).into_iter();
        let found = found.filter(|found| !plain.contains(found));
        found.map(|found| found.path).collect()
    };
    let paths = [
        "/pfcp/Remove BAR/BAR ID",
        "/pfcp/Create PDR/0/MAR ID",
        "/pfcp/Create FAR/0/BAR ID",
    ];
    assert_eq!(told(Interfaces::N4), paths);
    assert!(told(Interfaces::SXB).is_empty());
}

/// "All the PDRs that refer to the removed Traffic Endpoint shall be deleted" (Table
/// 7.5.4.1-1): their IDs and their SDF Filter IDs are free again, in the same message for the
/// second. A PDR that moved to another traffic endpoint stays.
#[test]
fn a_removed_traffic_endpoint_takes_its_pdrs_with_it() {
    let filter = |endpoint: u8, id: u32| tree!({"Traffic Endpoint ID": [endpoint], "SDF Filter": [sdf_filter(id)]});
    let start = established(tree!({
        "Create PDR": [pdr_with(1, filter(5, 8)), pdr_with(2, filter(5, 9)), pdr_with(3, tree!({}))],
        "Create FAR": [far_with(1)],
        "Create Traffic Endpoint": [{"Traffic Endpoint ID": 5}, {"Traffic Endpoint ID": 6}],
    }));
    let accepted = response_with(MODIFIED, ACCEPTED, tree!({}));
    let mut rules = start.clone();
    let moved = tree!({"PDR ID": 2, "PDI": pdr_with(2, filter(6, 9))["PDI"].clone()});
    rules.apply(&modification_of(tree!({"Update PDR": [moved]})), &accepted);
    let mut removal = tree!({"Remove Traffic Endpoint": [{"Traffic Endpoint ID": 5}]});
    rules.apply(&modification_of(removal.clone()), &accepted);
    let update =
        modification_of(tree!({"Update PDR": [{"PDR ID": 1}, {"PDR ID": 2}, {"PDR ID": 3}]}));
    let gone = deviation(
        "/pfcp/Update PDR/0/PDR ID",
        "the session has no PDR with this ID",
    );
    assert_eq!(with_rules(&update, &rules), [gone]);
    let again = modification_of(tree!({"Create PDR": [pdr_with(1, filter(6, 8))]}));
    assert_eq!(with_rules(&again, &rules), []);
    // The removal, and a new PDR with the SDF Filter ID of PDR 1, in one message
    removal["Create PDR"] = tree!([pdr_with(4, filter(6, 8))]);
    let both = modification_of(removal);
    assert_eq!(with_rules(&both, &start), []);
    let mut rules = start;
    rules.apply(&both, &accepted);
    assert_eq!(with_rules(&again, &rules).len(), 1);
}

/// An Update Traffic Endpoint with a QFI of length 0 removes the QFIs of the traffic endpoint
/// (§5.6.3), so a PDI may have its own: after the update, and in the same message.
#[test]
fn a_traffic_endpoint_whose_qfis_are_removed() {
    let mut rules = established(tree!({
        "Create PDR": [pdr_with(1, tree!({}))], "Create FAR": [far_with(1)],
        "Create Traffic Endpoint": [{"Traffic Endpoint ID": 4, "QFI": [5]}],
    }));
    let pdr = || pdr_with(2, tree!({"Traffic Endpoint ID": [4], "QFI": [5]}));
    let create = modification_of(tree!({"Create PDR": [pdr()]}));
    assert_eq!(with_rules(&create, &rules).len(), 1);
    let mut endpoint = UpdateTrafficEndpoint::new(TrafficEndpointId::new(4));
    endpoint.push_null(Qfi::IE_TYPE);
    let update = SessionModificationRequest::default().with_update_traffic_endpoint(endpoint);
    let mut both = Message::session(0x2001, 8, update.clone());
    both.body_mut::<SessionModificationRequest>()
        .unwrap()
        .create_pdr = create
        .body::<SessionModificationRequest>()
        .unwrap()
        .create_pdr
        .clone();
    assert_eq!(with_rules(&both, &rules), []);
    let accepted = response_with(MODIFIED, ACCEPTED, tree!({}));
    rules.apply(&Message::session(0x2001, 8, update), &accepted);
    assert_eq!(with_rules(&create, &rules), []);
}

/// What one message holds of its own rules: an Update PDR is of a PDR of the session, two
/// PDRs of the message have distinct SDF Filter IDs, the FAR IDs and URR IDs of a MAR are of
/// rules of the session, and a PDI of a traffic endpoint without QFIs, or with no QFI itself, has
/// nothing excluded.
#[test]
fn the_rules_of_one_message_hold_together() {
    let filter = |id: u32| tree!({"SDF Filter": [sdf_filter(id)]});
    let rules = established(tree!({
        "Create PDR": [pdr_with(1, tree!({}))], "Create FAR": [far_with(1)],
        "Create Traffic Endpoint": [{"Traffic Endpoint ID": 4, "QFI": [5]}],
    }));
    let update = modification_of(tree!({"Update PDR": [{"PDR ID": 6}]}));
    assert_eq!(
        with_rules(&update, &rules),
        [deviation(
            "/pfcp/Update PDR/0/PDR ID",
            "the session has no PDR with this ID"
        )]
    );
    // Two PDRs of the message: the second has the SDF Filter ID of the first
    let twice = modification_of(
        tree!({"Create PDR": [pdr_with(2, filter(8)), pdr_with(3, filter(8)), pdr_with(5, filter(6))]}),
    );
    assert_eq!(
        with_rules(&twice, &rules),
        [deviation(
            "/pfcp/Create PDR/1/PDI/SDF Filter/0/SDF Filter ID",
            "another PDR of the session defines this SDF Filter ID"
        )]
    );
    let mar = modification_of(tree!({"Create MAR": [{
        "MAR ID": 1,
        "3GPP Access Forwarding Action Information": {"FAR ID": 1},
        "Non-3GPP Access Forwarding Action Information": {"FAR ID": 9},
    }]}));
    assert_eq!(
        with_rules(&mar, &rules),
        [deviation(
            "/pfcp/Create MAR/0/Non-3GPP Access Forwarding Action Information/FAR ID",
            "the ID refers to no FAR of the session"
        )]
    );
    // An Update MAR changes an access that the MAR has, or adds one; both have a FAR ID and
    // URR IDs, as an access of a Create MAR
    let of = |far: u32, urr: u32| tree!({"FAR ID": far, "Weight": 1, "URR ID": [urr]});
    let mars = |known: u32| {
        modification_of(tree!({
            "Create MAR": [{"MAR ID": 1, "3GPP Access Forwarding Action Information": of(known, known)}],
            "Update MAR": [
                {
                    "MAR ID": 1,
                    "Update 3GPP Access Forwarding Action Information": of(known, known),
                    "Update Non-3GPP Access Forwarding Action Information": of(known, known),
                },
                {
                    "MAR ID": 1,
                    "3GPP Access Forwarding Action Information": of(known, known),
                    "Non-3GPP Access Forwarding Action Information": of(known, known),
                },
            ],
            "Create URR": [urr_with(1)],
        }))
    };
    let nothing = |message: &Message| {
        let mut found = with_rules(message, &rules);
        found.retain(|(_, kind)| kind.contains("the ID refers to no"));
        found
    };
    assert_eq!(nothing(&mars(1)), []);
    let expected: Vec<_> = [
        "Create MAR/0/3GPP",
        "Update MAR/0/Update 3GPP",
        "Update MAR/0/Update Non-3GPP",
        "Update MAR/1/3GPP",
        "Update MAR/1/Non-3GPP",
    ]
    .iter()
    .flat_map(|access| {
        let at = format!("/pfcp/{access} Access Forwarding Action Information");
        [
            deviation(
                &format!("{at}/FAR ID"),
                "the ID refers to no FAR of the session",
            ),
            deviation(
                &format!("{at}/URR ID/0"),
                "the ID refers to no URR of the session",
            ),
        ]
    })
    .collect();
    assert_eq!(nothing(&mars(9)), expected);
    // A PDI of traffic endpoint 4, which has QFIs, without a QFI of its own
    let endpoint =
        modification_of(tree!({"Create PDR": [pdr_with(2, tree!({"Traffic Endpoint ID": [4]}))]}));
    assert_eq!(with_rules(&endpoint, &rules), []);
    // Traffic endpoint 5 of the message has no QFIs, 6 has: a PDI of 5 has its QFI
    let created = modification_of(tree!({
        "Create Traffic Endpoint": [{"Traffic Endpoint ID": 5}, {"Traffic Endpoint ID": 6, "QFI": [1]}],
        "Create PDR": [pdr_with(2, tree!({"Traffic Endpoint ID": [5], "QFI": [5]}))],
    }));
    assert_eq!(with_rules(&created, &rules), []);
    // and a PDI of 4 has none, whatever endpoint 6 of the message has
    let created = modification_of(tree!({
        "Create Traffic Endpoint": [{"Traffic Endpoint ID": 6, "QFI": [1]}],
        "Create PDR": [pdr_with(2, tree!({"Traffic Endpoint ID": [4], "QFI": [5]}))],
    }));
    assert_eq!(
        with_rules(&created, &rules),
        [deviation(
            "/pfcp/Create PDR/0/PDI/QFI",
            "Excluded { ie_type: 124 }"
        )]
    );
}

/// The NW-TT Port Number of a bridge has 16 bits in a modification response and in a
/// report request too, and 0xffff is one; a usage report of a response is for a URR of
/// the session or one that its request creates, whatever else the request creates or
/// removes; and the path of a report is its position, after an entry kept as octets.
#[test]
fn the_later_messages_of_a_bridge_and_their_usage_reports() {
    let rules = established(tree!({
        "Create PDR": [pdr_with(1, tree!({}))], "Create FAR": [far_with(1)],
        "Create URR": [urr_with(1)], "Create Bridge/Router Info": {"BII": true},
    }));
    let tsc = |value: u32| tree!({"TSC Management Information": [{"Port Management Information Container": "00", "NW-TT Port Number": value}]});
    let wide = "the NW-TT Port Number of a bridge is more than 16 bits";
    let at = "/pfcp/TSC Management Information/0/NW-TT Port Number";
    let response = response_with(MODIFIED, ACCEPTED, tsc(0x1_0000));
    assert_eq!(with_rules(&response, &rules), [deviation(at, wide)]);
    let report = |ies: tree::Value| {
        message_of(
            "PFCP Session Report Request",
            tree!({"SEID": 0x1001, "Sequence Number": 3}),
            ies,
        )
    };
    let mut ies = tsc(0x1_0000);
    ies["Report Type"] = tree!({"UPIR": true});
    assert_eq!(with_rules(&report(ies), &rules), [deviation(at, wide)]);
    assert_eq!(with_rules(&modification_of(tsc(0xffff)), &rules), []);
    // The request creates URR 2 and FAR 3, and removes URR 1
    let request = message_of(
        MODIFICATION,
        tree!({"SEID": 0x2001, "Sequence Number": 7}),
        tree!({"Create URR": [urr_with(2)], "Create FAR": [far_with(3)], "Remove URR": [{"URR ID": 1}]}),
    );
    let reported = |urr: u32, name: &str| {
        let response = response_with(name, ACCEPTED, tree!({"Usage Report": [usage_report(urr)]}));
        with_rules_and_request(&response, &rules, &request)
    };
    let none = "the usage report is for no URR of the session";
    assert_eq!(reported(2, MODIFIED), []);
    assert_eq!(reported(1, MODIFIED), []);
    assert_eq!(
        reported(3, MODIFIED),
        [deviation("/pfcp/Usage Report/0/URR ID", none)]
    );
    let deleted = response_with(
        "PFCP Session Deletion Response",
        ACCEPTED,
        tree!({"Usage Report": [usage_report(1), usage_report(3)]}),
    );
    assert_eq!(
        with_rules(&deleted, &rules),
        [deviation("/pfcp/Usage Report/1/URR ID", none)]
    );
    // A report after one kept as octets
    let kept = report(tree!({
        "Report Type": {"USAR": true},
        "Usage Report": [{"octets": "0000"}, usage_report(3)],
    }));
    assert_eq!(
        with_rules(&kept, &rules),
        [deviation("/pfcp/Usage Report/1/URR ID", none)]
    );
}

/// A response that returns what was asked has nothing missing: the Mapped N6 IP Address
/// of a Created PDR, and the UE IP Address and the Mapped N6 IP Address of a Created
/// Traffic Endpoint. An Updated PDR without the UE IP Address that its Update PDR asked
/// for lacks it.
#[test]
fn what_a_response_returns_is_not_missing() {
    let mapped = tree!({"CHV4": true});
    let request = establishment_with(tree!({
        "Create PDR": [pdr_with(1, tree!({"Mapped N6 IP Address": mapped.clone()}))],
        "Create Traffic Endpoint": [{"Traffic Endpoint ID": 2, "UE IP address": [{"CHV4": true, "V4": true}], "Mapped N6 IP Address": mapped}],
    }));
    let address = tree!({"V4": true, "IPv4 address": "10.1.0.1"});
    let response = response_with(
        ESTABLISHED,
        ACCEPTED,
        tree!({
            "Created PDR": [{"PDR ID": 1, "Mapped N6 IP Address": address.clone()}],
            "Created Traffic Endpoint": [{"Traffic Endpoint ID": 2, "UE IP Address": [address.clone()], "Mapped N6 IP Address": address}],
        }),
    );
    assert_eq!(
        more(&response, &Known::default().with_request(&request)),
        []
    );
    let request = message_of(
        MODIFICATION,
        tree!({"SEID": 0x2001, "Sequence Number": 7}),
        tree!({"Update PDR": [{"PDR ID": 4, "PDI": {"Source Interface": "Core", "UE IP address": [{"CHV6": true, "V6": true}]}}]}),
    );
    let response = response_with(MODIFIED, ACCEPTED, tree!({"Updated PDR": [{"PDR ID": 4}]}));
    let found = more(&response, &Known::default().with_request(&request));
    let paths: Vec<&str> = found.iter().map(|(path, ..)| path.as_str()).collect();
    assert_eq!(paths, ["/pfcp/Updated PDR/0/UE IP Address"]);
}

/// A Created Bridge/Router Info beside another that the crate keeps as octets: the tree
/// lists the two, and the path of what the first lacks names its position, which
/// `paths::select` takes.
#[test]
fn the_bridge_information_beside_another_kept_as_octets() {
    let bridge = establishment_with(tree!({"Create Bridge/Router Info": {"BII": true}}));
    let known = Known::default().with_request(&bridge);
    let node = tree!({"BID": true, "User Plane Node ID value": 7});
    for (infos, nth) in [
        (
            tree!([{"5GS User Plane Node ID": node.clone()}, {"octets": "00"}]),
            0,
        ),
        (
            tree!([{"octets": "00"}, {"5GS User Plane Node ID": node.clone()}]),
            1,
        ),
    ] {
        let response = response_with(
            ESTABLISHED,
            ACCEPTED,
            tree!({"Created Bridge/Router Info": infos}),
        );
        let path = format!("/pfcp/Created Bridge~1Router Info/{nth}/Port Number");
        let missing = DeviationKind::ConditionalMissing { ie_type: 196 };
        assert!(
            more(&response, &known).contains(&(path.clone(), "Table 7.5.3.6-1", missing)),
            "{:?}",
            more(&response, &known)
        );
        let tree = response.to_tree();
        assert!(paths::select(&tree, &path).is_ok_and(|at| at.is_empty()));
    }
}
