use super::*;

#[test]
fn each_type_and_table_has_one_owner() {
    let mut types: Vec<u32> = kinds().map(|k| k.rules().content_type).collect();
    let mut tables: Vec<&str> = kinds().map(|k| k.rules().table).collect();
    let count = types.len();
    types.sort();
    types.dedup();
    tables.sort();
    tables.dedup();
    assert_eq!(types.len(), count);
    assert_eq!(tables.len(), count);
}

#[test]
fn rules_do_not_contradict_each_other() {
    for rules in kinds().map(|k| k.rules()) {
        assert!(
            !(rules.house_only && (rules.guests_may_submit || rules.guests_may_read)),
            "{}: guests only visit neighborhoods",
            rules.name
        );
        assert!(
            !rules.guests_may_submit || rules.guests_may_read,
            "{}: a guest can read what they may submit",
            rules.name
        );
    }
}

#[test]
fn an_unknown_type_has_no_owner() {
    assert!(kind(999).is_none());
}
