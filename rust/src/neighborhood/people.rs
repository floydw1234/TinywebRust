//! Who the member families say lives with them, right now.
//!
//! A neighborhood stores which families are in it and nothing else about
//! them: not what they are called, nor who is in them (William, Dec 22,
//! 2026). Whenever it needs to know it asks the family: directly when that family lives on
//! this box, else over HTTPS on the family's own box
//! ([`crate::neighborhood::boxes::ask_family`]). The answers live in
//! memory, for seconds. They are never written to the database and never
//! passed on to another box.
//!
//! [`ask_families`] does the asking and must run without the store
//! locked. It runs before each request to a neighborhood and during sync;
//! the lookups below then read what the families just said. A family that
//! cannot be reached is not the same as someone who does not live there:
//! [`Store::has_unreachable_family`] tells the two apart.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;

use crate::devices::tables::DeviceEntry;
use crate::family::tables::{FamilyAnswer, FamilyPerson, HouseholdMemberRole};
use crate::hex_encode;
use crate::hood_homes::HoodHomeStores;
use crate::store::{DatasetKind, Result, Store, PUBKEY_SIZE};

type Key = [u8; PUBKEY_SIZE];

/// An answer this recent is not asked for again.
const FRESH: Duration = Duration::from_secs(10);
/// How long an answer counts while the family's box does not reply.
const USABLE: Duration = Duration::from_secs(60);
/// A box that did not answer is left alone this long.
const RETRY: Duration = Duration::from_secs(15);

#[derive(Default)]
struct Answer {
    said: FamilyAnswer,
    answered: Option<Instant>,
    asked: Option<Instant>,
}

impl Answer {
    fn usable(&self) -> bool {
        self.answered.is_some_and(|at| at.elapsed() <= USABLE)
    }

    fn due(&self) -> bool {
        let wait = if self.answered == self.asked { FRESH } else { RETRY };
        self.asked.is_none_or(|at| at.elapsed() >= wait)
    }

    fn person(&self, key: &Key) -> Option<&FamilyPerson> {
        self.said.people.iter().find(|p| p.member_pubkey == *key)
    }
}

/// What each member family last said, by its founder.
#[derive(Default)]
pub(crate) struct Answers {
    by_family: RefCell<BTreeMap<Key, Answer>>,
    /// Held while asking, so requests that arrive together ask once.
    asking: Arc<Mutex<()>>,
}

impl Store {
    /// `family`'s own box, or its home store here, just said this.
    pub(crate) fn family_answered(&self, family: &Key, said: FamilyAnswer) {
        let now = Some(Instant::now());
        self.answers
            .by_family
            .borrow_mut()
            .insert(*family, Answer { said, answered: now, asked: now });
    }

    /// `family` was asked and did not answer.
    pub(crate) fn family_did_not_answer(&self, family: &Key) {
        self.answers.by_family.borrow_mut().entry(*family).or_default().asked = Some(Instant::now());
    }

    pub(crate) fn family_forget(&self, family: &Key) {
        self.answers.by_family.borrow_mut().remove(family);
    }

    /// The founders of the families that are in this neighborhood now.
    pub(crate) fn active_families(&self) -> Result<Vec<Key>> {
        Ok(self
            .neighborhood_members_list()?
            .into_iter()
            .filter(|row| row.status == "active")
            .map(|row| row.household_founder_pubkey)
            .collect())
    }

    /// Everyone in `family`, or `None` while it cannot be reached.
    pub(crate) fn people_in_family(&self, family: &Key) -> Option<Vec<FamilyPerson>> {
        let answers = self.answers.by_family.borrow();
        answers.get(family).filter(|a| a.usable()).map(|a| a.said.people.clone())
    }

    /// What `family` calls itself. While its box is off this is what it last
    /// said; `None` if it has said nothing since this box started.
    pub(crate) fn family_name(&self, family: &Key) -> Option<String> {
        let answers = self.answers.by_family.borrow();
        answers.get(family).map(|a| a.said.name.clone()).filter(|name| !name.is_empty())
    }

    /// Everyone in the member families and what their family calls them, by
    /// name. Names only: a family whose box is off keeps the ones it last
    /// gave, and being listed here lets nobody in.
    pub(crate) fn neighbors(&self) -> Result<Vec<(Key, String)>> {
        let families = self.active_families()?;
        let answers = self.answers.by_family.borrow();
        let mut named: BTreeMap<Key, String> = BTreeMap::new();
        for family in &families {
            for person in answers.get(family).into_iter().flat_map(|a| &a.said.people) {
                // Only their own family names a founder.
                if person.member_pubkey == *family || !families.contains(&person.member_pubkey) {
                    named.entry(person.member_pubkey).or_insert_with(|| person.name.clone());
                }
            }
        }
        let mut neighbors: Vec<(Key, String)> = named.into_iter().collect();
        neighbors.sort_by(|a, b| a.1.cmp(&b.1));
        Ok(neighbors)
    }

    /// `key`'s role in `family`; `None` when they do not live there or the
    /// family cannot be reached. The founder is who the reference names.
    pub(crate) fn role_in_family(&self, family: &Key, key: &Key) -> Option<HouseholdMemberRole> {
        if family == key {
            return Some(HouseholdMemberRole::Founder);
        }
        let answers = self.answers.by_family.borrow();
        let role = answers.get(family).filter(|a| a.usable())?.person(key)?.role;
        // Only the reference names a founder.
        Some(if role == HouseholdMemberRole::Founder { HouseholdMemberRole::SuperUser } else { role })
    }

    /// The member families `key` lives in. A founder belongs to the family
    /// they founded, whatever another family says.
    pub(crate) fn families_of(&self, key: &Key) -> Result<Vec<Key>> {
        let families = self.active_families()?;
        if families.contains(key) {
            return Ok(vec![*key]);
        }
        Ok(families.into_iter().filter(|family| self.role_in_family(family, key).is_some()).collect())
    }

    /// Whether someone unknown here may only be unknown because their
    /// family's box is off.
    pub(crate) fn has_unreachable_family(&self) -> Result<bool> {
        let families = self.active_families()?;
        let answers = self.answers.by_family.borrow();
        Ok(families.iter().any(|family| !answers.get(family).is_some_and(Answer::usable)))
    }

    /// Whether `key` may live in a family that cannot be reached: it said
    /// so when last heard from, or has not been heard from at all.
    pub(crate) fn may_be_out_of_reach(&self, key: &Key) -> Result<bool> {
        let families = self.active_families()?;
        let answers = self.answers.by_family.borrow();
        Ok(families.iter().any(|family| match answers.get(family) {
            Some(answer) if answer.usable() => false,
            Some(answer) if answer.answered.is_some() => answer.person(key).is_some(),
            _ => true,
        }))
    }

    /// The devices that act for `key`, as their family says.
    ///
    /// A device certificate signed by the person proves itself. One blessed
    /// by a backup key proves only that the family vouches for that key, so
    /// it counts only if every family they live in says the same: no family
    /// can add a device to someone in another one.
    pub(crate) fn neighbor_devices(&self, key: &Key) -> Result<Vec<DeviceEntry>> {
        let families = self.families_of(key)?;
        let answers = self.answers.by_family.borrow();
        let said: Vec<&[DeviceEntry]> = families
            .iter()
            .filter_map(|family| answers.get(family).filter(|a| a.usable())?.person(key))
            .map(|person| person.devices.as_slice())
            .collect();
        let mut devices: Vec<DeviceEntry> = Vec::new();
        for device in said.iter().copied().flatten() {
            let agreed = device.backup_pubkey.is_none()
                || said.iter().all(|list| {
                    list.iter().any(|d| {
                        d.device_pubkey == device.device_pubkey && d.backup_pubkey == device.backup_pubkey
                    })
                });
            if agreed && !devices.iter().any(|d| d.device_pubkey == device.device_pubkey) {
                devices.push(device.clone());
            }
        }
        devices.sort_by_key(|d| (d.issued_at, d.device_pubkey));
        Ok(devices)
    }

    /// The phones taken off `key`, as their families say. One that still
    /// acts for them in another of their families is not among them.
    pub(crate) fn neighbor_phones_taken_off(&self, key: &Key) -> Result<Vec<(Key, u64)>> {
        let still_theirs = self.neighbor_devices(key)?;
        let families = self.families_of(key)?;
        let answers = self.answers.by_family.borrow();
        Ok(families
            .iter()
            .filter_map(|family| answers.get(family).filter(|a| a.usable())?.person(key))
            .flat_map(|person| person.taken_off.iter().copied())
            .filter(|(phone, _)| !still_theirs.iter().any(|d| d.device_pubkey == *phone))
            .collect())
    }

    /// Whose device this is, among the people of the member families.
    pub(crate) fn neighbor_with_device(&self, device: &Key) -> Result<Option<Key>> {
        let mut people: Vec<Key> = Vec::new();
        {
            let answers = self.answers.by_family.borrow();
            for person in answers.values().filter(|a| a.usable()).flat_map(|a| &a.said.people) {
                if person.devices.iter().any(|d| d.device_pubkey == *device) {
                    people.push(person.member_pubkey);
                }
            }
        }
        for person in people {
            if self.neighbor_devices(&person)?.iter().any(|d| d.device_pubkey == *device) {
                return Ok(Some(person));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
impl Store {
    /// Test fixture: `founder`'s family answers that it is them and
    /// `members`, plain users, with the devices `certs` name.
    pub(crate) fn family_says(
        &self,
        founder: &Key,
        members: &[Key],
        certs: &[&crate::proto::DeviceCertificate],
    ) {
        let home = Store::open_in_memory().unwrap();
        home.init_schema().unwrap();
        home.user_register_with_role(founder, "Founder", HouseholdMemberRole::Founder).unwrap();
        for member in members {
            home.user_register_with_role(member, "Member", HouseholdMemberRole::User).unwrap();
        }
        for cert in certs {
            home.device_add(cert, cert.issued_at).unwrap();
        }
        self.family_answered(founder, home.family_answer().unwrap());
    }

    /// Everything said or asked so far was `by` longer ago.
    pub(crate) fn answers_age(&self, by: Duration) {
        for answer in self.answers.by_family.borrow_mut().values_mut() {
            for at in [&mut answer.answered, &mut answer.asked].into_iter().flatten() {
                *at -= by;
            }
        }
    }
}

/// Ask the member families of this neighborhood about themselves, unless
/// they just said. Never call it with the store locked: it may wait for
/// other boxes. Does nothing for a family's own dataset.
pub(crate) fn ask_families(store: &Mutex<Store>, homes: &HoodHomeStores, node: Option<&(Key, SigningKey)>) {
    let (families, asking) = {
        let hood = crate::store::lock_store(store);
        if hood.dataset_kind() != DatasetKind::Neighborhood {
            return;
        }
        match hood.active_families() {
            Ok(families) => (families, hood.answers.asking.clone()),
            Err(e) => {
                eprintln!("neighborhood people: reading the families failed: {e}");
                return;
            }
        }
    };
    let mut elsewhere = Vec::new();
    for family in families {
        let Some((home, _)) = homes.get(&family) else {
            elsewhere.push(family);
            continue;
        };
        let said = crate::store::lock_store(&home).family_answer();
        let hood = crate::store::lock_store(store);
        match said {
            Ok(said) => hood.family_answered(&family, said),
            Err(e) => {
                eprintln!("neighborhood people: reading family {} failed: {e}", hex_encode(&family));
                hood.family_did_not_answer(&family);
            }
        }
    }
    let due = |families: &[Key]| -> Vec<Key> {
        let hood = crate::store::lock_store(store);
        let answers = hood.answers.by_family.borrow();
        families.iter().filter(|f| answers.get(*f).is_none_or(Answer::due)).copied().collect()
    };
    if due(&elsewhere).is_empty() {
        return;
    }
    let _asking = asking.lock().unwrap_or_else(|e| e.into_inner());
    // Whoever held it may have asked already.
    let due = due(&elsewhere);
    std::thread::scope(|scope| {
        for family in &due {
            scope.spawn(move || {
                let said = match node {
                    Some(node) => crate::neighborhood::boxes::ask_family(store, node, family),
                    None => Err("this box has no node key".to_string()),
                };
                let hood = crate::store::lock_store(store);
                match said {
                    Ok(said) => hood.family_answered(family, said),
                    Err(e) => {
                        eprintln!("neighborhood people: family {} did not answer: {e}", hex_encode(family));
                        hood.family_did_not_answer(family);
                    }
                }
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hood_of(families: &[Key]) -> Store {
        let mut hood = Store::open_in_memory().unwrap();
        hood.init_schema().unwrap();
        hood.set_dataset_kind(DatasetKind::Neighborhood);
        for family in families {
            hood.seed_active_member(family, &families[0], 100);
        }
        hood
    }

    fn device(member: Key, device: u8, backup: Option<u8>) -> DeviceEntry {
        DeviceEntry {
            member_pubkey: member,
            device_pubkey: [device; PUBKEY_SIZE],
            label: "phone".to_string(),
            cert: Vec::new(),
            cert_hash: [0; 32],
            status: crate::devices::tables::DeviceStatus::Active,
            issued_at: 100,
            expires_at: 0,
            revoked_at: None,
            created_at: 100,
            updated_at: 100,
            backup_pubkey: backup.map(|b| [b; PUBKEY_SIZE]),
        }
    }

    /// A family says who lives in it. What it says of someone in another
    /// family gives it nothing over them.
    #[test]
    fn a_family_speaks_only_for_its_own() {
        let (one, two, shared) = ([1; PUBKEY_SIZE], [2; PUBKEY_SIZE], [3; PUBKEY_SIZE]);
        let hood = hood_of(&[one, two]);
        let person = |key: Key, role, devices| FamilyPerson { member_pubkey: key, name: "Someone".to_string(), role, devices, taken_off: Vec::new() };
        let says = |people| FamilyAnswer { name: "Family".to_string(), people };
        let user = HouseholdMemberRole::User;
        hood.family_answered(&one, says(vec![
            person(one, HouseholdMemberRole::Founder, vec![device(one, 11, None)]),
            person(shared, user, vec![device(shared, 31, Some(9)), device(shared, 32, None)]),
        ]));
        let devices = |key: &Key| -> Vec<u8> {
            hood.neighbor_devices(key).unwrap().iter().map(|d| d.device_pubkey[0]).collect()
        };
        assert_eq!(devices(&shared), [31, 32]);

        // `two` claims `one`'s founder, and a phone for them and for `shared`
        // that only a backup key it names stands behind.
        hood.family_answered(&two, says(vec![
            person(two, HouseholdMemberRole::Founder, Vec::new()),
            person(one, user, vec![device(one, 66, Some(6))]),
            person(shared, HouseholdMemberRole::Founder, vec![device(shared, 67, Some(6)), device(shared, 33, None)]),
        ]));
        assert_eq!(hood.families_of(&one).unwrap(), [one]);
        assert_eq!(devices(&one), [11]);
        assert_eq!(hood.neighbor_with_device(&[66; PUBKEY_SIZE]).unwrap(), None);
        assert_eq!(devices(&shared), [32, 33], "both must name a backup-blessed phone");
        assert_eq!(hood.neighbor_with_device(&[33; PUBKEY_SIZE]).unwrap(), Some(shared));
        assert_eq!(hood.role_in_family(&two, &shared), Some(HouseholdMemberRole::SuperUser));
        assert_eq!(hood.role_in_family(&one, &shared), Some(user));
    }

    /// Names are asked for like everything else, so a new one is there at
    /// the next answer, and a box that is off keeps its last.
    #[test]
    fn names_are_what_the_family_last_said() {
        let (one, two, child) = ([1; PUBKEY_SIZE], [2; PUBKEY_SIZE], [3; PUBKEY_SIZE]);
        let hood = hood_of(&[one, two]);
        assert_eq!(hood.family_name(&two), None);
        let person = |key: Key, name: &str| FamilyPerson {
            member_pubkey: key,
            name: name.to_string(),
            role: HouseholdMemberRole::User,
            devices: Vec::new(),
            taken_off: Vec::new(),
        };
        let says = |name: &str, people| FamilyAnswer { name: name.to_string(), people };
        let neighbors = || -> Vec<(u8, String)> {
            hood.neighbors().unwrap().into_iter().map(|(key, name)| (key[0], name)).collect()
        };
        hood.family_answered(&one, says("Oaks", vec![person(one, "Ann"), person(two, "Not Bob")]));
        hood.family_answered(&two, says("Elms", vec![person(two, "Bob"), person(child, "Kim")]));
        assert_eq!(hood.family_name(&two).as_deref(), Some("Elms"));
        let named = |n: &[(u8, &str)]| -> Vec<(u8, String)> { n.iter().map(|(k, s)| (*k, s.to_string())).collect() };
        assert_eq!(neighbors(), named(&[(1, "Ann"), (2, "Bob"), (3, "Kim")]), "no family names another's founder");

        hood.family_answered(&two, says("The Elms", vec![person(two, "Robert")]));
        assert_eq!(hood.family_name(&two).as_deref(), Some("The Elms"));
        assert_eq!(neighbors(), named(&[(1, "Ann"), (2, "Robert")]));
        hood.answers_age(USABLE + FRESH);
        hood.family_did_not_answer(&two);
        assert_eq!(hood.family_name(&two).as_deref(), Some("The Elms"));
        assert_eq!(neighbors(), named(&[(1, "Ann"), (2, "Robert")]));
        hood.family_forget(&two);
        assert_eq!(hood.family_name(&two), None);
    }

    #[test]
    fn not_answering_is_not_an_answer() {
        let (one, two, child) = ([1; PUBKEY_SIZE], [2; PUBKEY_SIZE], [3; PUBKEY_SIZE]);
        let hood = hood_of(&[one, two]);
        hood.family_says(&one, &[], &[]);
        assert!(hood.may_be_out_of_reach(&child).unwrap(), "two has never been heard from");
        hood.family_says(&two, &[child], &[]);
        assert!(!hood.has_unreachable_family().unwrap());

        hood.answers_age(FRESH);
        hood.family_did_not_answer(&two);
        assert_eq!(hood.role_in_family(&two, &child), Some(HouseholdMemberRole::User), "its last word stands");
        hood.answers_age(USABLE);
        hood.family_says(&one, &[], &[]);
        assert_eq!(hood.role_in_family(&two, &child), None);
        assert!(hood.has_unreachable_family().unwrap());
        assert!(hood.may_be_out_of_reach(&child).unwrap());
        assert!(!hood.may_be_out_of_reach(&[4; PUBKEY_SIZE]).unwrap(), "two never named them");
        hood.family_says(&two, &[], &[]);
        assert!(!hood.may_be_out_of_reach(&child).unwrap(), "now it says they left");
    }
}
