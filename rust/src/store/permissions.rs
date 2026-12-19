//! Permission sets and roles, as the C code had them.

use rusqlite::params;

use crate::store::{Error, now_epoch, PUBKEY_SIZE, Result, Store};

pub const PERMISSION_SEND_MESSAGE: u64 = 1 << 0;

pub const PERMISSION_READ_MESSAGE: u64 = 1 << 1;

pub const PERMISSION_DELETE_MESSAGE: u64 = 1 << 2;

pub const PERMISSION_EDIT_MESSAGE: u64 = 1 << 3;

pub const PERMISSION_FORWARD_MESSAGE: u64 = 1 << 4;

pub const PERMISSION_SEND_EMERGENCY: u64 = 1 << 5;

pub const PERMISSION_CREATE_GROUP: u64 = 1 << 16;

pub const PERMISSION_DELETE_GROUP: u64 = 1 << 17;

pub const PERMISSION_EDIT_GROUP: u64 = 1 << 18;

pub const PERMISSION_INVITE_USERS: u64 = 1 << 19;

pub const PERMISSION_REMOVE_USERS: u64 = 1 << 20;

pub const PERMISSION_APPROVE_MEMBERS: u64 = 1 << 21;

pub const PERMISSION_MODERATE_GROUP: u64 = 1 << 22;

pub const PERMISSION_VIEW_STATUS: u64 = 1 << 32;

pub const PERMISSION_VIEW_LOCATION: u64 = 1 << 33;

pub const PERMISSION_TRACK_LOCATION: u64 = 1 << 34;

pub const PERMISSION_MANAGE_CONTACTS: u64 = 1 << 35;

pub const PERMISSION_APPROVE_CONTACTS: u64 = 1 << 36;

pub const PERMISSION_MONITOR_ACTIVITY: u64 = 1 << 37;

pub const PERMISSION_SET_BOUNDARIES: u64 = 1 << 38;

pub const PERMISSION_SET_CONTROLS: u64 = 1 << 48;

pub const PERMISSION_VIEW_CONTROLS: u64 = 1 << 49;

pub const PERMISSION_SET_CONTENT_FILTERS: u64 = 1 << 50;

pub const PERMISSION_VIEW_CONTENT_FILTERS: u64 = 1 << 51;

pub const PERMISSION_MANAGE_ROLES: u64 = 1 << 52;

pub const PERMISSION_VIEW_LOGS: u64 = 1 << 53;

pub const PERMISSION_MANAGE_SETTINGS: u64 = 1 << 54;

pub const PERMISSION_VIEW_SETTINGS: u64 = 1 << 55;

pub const CONDITION_ALWAYS: u64 = 1 << 0;

pub const CONDITION_TIME_RESTRICTED: u64 = 1 << 1;

pub const CONDITION_APPROVAL_REQUIRED: u64 = 1 << 2;

pub const CONDITION_EMERGENCY_ONLY: u64 = 1 << 3;

/// `permission_scope_t` from `permission.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionScope {
    SelfScope = 0,
    Direct = 1,
    PrimaryGroup = 2,
    ExtendedGroup = 3,
    ContactGroup = 4,
    Community = 5,
    Organization = 6,
    Global = 7,
    SupervisedUsers = 8,
    PeerUsers = 9,
}

impl PermissionScope {
    /// Scope bitmask bit (`1 << scope` in C).
    pub fn bit(self) -> u32 {
        1u32 << (self as u32)
    }
}

/// C `PermissionSet`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PermissionSet {
    pub permissions: u64,
    pub scopes: u32,
    pub conditions: u64,
    pub time_start: u64,
    pub time_end: u64,
}

/// C `Role`. `permission_set_count` is `permission_sets.len()`;
/// the C `created/modified_timestamp` are always 0 for DB-loaded
/// roles ("Not stored in DB" in `permissions.c`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Role {
    pub role_name: String,
    pub permission_sets: Vec<PermissionSet>,
    pub created_timestamp: u64,
    pub modified_timestamp: u64,
}

/// `is_permission_set_active` from `permission.c`.
pub fn is_permission_set_active(set: &PermissionSet, current_time: u64) -> bool {
    if set.conditions & CONDITION_TIME_RESTRICTED == 0 {
        return true;
    }
    if set.time_start > 0 && current_time < set.time_start {
        return false;
    }
    if set.time_end > 0 && current_time > set.time_end {
        return false;
    }
    true
}

/// `has_permission_in_scope` from `permission.c`, over a set list.
pub fn has_permission_in_scope(
    sets: &[PermissionSet],
    permission: u64,
    scope: PermissionScope,
    current_time: u64,
) -> bool {
    sets.iter().any(|s| {
        s.permissions & permission != 0
            && s.scopes & scope.bit() != 0
            && is_permission_set_active(s, current_time)
    })
}

/// `SQL_SELECT_USER_BY_PUBKEY` (`schema.c`).
pub const SQL_SELECT_USER_BY_PUBKEY: &str =
    "SELECT id, pubkey, username, age, created_at, updated_at, is_active FROM users WHERE pubkey = ?;";

/// `SQL_SELECT_USER_ROLES` (`schema.c`).
pub const SQL_SELECT_USER_ROLES: &str = "SELECT ur.id, ur.user_id, ur.role_id, ur.assigned_at, ur.assigned_by_user_id, r.name as role_name FROM user_roles ur JOIN roles r ON ur.role_id = r.id WHERE ur.user_id = ? AND ur.is_active = 1;";

/// `SQL_SELECT_ROLE_PERMISSIONS` (`schema.c`).
pub const SQL_SELECT_ROLE_PERMISSIONS: &str = "SELECT rp.id, rp.role_id, rp.permission_id, rp.granted_at, rp.granted_by_user_id, rp.scope_flags, rp.condition_flags, rp.time_start, rp.time_end, p.name as permission_name, p.permission_flags, p.category FROM role_permissions rp JOIN permissions p ON rp.permission_id = p.id WHERE rp.role_id = ? AND rp.is_active = 1;";

/// `SQL_INSERT_ROLE_PERMISSION` (`schema.c`).
pub const SQL_INSERT_ROLE_PERMISSION: &str = "INSERT OR REPLACE INTO role_permissions (role_id, permission_id, granted_by_user_id, scope_flags, condition_flags, time_start, time_end) VALUES (?, ?, ?, ?, ?, ?, ?);";

impl Store {
    /// `load_role_permission_sets`: permission rows of a role,
    /// grouped by (scope, conditions, time window) with permission
    /// flags OR-ed together, in first-seen group order, as in C.
    pub fn load_role_permission_sets(&self, role_id: i64) -> Result<Vec<PermissionSet>> {
        let mut stmt = self.conn.prepare(SQL_SELECT_ROLE_PERMISSIONS)?;
        let mut rows = stmt.query(params![role_id])?;
        // (scope_flags, condition_flags, time_start, time_end, combined)
        let mut groups: Vec<(u32, u64, u64, u64, u64)> = Vec::new();
        while let Some(row) = rows.next()? {
            // Column indexes follow SQL_SELECT_ROLE_PERMISSIONS.
            let scope_flags = row.get::<_, i64>(5)? as u32;
            let condition_flags = row.get::<_, i64>(6)? as u64;
            let time_start = row.get::<_, Option<i64>>(7)?.unwrap_or(0) as u64;
            let time_end = row.get::<_, Option<i64>>(8)?.unwrap_or(0) as u64;
            let permission_flags = row.get::<_, i64>(10)? as u64;
            match groups.iter_mut().find(|g| {
                g.0 == scope_flags
                    && g.1 == condition_flags
                    && g.2 == time_start
                    && g.3 == time_end
            }) {
                Some(g) => g.4 |= permission_flags,
                None => {
                    if groups.len() >= 32 {
                        return Err(Error::TooManyPermissionGroups);
                    }
                    groups.push((
                        scope_flags,
                        condition_flags,
                        time_start,
                        time_end,
                        permission_flags,
                    ));
                }
            }
        }
        drop(rows);
        drop(stmt);
        Ok(groups
            .into_iter()
            .map(|(scopes, conditions, time_start, time_end, permissions)| PermissionSet {
                permissions,
                scopes,
                conditions,
                time_start,
                time_end,
            })
            .collect())
    }

    /// `load_user_roles`: empty vector for an unknown user (C returns
    /// success with count 0). At most 32 roles, as in C. The C code
    /// keeps `role_name` pointers into the finalized statement
    /// (use-after-finalize); here names are owned copies.
    pub fn load_user_roles(&self, user_pubkey: &[u8; PUBKEY_SIZE]) -> Result<Vec<Role>> {
        let user_id = match self.user_id_by_pubkey(user_pubkey)? {
            Some(id) => id,
            None => return Ok(Vec::new()),
        };
        let mut stmt = self.conn.prepare(SQL_SELECT_USER_ROLES)?;
        let rows = stmt.query_map(params![user_id], |row| {
            Ok((row.get::<_, i64>(2)?, row.get::<_, String>(5)?))
        })?;
        let mut role_refs: Vec<(i64, String)> = Vec::new();
        for r in rows {
            role_refs.push(r?);
            if role_refs.len() >= 32 {
                break;
            }
        }
        drop(stmt);
        let mut roles = Vec::new();
        for (role_id, role_name) in role_refs {
            let sets = self.load_role_permission_sets(role_id)?;
            roles.push(Role {
                role_name,
                permission_sets: sets,
                created_timestamp: 0,
                modified_timestamp: 0,
            });
        }
        Ok(roles)
    }

    /// `check_user_permission`: true when any permission set of any
    /// of the user's roles grants `permission` in `scope` and is
    /// active now. Like the C `bool` function, errors read as false.
    pub fn check_user_permission(
        &self,
        user_pubkey: &[u8; PUBKEY_SIZE],
        permission: u64,
        scope: PermissionScope,
    ) -> bool {
        let roles = match self.load_user_roles(user_pubkey) {
            Ok(r) => r,
            Err(_) => return false,
        };
        let now = now_epoch();
        roles
            .iter()
            .any(|r| has_permission_in_scope(&r.permission_sets, permission, scope, now))
    }
}
