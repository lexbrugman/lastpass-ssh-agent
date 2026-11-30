//! In-memory fake vault for tests.

use std::collections::HashMap;
use std::sync::Mutex;

use super::*;

#[derive(Default)]
pub struct MockLpass {
    pub logged_in: bool,
    /// (item id, field name) -> value. Items appear by having fields.
    pub fields: HashMap<(String, String), Vec<u8>>,
    pub items: Vec<ItemSummary>,
    /// Item ids that fail with a generic lpass error on any access.
    pub broken_items: Vec<String>,
    /// (item id, field) pairs that fail on access.
    pub broken_fields: Vec<(String, String)>,
    /// (item id, field) pairs that report the vault as shut.
    pub logged_out_fields: Vec<(String, String)>,
    /// (item id, field) pairs that report the vault as locked to a call
    /// that may not ask, and answer one that may — a vault that is shut,
    /// and opens for the master password.
    pub locked_fields: Vec<(String, String)>,
    /// (item id, field) pairs the item simply does not have.
    pub absent_fields: Vec<(String, String)>,
    /// Every (item, field, access) fetched, for assertions on what was
    /// touched, and how.
    pub fetch_log: Mutex<Vec<(String, String, Access)>>,
}

impl MockLpass {
    pub fn logged_in() -> Self {
        Self {
            logged_in: true,
            ..Self::default()
        }
    }

    pub fn with_field(mut self, item: &str, field: &str, value: &[u8]) -> Self {
        self.fields
            .insert((item.into(), field.into()), value.to_vec());
        self
    }

    /// An SSH Key item holding the ed25519 fixture, both halves.
    pub fn with_ed25519(self, item: &str) -> Self {
        use crate::testutil::fixtures::{ED25519, ED25519_PUB};
        self.with_field(item, "Public Key", ED25519_PUB.as_bytes())
            .with_field(item, "Private Key", ED25519.as_bytes())
    }

    /// An SSH Key item holding only the ed25519 fixture's public half —
    /// enough to be served, not to sign.
    pub fn with_ed25519_public(self, item: &str) -> Self {
        self.with_field(
            item,
            "Public Key",
            crate::testutil::fixtures::ED25519_PUB.as_bytes(),
        )
    }

    pub fn with_broken_item(mut self, item: &str) -> Self {
        self.broken_items.push(item.into());
        self
    }

    /// As a vault whose key has expired: this field reports not-logged-in
    /// while the rest of the client still works.
    pub fn with_logged_out_field(mut self, item: &str, field: &str) -> Self {
        self.logged_out_fields.push((item.into(), field.into()));
        self
    }

    /// As a vault that is locked for this field until the master password
    /// is fed: what the agent's quiet client sees.
    pub fn with_locked_field(mut self, item: &str, field: &str) -> Self {
        self.locked_fields.push((item.into(), field.into()));
        self
    }

    pub fn with_broken_field(mut self, item: &str, field: &str) -> Self {
        self.broken_fields.push((item.into(), field.into()));
        self
    }

    pub fn with_absent_field(mut self, item: &str, field: &str) -> Self {
        self.absent_fields.push((item.into(), field.into()));
        self
    }
}

/// Whether `list` names this item's field.
fn lists(list: &[(String, String)], item: &str, field: &str) -> bool {
    list.iter().any(|(id, f)| id == item && f == field)
}

#[async_trait::async_trait]
impl LpassClient for MockLpass {
    async fn show_field(
        &self,
        item_id: &str,
        field: &str,
        access: Access,
    ) -> Result<Zeroizing<Vec<u8>>, LpassError> {
        self.fetch_log
            .lock()
            .unwrap()
            .push((item_id.into(), field.into(), access));
        if !self.logged_in {
            return Err(LpassError::NotLoggedIn);
        }
        if lists(&self.logged_out_fields, item_id, field) {
            return Err(LpassError::NotLoggedIn);
        }
        if lists(&self.locked_fields, item_id, field) && access != Access::Asking {
            return Err(LpassError::Locked);
        }
        if lists(&self.absent_fields, item_id, field) {
            return Err(LpassError::FieldNotFound {
                item: item_id.into(),
                field: field.into(),
            });
        }
        if self.broken_items.iter().any(|id| id == item_id)
            || lists(&self.broken_fields, item_id, field)
        {
            return Err(LpassError::CommandFailed {
                code: Some(1),
                stderr: "mock: broken item".into(),
            });
        }
        let key = (item_id.to_string(), field.to_string());
        match self.fields.get(&key) {
            Some(value) => Ok(Zeroizing::new(value.clone())),
            // Item exists (has other fields) -> lpass yields empty output;
            // completely unknown item -> not found.
            None if self.fields.keys().any(|(id, _)| id == item_id) => {
                Ok(Zeroizing::new(Vec::new()))
            }
            None => Err(LpassError::ItemNotFound(item_id.into())),
        }
    }

    async fn ls(&self, _access: Access) -> Result<Vec<ItemSummary>, LpassError> {
        if !self.logged_in {
            return Err(LpassError::NotLoggedIn);
        }
        Ok(self.items.clone())
    }
}
