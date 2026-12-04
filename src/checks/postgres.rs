//! Ephemeral Postgres check. (Implementation in progress.)

use anyhow::{bail, Result};

use super::Ctx;
use crate::policy::PostgresCheck;

pub fn run(_pg: &PostgresCheck, _ctx: &Ctx) -> Result<String> {
    bail!("postgres check not implemented yet")
}
