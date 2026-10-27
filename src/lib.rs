// Re-export public modules for integration tests and potential library use.
#![allow(
    clippy::too_many_arguments,
    clippy::type_complexity,
    clippy::should_implement_trait,
    dead_code
)]
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod args;
pub mod bloodhound;
pub mod creds;
pub mod db;
pub mod discovery;
pub mod exec;
pub mod finding;
pub mod hw;
pub mod kerberos;
pub mod ldap;
pub mod modes;
pub mod output;
pub mod recon;
pub mod report;
pub mod sarif;
pub mod smb;
