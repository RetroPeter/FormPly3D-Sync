//! The Rust client of FormPly3D Sync, used by FormPly3D (desktop, iPad, iPhone; channel
//! "design") and FormPly3D Vault (channel "vault"): end-to-end encryption (FPE1), a small HTTPS
//! client with certificate pinning, the sync API and folder sync.

pub mod client;
pub mod e2ee;
pub mod http;
#[cfg(feature = "app")]
pub mod session;
pub mod syncer;

pub use client::{Account, ApiError, Client, DESIGN, Item, Usage, info_has_channels};
pub use e2ee::Keys;
pub use syncer::{Report, Scope, SyncError, Syncer, unlock};
