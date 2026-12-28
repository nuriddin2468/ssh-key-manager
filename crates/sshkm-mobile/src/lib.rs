//! The phone app's bridge to the core of SSH Key Manager.
//!
//! The Android app (`mobile/android`) is Kotlin; whatever it does with the
//! vault, sync and SSH goes through this crate to `sshkm-core`, built without
//! the features only computers use. [UniFFI] writes the Kotlin side from what
//! is exported here: records, enums, errors and functions. The API grows with
//! the steps of `docs/mobile.md`: the core's version, the vault's password
//! generator, the vault on the phone ([`PhoneVault`]), autofill in other apps
//! ([`PhoneVault::autofill_matches`]), the hosts it carries ([`HostStore`]),
//! SSH ([`ssh`]), and the phone as one of the user's devices
//! ([`PhoneDevice`]), and its own update check ([`read_app_update`]).
//!
//! Secrets cross the bridge one at a time, when the user asks for them, and
//! are never logged.
//!
//! [UniFFI]: https://mozilla.github.io/uniffi-rs/

// Everything here is under the workspace's `forbid(unsafe_code)`: the
// `unsafe` in what UniFFI's macros generate is theirs, and rustc doesn't
// report the lint inside another crate's macro output. Hand-written `unsafe`
// fails to build.
mod device;
mod error;
mod generator;
mod hosts;
mod scaffolding;
pub mod ssh;
#[cfg(any(test, feature = "test-server"))]
mod test_server;
mod update;
mod vault;

pub use device::{
    Answer, Authorization, AutoNext, AutoNote, CodeKind, ConflictField, ConversationUi, Counts,
    DeviceKnown, DeviceWaits, Failure, FoundDevice, FoundService, HostConflict, KeyNote,
    LocalNetwork, LossAhead, LossAnswer, LossQuestion, LostDevice, LostKey, MyDevice, OnlyHere,
    OnlyHereKind, PairingEnd, PhoneDevice, RemovedDevice, Retirement, RiskyEnvironment, RiskyHost,
    RiskyVariable, ScannedCode, Step, SyncChoices, SyncEnd, SyncReport, SyncReview, SyncUi,
    ThereReport, VaultItem, VaultItemConflict, VaultItemKind, VaultNotSynced, new_device_key,
    read_code,
};
pub use error::CoreError;
pub use generator::{PasswordOptions, PasswordStrength, generate_password, password_strength};
pub use hosts::{CarriedHosts, GitSite, HostStore, HostsWrite};
pub use scaffolding::core_version;
// The tag UniFFI's generated code names as `crate::UniFfiTag`.
pub use scaffolding::UniFfiTag;
pub use update::{
    AppUpdate, ChangeKind, MANIFEST_MAX_BYTES, UpdateChange, UpdateNotes, read_app_update,
};
pub use vault::{
    AllowedApp, AppTrust, DeviceUnlockKey, EnvPart, EnvProject, EnvSection, EnvVariableInfo,
    Environment, EnvironmentDetail, FillCheck, FillIdentity, FillMatches, FillOffer, FillRefusal,
    FillRequester, FillService, FillTarget, FillValues, Login, LoginDetail, LoginInput, OtpCode,
    PhoneVault, ProjectLabel, ReceivedVault, ServerLogin, ServiceMatches, VaultInfo, VaultStatus,
};
