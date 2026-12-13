pub mod config;
pub mod core_binary;
pub mod dpapi;
pub mod env_check;
pub mod global_rules;
pub mod helper_proto;
pub mod mihomo;
pub mod parser;
pub mod providers;
mod rule_bundle;
pub mod singbox;
pub mod win_net;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "android")]
mod android;
#[cfg(target_os = "android")]
pub use android::finish_activity;
