//! Generated glue crate — DO NOT EDIT. Regenerate with
//! `cargo xtask new-plugin`.
//!
//! The whole file is one macro invocation.

#![no_std]

rilu_plugin_sys::export_kext! {
    plugin = rilu_plugin_applealc::AppleALC,
    meta = rilu_plugin_applealc::PLUGIN_META,
    kmod_name = "dev.rilu.plugin.applealc"
}
