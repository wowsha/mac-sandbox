//! macsandbox launcher library.
//!
//! Milestone M3: the GUI-first launcher and first-run setup wizard. Pure logic
//! lives in [`model`] (settings data model, validation, free-space and CPU-budget
//! rules, data-root layout, sandbox folders, usage scanning), [`settings`]
//! (TOML persistence at an injected config path) and [`sys`] (host probes and OS
//! actions). [`app`] is the egui/eframe front end and `main.rs` is a thin entry point.

pub mod app;
pub mod model;
pub mod settings;
pub mod sys;
