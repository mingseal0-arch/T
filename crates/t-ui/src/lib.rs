mod app;
mod controls;
pub mod desktop;
mod drawing;
#[cfg(windows)]
mod file_dialog;
mod format;
mod globe;
mod icons;
mod panes;
mod profile_work;
mod screens;
mod theme;
mod window_plan;
#[cfg(windows)]
mod window_win;

#[cfg(windows)]
pub fn run_windows() -> std::process::ExitCode {
    use nsh_platform_windows::{AppOptions, AppSource, Root, run_app};
    let option = |flag: &str| std::env::args().any(|arg| arg.eq_ignore_ascii_case(flag));
    if option("--quit") {
        return if window_win::request_running_instance_quit() {
            std::process::ExitCode::SUCCESS
        } else {
            std::process::ExitCode::FAILURE
        };
    }
    window_win::enable_per_monitor_dpi_awareness();
    let Some(_instance) = window_win::acquire_single_instance(
        app::MAIN_WINDOW_TITLE,
        app::MINI_WINDOW_TITLE,
        option("--autostart"),
    ) else {
        return std::process::ExitCode::SUCCESS;
    };
    run_app(
        AppSource::Rust(Root::of::<desktop::TClient>()),
        AppOptions {
            app_id: "T".into(),
            title: "T".into(),
            ..Default::default()
        },
    )
}

use nsh_core::prelude::{native_module, Registry};

#[native_module("t/native")]
fn native(registry: &mut Registry) {
    registry.register::<desktop::TClient>();
}
