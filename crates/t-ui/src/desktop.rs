use crate::app::{MAIN_WINDOW_TITLE, MINI_WINDOW_TITLE, Message, TApp};
use crate::{screens, window_plan};
use nsh_core::{
    desktop::{
        QuitMode, WindowAttributes, WindowFrame, WindowFrameStyle, WindowLevel, WindowPosition,
    },
    element::ImageSrc,
    element::desktop::{self, MenuItem},
    prelude::*,
};
use t_core::config::ProxyMode;
use std::{cell::RefCell, rc::Rc, time::Duration};
use tokio::sync::mpsc::{self, UnboundedSender};

#[derive(Clone)]
pub struct Ui {
    model: Rc<RefCell<TApp>>,
    changed: Signal<u64>,
    traffic: Signal<u64>,
    tx: UnboundedSender<Message>,
}

impl Ui {
    pub fn get() -> Self {
        use_context().expect("T window context")
    }

    pub fn observe<T: PartialEq + 'static>(
        &self,
        read: impl Fn(&TApp) -> T + 'static,
    ) -> Memo<T> {
        let ui = self.clone();
        computed(move || {
            ui.changed.get();
            read(&ui.model.borrow())
        })
    }

    pub fn sample<T: PartialEq + 'static>(
        &self,
        read: impl Fn(&TApp) -> T + 'static,
    ) -> Memo<T> {
        let ui = self.clone();
        computed(move || {
            ui.changed.get();
            ui.traffic.get();
            read(&ui.model.borrow())
        })
    }

    pub fn send(&self, msg: Message) {
        let _ = self.tx.send(msg);
    }
    pub fn action(&self, msg: Message) -> impl Fn() + 'static + use<> {
        let tx = self.tx.clone();
        move || {
            let _ = tx.send(msg.clone());
        }
    }
}

#[component]
pub fn TClient() -> impl IntoElement {
    #[cfg(not(target_os = "android"))]
    desktop::set_quit_mode(QuitMode::Explicit);
    let (tx, mut rx) = mpsc::unbounded_channel();
    let app = match TApp::boot(tx.clone()) {
        Ok(app) => app,
        Err(error) => {
            #[cfg(target_os = "android")]
            return text(error).into_element();
            #[cfg(not(target_os = "android"))]
            return desktop::window()
                .id("error")
                .title(MAIN_WINDOW_TITLE)
                .on_close_press(|_| desktop::quit())
                .content(move || text(error.clone()))
                .into_element();
        }
    };
    let ui = Ui {
        model: Rc::new(RefCell::new(app)),
        tx,
        changed: signal(0),
        traffic: signal(0),
    };
    provide_context(ui.clone());
    let dispatch = ui.clone();
    spawn(async move {
        while let Some(msg) = rx.recv().await {
            let sample = matches!(
                msg,
                Message::MiniSpeedPollTick | Message::TrafficSampleReady(..)
            );
            let silent = matches!(
                msg,
                Message::TrafficPollTick | Message::NetworkFingerprintChecked(..) | Message::Noop
            );
            let connected = dispatch.model.borrow().is_connected();
            dispatch.model.borrow_mut().update(msg);
            if sample && connected == dispatch.model.borrow().is_connected() {
                dispatch.traffic.update(|n| *n += 1);
            } else if !silent {
                dispatch.changed.update(|n| *n += 1);
            }
        }
    });
    // One timer for all ordinary subscriptions and the active profile's providers.
    let due = ui.observe(TApp::next_refresh);
    let refresh_ui = ui.clone();
    effect(move || {
        if let Some(task) = due.get() {
            let delay = task.at.saturating_sub(t_core::config::now_epoch_secs());
            set_timeout(Duration::from_secs(delay), refresh_ui.action(Message::RefreshDue(task)));
        }
    });
    let tick = ui.clone();
    let sampling = ui.observe(|a| (a.is_connected(), a.mini));
    effect(move || {
        let (connected, mini) = sampling.get();
        if (connected || mini)
            && (!cfg!(target_os = "android")
                || lifecycle() != nsh_core::platform::Lifecycle::Background)
        {
            set_interval(
                Duration::from_secs(1),
                tick.action(if connected {
                    Message::TrafficPollTick
                } else {
                    Message::MiniSpeedPollTick
                }),
            );
        }
    });
    #[cfg(target_os = "android")]
    {
        screens::phone_screen()
    }
    #[cfg(not(target_os = "android"))]
    {
        desktop_windows(ui)
    }
}

#[cfg(not(target_os = "android"))]
fn desktop_windows(ui: Ui) -> AnyElement {
    desktop::on_quit_request(ui.action(Message::ForceQuit));
    #[cfg(not(target_os = "macos"))]
    desktop::on_reopen(ui.action(Message::ShowMain));
    #[cfg(windows)]
    {
        let sender = ui.tx.clone();
        std::thread::spawn(move || {
            if crate::window_win::wait_for_quit_event_blocking() {
                let _ = sender.send(Message::ForceQuit);
            }
        });
        let show_sender = ui.tx.clone();
        std::thread::spawn(move || {
            crate::window_win::listen_for_show_events_blocking(move || {
                let _ = show_sender.send(Message::ShowMain);
            });
        });
    }
    install_tray(&ui);
    let scale = ui.observe(|a| a.display_plan.app_scale_factor);
    let mini = ui.observe(|a| a.mini);
    let visible = ui.observe(|a| a.visible && !a.mini);
    let mini_size = ui.observe(|a| window_plan::mini_design_size(a.settings.mini_style));
    let s = scale.get_untracked();
    let (mw, mh) = mini_size.get_untracked();
    let main_close = ui.action(Message::CloseWindow);
    let mini_close = ui.action(Message::ShowMain);
    let mut compact_frame = WindowAttributes::default();
    compact_frame.frame = Some(WindowFrameStyle::None);
    compact_frame.resizable = Some(false);
    compact_frame.maximizable = Some(false);
    compact_frame.close_on_press = Some(false);
    let mut mini_attrs = compact_frame.clone();
    mini_attrs.level = Some(WindowLevel::Floating);
    mini_attrs.taskbar = Some(false);
    #[cfg(not(target_os = "macos"))]
    let main_attrs = compact_frame;
    #[cfg(target_os = "macos")]
    let minimum = computed(move || {
        let s = scale.get();
        nsh_core::Size::new(
            px((window_plan::DESIGN_WIDTH * s).ceil()),
            px(((416. + screens::MAIN_TITLE_HEIGHT) * s).ceil()),
        )
    });
    #[cfg(target_os = "macos")]
    let main_attrs = move || {
        let mut attrs = WindowAttributes::default();
        attrs.frame = Some(WindowFrameStyle::Default);
        let mut title_bar = nsh_core::desktop::TitleBarOptions::default();
        title_bar.style = nsh_core::desktop::TitleBarStyle::Hidden;
        title_bar.height = Some(px(screens::MAIN_TITLE_HEIGHT * scale.get()));
        attrs.title_bar = Some(title_bar);
        attrs.resizable = Some(true);
        attrs.maximizable = Some(true);
        attrs.close_on_press = Some(false);
        attrs.min_size = Some(Some(minimum.get()));
        attrs
    };
    let main = desktop::window()
        .id("t-main")
        .title(MAIN_WINDOW_TITLE)
        .attributes(main_attrs)
        .default_size(nsh_core::Size::new(
            px(window_plan::DESIGN_WIDTH * s),
            px(screens::MAIN_CONTENT_HEIGHT * s),
        ))
        .default_position(WindowPosition::Center)
        .on_close_press(move |_| main_close())
        .content(move || {
            let win = desktop::current_window();
            // A second launch can show this window through the existing Win32
            // single-instance path while the model still considers it hidden.
            let visibility = Ui::get();
            win.on_focus_change(move |focused| {
                let hidden_main = {
                    let a = visibility.model.borrow();
                    !a.visible && !a.mini
                };
                if focused && hidden_main {
                    visibility.send(Message::ShowMain);
                }
            });
            let show = win.clone();
            effect(move || {
                if visible.get() {
                    show.show();
                    show.focus()
                } else {
                    show.hide();
                    #[cfg(windows)]
                    crate::window_win::trim_working_set();
                }
            });
            watch_display(&win);
            #[cfg(target_os = "macos")]
            {
                install_mac_window_commands(&win, &Ui::get());
                let window = win.clone();
                effect(move || {
                    let min = minimum.get();
                    let Some(state) = window.state() else { return };
                    if state.mode != nsh_core::desktop::WindowMode::Normal || state.minimized {
                        return;
                    }
                    let frame = state.bounds.size;
                    let content = state.content_bounds.size;
                    let width = (content.width < min.width)
                        .then(|| frame.width + min.width - content.width);
                    let height = (content.height < min.height)
                        .then(|| frame.height + min.height - content.height);
                    if width.is_some() || height.is_some() {
                        window.set_bounds(WindowFrame {
                            width,
                            height,
                            ..Default::default()
                        });
                    }
                });
            }
            #[cfg(not(target_os = "macos"))]
            effect(move || {
                set_size(
                    &win,
                    window_plan::DESIGN_WIDTH,
                    window_plan::DESIGN_HEIGHT,
                    scale.get(),
                )
            });
            #[cfg(windows)]
            apply_system_frame(MAIN_WINDOW_TITLE, false);
            screens::main_screen()
        });
    let floating = desktop::window()
        .id("t-mini")
        .title(MINI_WINDOW_TITLE)
        .attributes(mini_attrs)
        .default_size(nsh_core::Size::new(px(mw * s), px(mh * s)))
        .open(move || mini.get())
        .on_close_press(move |_| mini_close())
        .content(move || {
            let win = desktop::current_window();
            watch_display(&win);
            #[cfg(windows)]
            {
                let placed = std::cell::Cell::new(false);
                let window = win.clone();
                let origin = Ui::get().model.borrow().mini_origin;
                effect(move || {
                    if !placed.get()
                        && window.state().is_some()
                        && let (Some((x, y)), Some(hwnd)) =
                            (origin, crate::window_win::named_hwnd(MINI_WINDOW_TITLE))
                    {
                        placed.set(true);
                        crate::window_win::move_window_to(hwnd, x, y);
                    }
                });
            }
            effect(move || {
                let (w, h) = mini_size.get();
                set_size(&win, w, h, scale.get());
            });
            #[cfg(windows)]
            apply_system_frame(MINI_WINDOW_TITLE, true);
            screens::mini_screen()
        });
    view().child(main).child(floating).into_element()
}

#[cfg(target_os = "macos")]
fn install_mac_window_commands(win: &desktop::WindowRef, ui: &Ui) {
    use crate::app::{ActivePane, SITE_URL};
    use nsh_core::desktop::MenuRole::*;

    let show = {
        let win = win.clone();
        let ui = ui.clone();
        move || {
            ui.send(Message::ShowMain);
            win.show();
            win.focus();
        }
    };
    desktop::on_reopen(show.clone());
    let available = ui.observe(|a| {
        a.settings.disclaimer_accepted && !a.disclaimer_preview_open && a.tutorial_step.is_none()
    });
    let theme = ui.observe(|a| a.settings.theme);
    effect(move || {
        set_color_scheme(if theme.get() == t_core::config::ThemeMode::Dark {
            Appearance::Dark
        } else {
            Appearance::Light
        });
    });

    let ui = ui.clone();
    effect(move || {
        let disabled = !available.get();
        let command = |label, msg| {
            let show = show.clone();
            let send = ui.action(msg);
            MenuItem::new(label).disabled(disabled).on_select(move || {
                show();
                send();
            })
        };
        let role = MenuItem::role;
        let sep = MenuItem::separator;
        desktop::set_application_menu(vec![
            MenuItem::submenu(
                "T",
                [
                    command("设置…", Message::Navigate(ActivePane::Settings)).shortcut("mod+,"),
                    sep(),
                    role(Hide),
                    role(HideOthers),
                    role(ShowAll),
                    sep(),
                    role(Quit),
                ],
            ),
            MenuItem::submenu(
                "编辑",
                [
                    role(Undo),
                    role(Redo),
                    sep(),
                    role(Cut),
                    role(Copy),
                    role(Paste),
                    role(SelectAll),
                ],
            ),
            MenuItem::submenu(
                "窗口",
                [
                    role(Close),
                    role(Minimize),
                    role(Zoom),
                    role(ToggleFullScreen),
                    sep(),
                    MenuItem::new("显示主窗口").on_select(show.clone()),
                    MenuItem::new("悬浮网速条")
                        .disabled(disabled)
                        .on_select(ui.action(Message::ToggleMini)),
                ],
            ),
        ]);
    });
}

#[cfg(not(target_os = "android"))]
fn watch_display(win: &desktop::WindowRef) {
    #[cfg(target_os = "macos")]
    {
        let ui = Ui::get();
        let window = win.clone();
        let display = computed(move || window.state().and_then(|state| state.display));
        effect(move || {
            if let Some(id) = display.get() {
                ui.send(Message::MacDisplay(id));
            }
        });
    }
    #[cfg(not(target_os = "macos"))]
    {
        let refit = Ui::get().action(Message::Refit);
        win.on_display_change(move |_| refit());
    }
}
fn set_size(win: &desktop::WindowRef, w: f32, h: f32, s: f32) {
    win.set_bounds(WindowFrame {
        width: Some(px(w * s)),
        height: Some(px(h * s)),
        ..Default::default()
    });
}

fn install_tray(ui: &Ui) {
    let state = ui.observe(|a| {
        (
            a.is_connected(),
            a.is_connecting(),
            a.settings.disclaimer_accepted,
            a.settings.mode,
            a.active_node()
                .map(|n| (n.name.clone(), a.settings.display_node_name(&n.name).to_string())),
            a.nodes
                .iter()
                .take(30)
                .map(|n| (n.name.clone(), a.settings.display_node_name(&n.name).to_string()))
                .collect::<Vec<_>>(),
        )
    });
    let ui = ui.clone();
    let on = ImageSrc::rgba(32, 32, include_bytes!("../../../assets/tray-on-32.rgba"));
    let off = ImageSrc::rgba(32, 32, include_bytes!("../../../assets/tray-off-32.rgba"));
    effect(move || {
        let (connected, connecting, accepted, mode, node, nodes) = state.get();
        let toggle = if connected {
            "断开 TUN 连接"
        } else if connecting {
            "取消连接中…"
        } else {
            "开启 TUN 连接"
        };
        let mut items = vec![
            MenuItem::new("显示 T 窗口").on_select(ui.action(Message::ShowMain)),
            MenuItem::new(toggle)
                .disabled(!accepted)
                .on_select(ui.action(Message::ToggleConnect)),
            MenuItem::separator(),
        ];
        if !nodes.is_empty() {
            let active_raw = node.as_ref().map(|(raw, _)| raw.as_str());
            let node_items: Vec<_> = nodes
                .iter()
                .map(|(raw, display)| {
                    MenuItem::new(display.clone())
                        .disabled(!accepted)
                        .checked(active_raw == Some(raw.as_str()))
                        .on_select(ui.action(Message::SelectNode(raw.clone())))
                })
                .collect();
            items.push(MenuItem::submenu("切换节点", node_items));
            items.push(MenuItem::separator());
        }
        for m in [ProxyMode::Rule, ProxyMode::Global, ProxyMode::Direct] {
            items.push(
                MenuItem::new(m.label_zh())
                    .disabled(!accepted)
                    .checked(mode == m)
                    .on_select(ui.action(Message::SelectMode(m))),
            );
        }
        items.extend([
            MenuItem::separator(),
            MenuItem::new("退出 T").on_select(ui.action(Message::ForceQuit)),
        ]);
        let tip = if connected {
            let label = node.map(|(_, disp)| disp).unwrap_or_default();
            format!("T · {} · {}", label, mode.label_zh())
        } else if connecting {
            format!("T · 连接中… · {}", mode.label_zh())
        } else {
            format!("T · 未连接 · {}", mode.label_zh())
        };
        let click = ui.action(Message::ToggleVisible);
        desktop::set_tray(
            desktop::tray()
                .icon(if connected { on.clone() } else { off.clone() })
                .tooltip(tip)
                .menu(items)
                .on_click(move |_| click()),
        );
    });
}

#[cfg(windows)]
fn apply_system_frame(title: &'static str, mini: bool) {
    let mode = Ui::get().observe(|a| a.settings.theme);
    let win = desktop::current_window();
    let mounted = computed(move || win.state().is_some());
    if !mini {
        let tx = Ui::get().tx;
        effect(move || {
            if mounted.get() {
                let tx = tx.clone();
                spawn(async move {
                    let _ = run_on_main_thread(move || {
                        if let Some(hwnd) = crate::window_win::t_hwnd() {
                            crate::window_win::install_view_menu_shortcut(hwnd, tx);
                        }
                    })
                    .await;
                });
            }
        });
    }
    effect(move || {
        if mounted.get() {
            crate::window_win::theme_frame(
                title,
                crate::theme::TPalette::for_mode(mode.get()),
                mini,
            );
        }
    });
}
