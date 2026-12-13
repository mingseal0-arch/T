use crate::{
    app::{ActivePane, ConnState, Message},
    controls::{Style, layer, spacer},
    desktop::Ui,
    drawing::Rect,
    format::{format_bytes, format_delay, format_speed, format_speed_parts, truncate_visual},
    globe::*,
    icons::PhosphorIcon as I,
    panes,
    theme::TPalette,
};
use nsh_base::button;
use nsh_core::element::desktop;
use nsh_core::prelude::*;
use t_core::config::MiniStyle;
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
struct Chrome {
    menu: Signal<bool>,
    pinned: Signal<bool>,
    hovering: Signal<bool>,
    menu_timer: Signal<u64>,
    menu_reveal: Signal<f32>,
}
impl Chrome {
    fn navigate(self, page: ActivePane) -> impl Fn() {
        let navigate = Ui::get().action(Message::Navigate(page));
        move || {
            navigate();
            self.close();
        }
    }
    fn close(self) {
        self.menu.set(false);
        self.pinned.set(false);
    }
    fn menu_hover(self, entered: bool, open: bool) {
        self.hovering.set(entered);
        self.menu_timer.update(|t| *t += 1);
        if entered && open {
            self.menu.set(true);
        }
        if !entered {
            let token = self.menu_timer.get_untracked();
            set_timeout(Duration::from_millis(150), move || {
                if self.menu_timer.get_untracked() == token
                    && !self.pinned.get_untracked()
                    && !self.hovering.get_untracked()
                {
                    self.menu.set(false);
                }
            });
        }
    }
    fn toggle_menu(self) {
        let next = !self.pinned.get_untracked();
        self.pinned.set(next);
        self.menu.set(next);
    }
}
// Clip an already laid-out control. Only its visible edge moves, including
// when the pointer reverses direction partway through the reveal.
fn reveal(open: Signal<bool>, open_secs: f32, close_secs: f32) -> Signal<f32> {
    let fraction = signal(0f32);
    let epoch = signal(0u64);
    effect(move || {
        let showing = open.get();
        let old = fraction.get_untracked();
        if old == if showing { 1. } else { 0. } {
            return;
        }
        let generation = epoch.get_untracked().wrapping_add(1);
        epoch.set(generation);
        let start = if showing {
            1. - (1. - old).cbrt()
        } else {
            old.cbrt()
        };
        spawn(async move {
            let clock = Instant::now();
            loop {
                if epoch.get_untracked() != generation {
                    break;
                }
                let dt = clock.elapsed().as_secs_f32() + 0.016;
                let t = if showing {
                    (start + dt / open_secs).min(1.)
                } else {
                    (start - dt / close_secs).max(0.)
                };
                fraction.set(if showing {
                    1. - (1. - t).powi(3)
                } else {
                    t.powi(3)
                });
                if t <= 0. || t >= 1. {
                    break;
                }
                timer(Duration::from_millis(16)).await;
            }
        });
    });
    fraction
}
const PANES: [ActivePane; 3] = [
    ActivePane::Nodes,
    ActivePane::Connections,
    ActivePane::Import,
];
fn pane_icon(p: ActivePane, selected: bool) -> I {
    match (p, selected) {
        (ActivePane::Nodes, true) => I::GlobeSimpleFill,
        (ActivePane::Nodes, false) => I::GlobeSimpleDuotone,
        (ActivePane::Connections, true) => I::PlugsConnectedFill,
        (ActivePane::Connections, false) => I::PlugsConnectedDuotone,
        (ActivePane::Import, true) => I::FoldersFill,
        (ActivePane::Import, false) => I::FoldersDuotone,
        (ActivePane::Settings, true) => I::SlidersHorizontalFill,
        (ActivePane::Settings, false) => I::SlidersHorizontalDuotone,
        (ActivePane::About, _) => I::InfoDuotone,
    }
}
fn bind(key: &str, msg: Message) {
    let send = Ui::get().action(msg);
    on_key(key, move |_| send());
}

pub(crate) const MAIN_TITLE_HEIGHT: f32 = if cfg!(target_os = "macos") { 40. } else { 48. };
pub(crate) const MAIN_CONTENT_HEIGHT: f32 = crate::window_plan::DESIGN_HEIGHT - 48. + MAIN_TITLE_HEIGHT;

fn block_controls(v: View, blocked: impl Fn() -> bool + Copy + 'static) -> View {
    v.accessibility_elements_hidden(blocked)
        .pointer_events(move || {
            if blocked() {
                nsh_core::PointerEvents::None
            } else {
                nsh_core::PointerEvents::Auto
            }
        })
}

pub fn main_screen() -> AnyElement {
    let ui = Ui::get();
    let menu = signal(false);
    let c = Chrome {
        menu,
        menu_reveal: reveal(menu, 0.18, 0.14),
        pinned: signal(false),
        hovering: signal(false),
        menu_timer: signal(0),
    };
    let appearance = ui.observe(|a| (a.settings.theme, a.display_plan.app_scale_factor));
    let import_entry = element_ref();
    let globe = element_ref();
    let _ = (&import_entry, &globe);
    let guided_entry = computed(move || false);
    let pane = ui.observe(|a| a.pane);
    let main_window = desktop::current_window();
    let large_list_visible = ui.observe(|a| a.nodes.len() > 8 && a.visible && !a.mini);
    let retain_panes = computed(move || {
        large_list_visible.get() && main_window.state().is_some_and(|w| w.visible && !w.minimized)
    });
    let request = ui.observe(|a| a.view_menu_request);
    let seen = std::cell::Cell::new(request.get_untracked());
    effect(move || {
        let n = request.get();
        if n != seen.replace(n) {
            c.toggle_menu();
        }
    });
    effect(move || {
        pane.get();
        c.close();
    });
    for (key, msg) in [
        ("F2", Message::OpenPane(ActivePane::Settings)),
        ("F3", Message::OpenPane(ActivePane::Import)),
        ("F4", Message::ToggleThemeQuick),
        ("F5", Message::CycleMode),
        ("F6", Message::CycleUiScale),
        ("F7", Message::ToggleMini),
        ("up", Message::StepNode(-1)),
        ("down", Message::StepNode(1)),
    ] {
        bind(key, msg);
    }
    {
        let ui = Ui::get();
        let modal_open = ui.observe(|a| a.settings_modal.is_some());
        on_key("escape", move |_| {
            if modal_open.get_untracked() {
                ui.send(Message::CloseSettingsModal);
            } else if c.menu.get_untracked() {
                c.close()
            } else {
                ui.send(Message::Navigate(ActivePane::Nodes))
            }
        });
    }
    dynamic(move || {
        let (theme, scale) = appearance.get();
        let s = Style {
            scale,
            pal: TPalette::for_mode(theme),
        };
        crate::controls::scrollbars(s);
        let bg = view().flex_1().min_h(px(0.));
        let bg = bg.child(titlebar(s, c, pane));
        let bg = bg
            .child(hero(s, cfg!(target_os = "macos").then_some(globe), false))
            .child(content_panes(s, pane, move || retain_panes.get()));
        let footer = footer(s, c, pane, import_entry, guided_entry);
        view()
            .relative()
            .flex_1()
            .bg(s.pal.window_bg)
            .child(bg)
            .child(footer)
            .child(panes::settings_modal(s))
            .child((!cfg!(target_os = "macos")).then(|| {
                layer()
                    .border(s.p(1.))
                    .border_color(s.pal.border)
                    .pointer_events(nsh_core::PointerEvents::None)
            }))
    })
}

#[cfg(target_os = "macos")]
fn settings_button(s: Style, c: Chrome, pane: Memo<ActivePane>) -> AnyElement {
    let ui = Ui::get();
    let p = s.pal;
    let pending = ui.observe(|a| a.has_unskipped_update());
    let active = computed(move || pane.get() == ActivePane::Settings);
    let icon = svg(move || {
        (if active.get() { I::GearSixFill } else { I::GearSixDuotone }).image_source()
    })
    .w(s.p(18.))
    .h(s.p(18.))
    .flex_none()
    .text_color(p.text_secondary)
    .style_when(move || active.get(), move |v| v.text_color(p.accent));
    view()
        .relative()
        .child(s.icon_button_with_image(icon, "偏好设置", move || {
            ui.send(Message::OpenPane(ActivePane::Settings));
            c.close();
        }))
        .child(when(move || pending.get(), move || {
            view()
                .absolute()
                .right(s.p(3.))
                .top(s.p(3.))
                .w(s.p(6.))
                .h(s.p(6.))
                .rounded(s.p(3.))
                .bg(p.accent)
                .pointer_events(nsh_core::PointerEvents::None)
        }))
        .into_element()
}

#[cfg(target_os = "macos")]
fn titlebar(s: Style, c: Chrome, pane: Memo<ActivePane>) -> impl IntoElement {
    // NSH reserves the live AppKit traffic-light inset and supplies native drag and double-click.
    nsh_base::title_bar().bg(s.pal.hero_bg).child(
        s.row(4.)
            .flex_1()
            .h(s.p(MAIN_TITLE_HEIGHT))
            .px(s.p(8.))
            .child(s.text(crate::app::MAIN_WINDOW_TITLE, 13., s.pal.text_primary, true))
            .child(spacer())
            .child(settings_button(s, c, pane))
            .child(s.icon_button(
                I::PictureInPictureDuotone,
                "悬浮网速条",
                17.,
                s.pal.text_secondary,
                Ui::get().action(Message::ToggleMini),
            )),
    )
}

#[cfg(not(target_os = "macos"))]
fn titlebar(s: Style, _c: Chrome, _pane: Memo<ActivePane>) -> View {
    let ui = Ui::get();
    let win = desktop::current_window();
    let connected = ui.observe(|a| a.is_connected());
    let p = s.pal;
    view()
        .relative()
        .h(s.p(MAIN_TITLE_HEIGHT))
        .flex_none()
        .bg(p.titlebar_bg)
        .border_b(s.p(1.))
        .border_b_color(p.border)
        .child(
            s.row(2.)
                .h_full()
                .pl(s.p(10.))
                .pr(s.p(6.))
                .child(
                    s.row(8.)
                        .flex_1()
                        .h_full()
                        .window_drag(true)
                        .child(
                            canvas(move || {
                                TLogoCanvas {
                                    is_dark: p.is_dark,
                                    connected: connected.get(),
                                }
                                .paint(32., 32., s.scale)
                            })
                            .w(s.p(32.))
                            .h(s.p(32.)),
                        ),
                )
                .child(s.icon_button(
                    if p.is_dark {
                        I::SunFill
                    } else {
                        I::MoonStarsDuotone
                    },
                    if p.is_dark { "浅色" } else { "暗色" },
                    18.,
                    if p.is_dark {
                        rgb(0xfbbf24)
                    } else {
                        rgb(0x4f46e5)
                    },
                    ui.action(Message::ToggleThemeQuick),
                ))
                .child(s.icon_button(
                    I::PictureInPictureDuotone,
                    "悬浮网速条",
                    18.,
                    p.text_secondary,
                    ui.action(Message::ToggleMini),
                ))
                .child(s.icon_button(
                    I::MinusRegular,
                    "最小化",
                    16.,
                    p.text_secondary,
                    move || win.minimize(),
                ))
                .child(s.icon_button(
                    I::XRegular,
                    "关闭窗口",
                    16.,
                    p.text_secondary,
                    ui.action(Message::CloseWindow),
                )),
        )
}

fn hero(s: Style, globe_ref: Option<nsh_core::element::ElementRef>, side: bool) -> View {
    let ui = Ui::get();
    let p = s.pal;
    let state = ui.observe(|a| {
        (
            a.conn.clone(),
            a.active_node().map(|n| {
                let mut item = n.clone();
                item.name = a.settings.display_node_name(&n.name).to_string();
                item
            }),
            a.nodes.is_empty(),
            a.loading_initial,
        )
    });
    let live = ui.observe(|a| (a.is_connected(), a.is_connecting()));
    let shown = ui.observe(|a| a.visible && !a.mini);
    #[cfg(not(target_os = "android"))]
    let main_window = nsh_core::element::desktop::current_window();
    let drawable = computed(move || {
        #[cfg(not(target_os = "android"))]
        if !main_window
            .state()
            .is_some_and(|s| s.visible && !s.minimized)
        {
            return false;
        }
        shown.get() && lifecycle() != nsh_core::platform::Lifecycle::Background
    });
    let hover = signal(false);
    let phase = signal(0f32);
    let hover_t = signal(0f32);
    let morph = signal(if live.get_untracked().0 { 1.0f32 } else { 0.0 });
    let tutorial = ui.observe(|a| a.tutorial_step);
    // Leave the connected appearance and live counters in place when the guest
    // has no meaningful traffic. A few seconds of download history cover brief gaps.
    let flowing = ui.sample(|a| a.speed_up_bps >= 1024
        || a.speed_history.iter().rev().take(3).any(|&bps| bps >= 1024));
    let animation_epoch = signal(0_u64);
    effect(move || {
        let epoch = animation_epoch.get_untracked().wrapping_add(1);
        animation_epoch.set(epoch);
        let (on, waiting) = live.get();
        let hovered = hover.get();
        let emphasized = hovered || tutorial.get() == Some(1);
        if !drawable.get() {
            return;
        }
        let target_hover = if emphasized { 1. } else { 0. };
        let target_morph = if on || waiting { 1. } else { 0. };
        if reduce_motion() {
            hover_t.set(target_hover);
            morph.set(target_morph);
            return;
        }
        let rotating = waiting || (on && flowing.get());
        if rotating
            || hover_t.get_untracked() != target_hover
            || morph.get_untracked() != target_morph
        {
            spawn(async move {
                let mut last = Instant::now();
                loop {
                    let steady = on && hover_t.get_untracked() == target_hover
                        && morph.get_untracked() == target_morph;
                    timer(Duration::from_millis(if steady { 33 } else { 16 })).await;
                    if animation_epoch.get_untracked() != epoch { break; }
                    let now = Instant::now();
                    let dt = now.duration_since(last).as_secs_f32().min(0.05);
                    last = now;
                    let ht = (hover_t.get_untracked() + dt * if emphasized { 4.5 } else { -3.8 })
                        .clamp(0., 1.);
                    hover_t.set(ht);
                    let mut t = morph.get_untracked()
                        + (target_morph - morph.get_untracked()) * (1. - (-16. * dt).exp());
                    if (target_morph - t).abs() < 0.004 {
                        t = target_morph
                    }
                    morph.set(t);
                    let speed = if waiting {
                        2.6
                    } else if on {
                        1. + ht * 0.45
                    } else {
                        ht * 0.9 + t * 0.55
                    };
                    if !rotating && ht == target_hover && t == target_morph {
                        break;
                    }
                    phase.update(|x| *x = (*x + dt * speed) % 1000.);
                }
            });
        }
    });
    let values = ui.sample(|a| {
        (
            a.speed_history.iter().copied().collect::<Vec<_>>(),
            a.speed_down_bps,
            a.speed_up_bps,
            a.total_down_bytes,
            a.total_up_bytes,
        )
    });
    let art = canvas(move || {
        let (on, waiting) = live.get();
        EarthSwitchCanvas {
            is_dark: p.is_dark,
            connected: on,
            connecting: waiting,
            phase: phase.get(),
            hover_t: hover_t.get(),
            conn_morph_t: morph.get(),
        }
        .paint(100., 100., s.scale)
    })
    .w(s.p(100.))
    .h(s.p(100.));
    let in_disc = move |point: nsh_core::Point<Points>| {
        let x = point.x.0 / s.scale - 50.;
        let y = point.y.0 / s.scale - 50.;
        x * x + y * y <= 46. * 46.
    };
    let connect = ui.action(Message::ToggleConnect);
    let earth = view()
        .role(AccessibilityRole::Button)
        .label("开启或断开 TUN 连接")
        .w(s.p(100.))
        .h(s.p(100.))
        .flex_none()
        .on_mouse_enter(move |e: &nsh_core::MouseEvent| hover.set(in_disc(e.position)))
        .on_mouse_move(move |e: &nsh_core::MouseEvent| hover.set(in_disc(e.position)))
        .on_mouse_leave(move |_: &nsh_core::MouseEvent| hover.set(false))
        .on_press(move |e: &nsh_core::PressEvent| {
            // Keyboard and accessibility activation have no pointer coordinates.
            if e == &nsh_core::PressEvent::default() || in_disc(e.position) {
                connect();
            }
        })
        .child(art);
    let earth = if let Some(target) = globe_ref {
        earth.element_ref(&target)
    } else {
        earth
    };
    let region = computed(move || {
        state.with(|(_, node, _, _)| {
            node.as_ref()
                .map(|n| n.region_code.clone())
                .unwrap_or_else(|| "JP".into())
        })
    });
    let connected = computed(move || live.get().0);
    let map_layer = || {
        layer()
            .w_full()
            .h_full()
            .pointer_events(nsh_core::PointerEvents::None)
    };
    let map = map_layer()
        .child(
            canvas(move || {
                WorldMapCanvas {
                    palette: p,
                    connected: connected.get(),
                    region_code: region.get(),
                }
                .paint(376., 119., s.scale)
            })
            .w_full()
            .h_full(),
        )
        .child(when(
            move || connected.get(),
            move || {
                map_layer().child(
                    canvas(move || {
                        WorldMapCanvas {
                            palette: p,
                            connected: true,
                            region_code: region.get(),
                        }
                        .beacon(376., 119., s.scale, phase.get())
                    })
                    .w_full()
                    .h_full(),
                )
            },
        ));
    let info = dynamic(move || {
        let (conn, node, empty, loading) = state.get();
        let (dot, status, ink) = match conn {
            ConnState::Connected { .. } => (p.success, "已连接", p.success),
            ConnState::Connecting => (p.accent, "连接中…", p.accent),
            ConnState::Error(_) => (p.danger, "连接失败", p.danger),
            ConnState::Disconnected if loading => (p.text_muted, "加载中", p.text_muted),
            ConnState::Disconnected if empty => (p.text_muted, "未导入配置", p.text_muted),
            _ => (p.text_muted, "点击地球连接", p.text_secondary),
        };
        let name = node
            .as_ref()
            .map(|n| n.name.as_str())
            .unwrap_or(if loading { "正在加载订阅…" } else { "尚未导入订阅配置" });
        let delay = node.as_ref().and_then(|n| n.delay_ms);
        let label = format_delay(delay, node.as_ref().and_then(|n| n.delay_error));
        view()
            .gap(s.p(4.))
            .child(
                s.row(6.)
                    .child(view().w(s.p(8.)).h(s.p(8.)).rounded(s.p(4.)).bg(dot))
                    .child(
                        s.text(truncate_visual(name, 23), 16., p.text_primary, true)
                            .number_of_lines(1)
                            .when(truncate_visual(name, 23) != name, |v| {
                                v.tooltip(
                                    s.text(name, 12., p.text_primary, false).bg(p.surface_card),
                                )
                            }),
                    ),
            )
            .child(
                s.row(4.)
                    .child(s.text(label, 12., panes::delay_color(delay, p), delay.is_some()))
                    .child(s.text("·", 12., p.text_muted, false))
                    .child(s.text(
                        node.map(|n| n.protocol).unwrap_or_else(|| "TUN".into()),
                        12.,
                        p.text_secondary,
                        false,
                    ))
                    .child(s.text("·", 12., p.text_muted, false))
                    .child(s.text(status, 12., ink, true)),
            )
    });
    let telemetry = dynamic(move || {
        let (samples, d, u, td, tu) = values.get();
        let on = live.get().0;
        let down = if on { p.success } else { p.text_muted };
        let up = if on { p.accent } else { p.text_muted };
        let cell = |i, txt, col| {
            s.row(3.)
                .child(s.image(i, 12., col))
                .child(s.text(txt, 12., p.text_secondary, true))
        };
        let totals = s
            .row(4.)
            .w(s.p(44.))
            .child(
                canvas(
                    DonutCanvas {
                        down_total: td,
                        up_total: tu,
                        connected: on,
                        accent: p.accent,
                        track: p.border,
                    }
                    .paint(12., 12., s.scale),
                )
                .w(s.p(12.))
                .h(s.p(12.)),
            )
            .child(s.text("流量", 12., p.text_muted, false));
        let spark = view().w(s.p(44.)).child(
            canvas(
                SparklineCanvas {
                    samples,
                    connected: on,
                    accent: p.accent,
                    muted: p.text_muted,
                }
                .paint(40., 12., s.scale),
            )
            .w(s.p(40.))
            .h(s.p(12.)),
        );
        view()
            .gap(s.p(4.))
            .child(
                s.row(6.)
                    .child(spark)
                    .child(cell(I::ArrowDownFill, format_speed(d), down).w(s.p(76.)))
                    .child(cell(I::ArrowUpFill, format_speed(u), up)),
            )
            .child(
                s.row(6.)
                    .child(totals)
                    .child(cell(I::ArrowDownFill, format_bytes(td), down).w(s.p(76.)))
                    .child(cell(I::ArrowUpFill, format_bytes(tu), up)),
            )
    });
    if side {
        return view()
            .w(s.p(PHONE_STATUS_WIDTH))
            .h_full()
            .flex_none()
            .relative()
            .overflow_hidden()
            .border_l(s.p(1.))
            .border_l_color(p.border)
            .bg(p.hero_bg)
            .child(map)
            .child(view().flex_none().items_center().pt(s.p(6.)).child(earth))
            .child(scroll().flex_1().child(
                view()
                    .px(s.p(8.))
                    .py(s.p(6.))
                    .gap(s.p(6.))
                    .child(info)
                    .child(s.line())
                    .child(telemetry),
            ));
    }
    view()
        .h(s.p(120.))
        .flex_none()
        .bg(p.hero_bg)
        .border_b(s.p(1.))
        .border_b_color(p.border)
        .relative()
        .child(map)
        .child(
            s.row(6.)
                .px(s.p(12.))
                .h_full()
                .child(
                    view()
                        .flex_1()
                        .min_w(px(0.))
                        .gap(s.p(4.))
                        .py(s.p(5.))
                        .px(s.p(7.))
                        .bg(p.hero_bg.opacity(if p.is_dark { 0.44 } else { 0.58 }))
                        .rounded(s.p(8.))
                        .child(info)
                        .child(s.line())
                        .child(telemetry),
                )
                .child(earth),
        )
}

fn footer(
    s: Style,
    c: Chrome,
    pane: Memo<ActivePane>,
    entry: nsh_core::element::ElementRef,
    guided: Memo<bool>,
) -> View {
    let p = s.pal;
    let _ = (&c, &entry, &guided);
    let dock = s
        .row(0.)
        .h(s.p(28.))
        .rounded(s.p(6.))
        .border(s.p(1.))
        .border_color(p.footer_btn_border)
        .overflow_hidden()
        .bg(p.footer_btn_bg)
        .child(dynamic(move || {
            let active = pane.get();
            let mut row = s.row(0.).h_full();
            for (idx, page) in PANES.into_iter().enumerate() {
                if idx > 0 {
                    row = row.child(view().w(s.p(1.)).h_full().bg(p.footer_btn_div));
                }
                let here = active == page;
                row = row.child(
                    button()
                        .px(s.p(10.))
                        .h_full()
                        .flex_row()
                        .items_center()
                        .justify_center()
                        .gap(s.p(5.))
                        .bg(if here { p.accent_soft } else { p.footer_btn_bg })
                        .hover(move |v| v.bg(p.surface_hover))
                        .accessibility_label(page.label_zh())
                        .on_press(Ui::get().action(Message::Navigate(page)))
                        .child(s.image(
                            pane_icon(page, here),
                            14.,
                            if here { p.accent } else { p.text_secondary },
                        ))
                        .child(s.text(
                            page.label_zh(),
                            12.,
                            if here { p.accent } else { p.text_primary },
                            here,
                        )),
                );
            }
            row
        }));
    let settings_btn = dynamic(move || {
        let here = pane.get() == ActivePane::Settings;
        button()
            .h(s.p(28.))
            .px(s.p(10.))
            .flex_row()
            .items_center()
            .gap(s.p(5.))
            .rounded(s.p(6.))
            .border(s.p(1.))
            .border_color(if here { p.accent } else { p.footer_btn_border })
            .bg(if here { p.accent_soft } else { p.footer_btn_bg })
            .accessibility_label("设置")
            .on_press(Ui::get().action(if here {
                Message::Navigate(ActivePane::Nodes)
            } else {
                Message::OpenPane(ActivePane::Settings)
            }))
            .child(s.image(
                if here { I::GearSixFill } else { I::GearSixDuotone },
                14.,
                if here { p.accent } else { p.text_secondary },
            ))
            .child(s.text(
                "设置",
                12.,
                if here { p.accent } else { p.text_primary },
                true,
            ))
    });
    s.row(0.)
        .px(s.p(10.))
        .h(s.p(48.))
        .flex_none()
        .border_t(s.p(1.))
        .border_t_color(p.footer_border)
        .bg(p.footer_bg)
        .child(dock)
        .child(spacer())
        .child(block_controls(view().child(settings_btn), move || guided.get()))
}

fn view_menu(s: Style, c: Chrome, pane: Memo<ActivePane>) -> View {
    let p = s.pal;
    let card = view()
        .absolute()
        .left(s.p(9.))
        .bottom(s.p(48.))
        .h(move || s.p((132. * c.menu_reveal.get()).round()))
        .overflow_hidden()
        .on_mouse_enter(move |_: &nsh_core::MouseEvent| c.menu_hover(true, false))
        .on_mouse_leave(move |_: &nsh_core::MouseEvent| c.menu_hover(false, false))
        .child(
            view()
                .w(s.p(105.))
                .p(s.p(5.))
                .gap(s.p(2.))
                .rounded(s.p(8.))
                .border(s.p(1.))
                .border_color(p.footer_btn_border)
                .bg(if p.is_dark {
                    rgb(0x191d27)
                } else {
                    p.window_bg
                })
                .child(
                    PANES
                        .into_iter()
                        .map(|page| {
                            let here = pane.get() == page;
                            button()
                                .accessibility_label(page.label_zh())
                                .flex_row()
                                .gap(s.p(7.))
                                .items_center()
                                .px(s.p(7.))
                                .justify_center()
                                .h(s.p(28.))
                                .rounded(s.p(4.))
                                .bg(if here {
                                    p.accent_soft
                                } else if p.is_dark {
                                    rgb(0x191d27)
                                } else {
                                    p.window_bg
                                })
                                .hover(move |v| v.bg(p.surface_hover))
                                .on_press(c.navigate(page))
                                .child(s.image(
                                    pane_icon(page, here),
                                    15.,
                                    if here { p.accent } else { p.text_secondary },
                                ))
                                .child(s.text(
                                    page.label_zh(),
                                    12.,
                                    if here { p.accent } else { p.text_secondary },
                                    true,
                                ))
                        })
                        .collect::<Vec<_>>(),
                ),
        );
    layer()
        .pointer_events(move || {
            if c.menu.get() {
                nsh_core::PointerEvents::BoxNone
            } else {
                nsh_core::PointerEvents::None
            }
        })
        .child(
            view()
                .absolute()
                .left(px(0.))
                .right(px(0.))
                .top(px(0.))
                .bottom(s.p(48.))
                .on_press(move || c.close()),
        )
        .child(card)
}

#[cfg(target_os = "android")]
fn disclaimer(s: Style, preview: bool) -> AnyElement {
    if preview {
        bind("escape", Message::CloseDisclaimerPreview);
    }
    let p = s.pal;
    let ui = Ui::get();
    let dismiss = ui.action(if preview {
        Message::CloseDisclaimerPreview
    } else {
        Message::Noop
    });
    let body=view().w(s.p(336.)).px(s.p(20.)).py(s.p(18.)).rounded(s.p(11.)).border(s.p(1.)).border_color(if p.is_dark{rgb(0x384154)}else{rgb(0xd4dcea)})
        .bg(if p.is_dark{rgb(0x1a1e28)}else{rgb(0xffffff)}).gap(s.p(16.))
        .child(s.row(8.).child(s.image(I::ShieldCheckDuotone,18.,p.accent)).child(s.text("免责声明",16.,p.text_primary,true)))
        .child(view().gap(s.p(10.)).child(s.text("本软件仅供学习交流、科研等非商业性质的用途，严禁将本软件用于商业目的。如有任何商业行为，均与本软件无关。",12.5,p.text_primary,false).line_height(s.p(20.)))
            .child(s.text("本软件本身不提供任何网络代理节点或订阅服务，使用过程中请严格遵守所在国家及地区的法律法规。",12.,p.text_secondary,false).line_height(s.p(18.6))))
        .child(s.row(8.).child(spacer()).child((!preview).then(||s.action("退出",None,Message::DeclineDisclaimer,30.,16.,false,true)))
            .child(s.action(if preview{"我知道了"}else{"同意"},None,if preview{Message::CloseDisclaimerPreview}else{Message::AcceptDisclaimer},30.,18.,true,true)));
    layer()
        .items_center()
        .justify_center()
        .child(
            layer()
                .bg(if p.is_dark {
                    rgb(0).opacity(0.62)
                } else {
                    rgb(0x0f172a).opacity(0.38)
                })
                .on_press(dismiss),
        )
        .child(
            view()
                .p(s.p(1.))
                .rounded(s.p(12.))
                .bg(rgb(0x0f172a).opacity(0.15))
                .child(body),
        )
        .into_element()
}
#[cfg(not(target_os = "macos"))]
fn tutorial(s: Style, step: u8) -> AnyElement {
    let p = s.pal;
    let second = step > 0;
    for (k, m) in [
        ("escape", Message::TutorialSkip),
        ("enter", Message::TutorialNext),
        ("space", Message::TutorialNext),
        ("right", Message::TutorialNext),
        ("left", Message::TutorialPrev),
    ] {
        bind(k, m);
    }
    let mask = canvas(move || {
        let (width, height) = (376., MAIN_CONTENT_HEIGHT);
        let cutout = if second {
            Rect {
                x: width - 116.,
                y: MAIN_TITLE_HEIGHT + 6.,
                width: 108.,
                height: 108.,
            }
        } else {
            Rect {
                x: 7.,
                y: height - 41.,
                width: 136.,
                height: 34.,
            }
        };
        TutorialSpotlightCanvas {
            cutout,
            is_dark: p.is_dark,
            accent: p.accent,
            is_circle: second,
        }
        .paint(width, height, s.scale)
    })
    .absolute()
    .top(px(0.))
    .bottom(px(0.))
    .left(px(0.))
    .right(px(0.))
    .w_full()
    .h_full();
    let mut card = view()
        .absolute()
        .left(s.p(16.))
        .right(s.p(16.))
        .py(s.p(12.))
        .px(s.p(14.))
        .rounded(s.p(10.))
        .border(s.p(1.5))
        .border_color(p.accent)
        .bg(p.window_bg)
        .gap(s.p(8.));
    card = if second {
        card.top(s.p(MAIN_TITLE_HEIGHT + 164.))
    } else {
        card.bottom(s.p(48.))
    };
    let bar = |color| view().w(s.p(22.)).h(s.p(4.)).rounded(s.p(2.)).bg(color);
    let (count, title, desc) = if second {
        (
            "2 / 2",
            "点地球，一键开关梯子",
            "选节点后点右上角地球即可连接，首次需一次 UAC 授权。",
        )
    } else {
        (
            "1 / 2",
            "导入订阅链接或 YAML",
            "点左下角切换至「订阅」导入，默认「规则」模式即可。",
        )
    };
    layer()
        .child(mask)
        .child(
            card.child(
                s.row(6.)
                    .child(s.text(count, 12., p.accent, true))
                    .child(bar(p.accent))
                    .child(bar(if second { p.accent } else { p.border }))
                    .child(spacer())
                    .child(
                        button()
                            .accessibility_label("跳过")
                            .on_press(Ui::get().action(Message::TutorialSkip))
                            .child(s.text("跳过", 12., p.text_secondary, true)),
                    ),
            )
            .child(
                s.row(6.)
                    .child(s.image(
                        if second {
                            I::GlobeHemisphereEastFill
                        } else {
                            I::CloudArrowDownDuotone
                        },
                        16.,
                        p.accent,
                    ))
                    .child(s.text(title, 14., p.text_primary, true)),
            )
            .child(s.text(desc, 12., p.text_secondary, false))
            .child(
                s.row(8.)
                    .child(second.then(|| {
                        s.action("上一步", None, Message::TutorialPrev, 28., 12., false, true)
                    }))
                    .child(spacer())
                    .child(s.action(
                        if second { "开始使用" } else { "下一步" },
                        None,
                        Message::TutorialNext,
                        28.,
                        16.,
                        true,
                        true,
                    )),
            ),
        )
        .into_element()
}

pub fn mini_screen() -> AnyElement {
    let ui = Ui::get();
    for (k, m) in [
        ("F7", Message::ShowMain),
        ("escape", Message::ShowMain),
        ("F4", Message::ToggleThemeQuick),
        ("F8", Message::ToggleMiniStyle),
    ] {
        bind(k, m);
    }
    let appearance = ui.observe(|a| {
        (
            a.settings.theme,
            a.display_plan.app_scale_factor,
            a.settings.mini_style,
        )
    });
    let sample = ui.sample(|a| {
        if a.is_connected() {
            (
                true,
                a.speed_down_bps,
                a.speed_up_bps,
                a.speed_history.iter().copied().collect::<Vec<_>>(),
            )
        } else {
            (
                false,
                a.mini_down_bps,
                a.mini_up_bps,
                a.mini_history.iter().copied().collect(),
            )
        }
    });
    let hovered = signal(false);
    dynamic(move || {
        let (theme, scale, kind) = appearance.get();
        let p = TPalette::for_mode(theme);
        let s = Style { scale, pal: p };
        let meter = kind == MiniStyle::Meter;
        let surface = if p.is_dark {
            rgb(0x1b1e24)
        } else {
            rgb(0xffffff)
        };
        let wheel = ui.action(Message::ToggleMiniStyle);
        view()
            .relative()
            .flex_1()
            .overflow_hidden()
            .window_drag(true)
            .border(s.p(1.))
            .border_color(if p.is_dark {
                rgb(0x363c48)
            } else {
                rgb(0xd0d8e4)
            })
            .bg(surface)
            .on_mouse_enter(move |_: &nsh_core::MouseEvent| hovered.set(true))
            .on_mouse_leave(move |_: &nsh_core::MouseEvent| hovered.set(false))
            .on_wheel(move |_: &nsh_core::WheelEvent| wheel())
            .child(dynamic(move || {
                let (on, down, up, history) = sample.get();
                let traffic = down > 0 || up > 0;
                let indicator = if on {
                    p.success
                } else if traffic {
                    p.accent
                } else {
                    p.text_muted
                };
                let dot = canvas(
                    GlowingDotCanvas {
                        color: indicator,
                        glow: on || traffic,
                    }
                    .paint(11., 11., s.scale),
                )
                .w(s.p(11.))
                .h(s.p(11.));
                let speed = |icon, bps, col| {
                    let (num, unit) = format_speed_parts(bps);
                    s.row(2.)
                        .child(s.image(icon, 10., col))
                        .child(s.text(
                            num,
                            12.,
                            if on || bps > 0 {
                                p.text_primary
                            } else {
                                p.text_muted
                            },
                            true,
                        ))
                        .child(s.text(unit, 12., p.text_muted, false))
                };
                let d = speed(
                    I::ArrowDownFill,
                    down,
                    if on {
                        p.success
                    } else if down > 0 {
                        p.accent
                    } else {
                        p.text_muted
                    },
                );
                let u = speed(I::ArrowUpFill, up, if on { p.accent } else { p.text_muted });
                if meter {
                    s.row(0.)
                        .h_full()
                        .child(
                            view()
                                .w(s.p(24.))
                                .h_full()
                                .items_center()
                                .justify_center()
                                .gap(s.p(4.))
                                .border_r(s.p(1.))
                                .border_r_color(p.border_subtle)
                                .child(dot)
                                .child(
                                    s.row(1.).items_end().child(
                                        [4., 7.5, 5.5]
                                            .map(|h| view().w(s.p(2.)).h(s.p(h)).bg(indicator)),
                                    ),
                                ),
                        )
                        .child(
                            view()
                                .flex_1()
                                .h_full()
                                .relative()
                                .justify_center()
                                .pl(s.p(7.))
                                .child(
                                    canvas(
                                        MiniWaveCanvas {
                                            samples: history,
                                            color: indicator,
                                            active: on || traffic,
                                        }
                                        .paint(90., 24., scale),
                                    )
                                    .absolute()
                                    .bottom(px(0.))
                                    .left(px(0.))
                                    .right(px(0.))
                                    .w_full()
                                    .h(s.p(24.)),
                                )
                                .child(d)
                                .child(u),
                        )
                        .into_element()
                } else {
                    s.row(0.)
                        .pl(s.p(7.))
                        .pr(s.p(8.))
                        .h_full()
                        .child(dot)
                        .child(view().w(s.p(5.)))
                        .child(d.w(s.p(62.)))
                        .child(spacer())
                        .child(u.w(s.p(62.)).justify_end())
                        .into_element()
                }
            }))
            .child(when(
                move || hovered.get(),
                move || {
                    view()
                        .window_drag(false)
                        .absolute()
                        .right(s.p(1.))
                        .top(s.p(1.))
                        .w(s.p(28.))
                        .h(s.p(if meter { 20. } else { 30. }))
                        .bg(surface)
                        .child(
                            button()
                                .h_full()
                                .w_full()
                                .items_center()
                                .justify_center()
                                .accessibility_label("返回主窗口")
                                .on_press(Ui::get().action(Message::ShowMain))
                                .child(s.image(
                                    I::ArrowsOutSimpleFill,
                                    if meter { 12. } else { 14. },
                                    p.text_secondary,
                                )),
                        )
                },
            ))
    })
}

const PHONE_STATUS_WIDTH: f32 = 224.;

#[cfg(target_os = "android")]
fn phone_nav_icon(
    s: Style,
    size: f32,
    selected: Memo<bool>,
    icon: impl Fn(bool) -> I + 'static,
) -> Svg {
    svg(move || icon(selected.get()).image_source())
        .w(s.p(size))
        .h(s.p(size))
        .flex_none()
        .text_color(s.pal.text_secondary)
        .style_when(move || selected.get(), move |v| v.text_color(s.pal.accent))
}

fn content_panes(
    s: Style,
    pane: Memo<ActivePane>,
    retain: impl Fn() -> bool + Copy + 'static,
) -> View {
    // Keep visited nodes/settings laid out at the viewport size while switching
    // between them. Leaving this pair or backgrounding releases the inactive page.
    let return_page = |page, build: fn(Style) -> AnyElement| {
        let mounted = signal(false);
        let root = element_ref();
        let focused = signal(false);
        root.on_focus_in(move || focused.set(true));
        root.on_focus_out(move || focused.set(false));
        effect(move || {
            let current = pane.get();
            if current == page {
                mounted.set(true);
            } else if mounted.get_untracked() {
                #[cfg(target_os = "android")]
                let editing = page == ActivePane::Nodes
                    && (focused.get_untracked() || untracked(keyboard_height).0 > 0.);
                #[cfg(not(target_os = "android"))]
                let editing = focused.get_untracked();
                if editing || !matches!(current, ActivePane::Nodes | ActivePane::Settings) || !retain()
                {
                    // A hidden editor must release native keyboard focus.
                    mounted.set(false);
                }
            }
        });
        when(move || mounted.get(), move || {
            let hidden = move || pane.get() != page;
            block_controls(layer().element_ref(&root), hidden)
                .style_when(hidden, |v| v.invisible())
                .child(build(s))
        })
    };
    view()
        .relative()
        .flex_1()
        .min_h(px(0.))
        .child(return_page(ActivePane::Nodes, panes::nodes))
        .child(return_page(ActivePane::Settings, panes::settings))
        .child(dynamic(move || match pane.get() {
            ActivePane::Connections => Some(panes::connections(s)),
            ActivePane::Import => Some(panes::subscriptions(s)),
            ActivePane::Nodes | ActivePane::Settings | ActivePane::About => None,
        }))
}

#[cfg(target_os = "android")]
pub fn phone_screen() -> AnyElement {
    let ui = Ui::get();
    let theme = ui.observe(|a| a.settings.theme);
    effect(move || {
        use t_core::config::ThemeMode;
        set_color_scheme(if theme.get() == ThemeMode::Dark {
            Appearance::Dark
        } else {
            Appearance::Light
        });
    });
    let subscription_tab = element_ref();
    let globe = element_ref();
    let pane = ui.observe(|a| a.pane);
    let modal = ui.observe(|a| {
        (
            !a.settings.disclaimer_accepted,
            a.disclaimer_preview_open,
            a.tutorial_step,
        )
    });
    let back = ui.clone();
    on_back_press(move || {
        let (first, preview, step) = modal.get_untracked();
        if first {
            false
        } else if preview {
            back.send(Message::CloseDisclaimerPreview);
            true
        } else if let Some(step) = step {
            back.send(if step == 0 {
                Message::TutorialSkip
            } else {
                Message::TutorialPrev
            });
            true
        } else if pane.get_untracked() != ActivePane::Nodes {
            back.send(Message::Navigate(ActivePane::Nodes));
            true
        } else {
            false
        }
    });
    let layout = computed(|| {
        let size = nsh_core::element::window();
        let inset = safe_area();
        let width = (size.width - inset.left - inset.right).0;
        let height = (size.height - inset.top - inset.bottom).0;
        let side = width >= 480. && width > height && height < 440.;
        let scale = if side {
            width / (crate::window_plan::DESIGN_WIDTH + PHONE_STATUS_WIDTH)
        } else {
            size.width.0 / crate::window_plan::DESIGN_WIDTH
        };
        (side, scale.clamp(0.80, 1.12))
    });
    dynamic(move || {
        let (side, scale) = layout.get();
        let s = Style {
            scale,
            pal: TPalette::for_mode(theme.get()),
        };
        let p = s.pal;
        crate::controls::scrollbars(s);
        let nav = s
            .row(0.)
            .h(px(56.))
            .flex_none()
            .border_t(px(1.))
            .border_t_color(p.footer_border)
            .bg(p.footer_bg)
            .child(
                PANES
                    .into_iter()
                    .map(|page| {
                        let locked = computed(move || {
                            let (first, preview, step) = modal.get();
                            first
                                || preview
                                || (step.is_some()
                                    && !(step == Some(0) && page == ActivePane::Import))
                        });
                        let selected = computed(move || pane.get() == page);
                        let ui = Ui::get();
                        let tab = button()
                            .accessibility_label(page.label_zh())
                            .disabled(move || locked.get())
                            .selected(move || selected.get())
                            .flex_1()
                            .h_full()
                            .items_center()
                            .justify_center()
                            .gap(px(3.))
                            .on_press(move || {
                                if page == ActivePane::Import && modal.get_untracked().2 == Some(0)
                                {
                                    ui.send(Message::TutorialSkip);
                                }
                                ui.send(Message::Navigate(page));
                            })
                            .child(phone_nav_icon(s, 19., selected, move |on| {
                                pane_icon(page, on)
                            }))
                            .child(
                                s.text(page.label_zh(), 12., p.text_secondary, false)
                                    .style_when(
                                        move || selected.get(),
                                        move |v| {
                                            v.text_color(p.accent).font_weight(FontWeight::BOLD)
                                        },
                                    ),
                            );
                        let cell = view()
                            .h_full()
                            .flex_1()
                            .accessibility_elements_hidden(move || locked.get())
                            .child(tab);
                        if page == ActivePane::Import {
                            cell.element_ref(&subscription_tab)
                        } else {
                            cell
                        }
                    })
                    .collect::<Vec<_>>(),
            );
        let in_settings = computed(move || pane.get() == ActivePane::Settings);
        let gear = s.icon_button_with_image(
            phone_nav_icon(s, 18., in_settings, |on| {
                if on {
                    I::GearSixFill
                } else {
                    I::GearSixDuotone
                }
            }),
            "偏好设置",
            Ui::get().action(Message::OpenPane(ActivePane::Settings)),
        );
        let inset = safe_area();
        let content = view()
            .flex_1()
            .min_h(px(0.))
            .accessibility_elements_hidden(move || modal.get() != (false, false, None))
            .pointer_events(move || {
                if modal.get() == (false, false, None) {
                    nsh_core::PointerEvents::Auto
                } else {
                    nsh_core::PointerEvents::None
                }
            })
            .child(
                s.row(8.)
                    .px(px(14.))
                    .h(px(48.))
                    .bg(p.titlebar_bg)
                    .child(s.text("T", 18., p.text_primary, true))
                    .child(spacer())
                    .child(gear),
            );
        let status = hero(s, Some(globe), side);
        let panes = content_panes(s, pane, || lifecycle() != nsh_core::platform::Lifecycle::Background)
            .min_w(px(0.));
        let content = if side {
            content.child(view().flex_row().flex_1().min_h(px(0.)).child(panes).child(status))
        } else {
            content.child(status).child(panes)
        };
        view()
            .flex_1()
            .pt(inset.top)
            .pb(inset.bottom)
            .pl(inset.left)
            .pr(inset.right)
            .bg(p.window_bg)
            .child(
                view()
                    .relative()
                    .flex_1()
                    .child(content)
                    .child(nav)
                    .child(dynamic(move || {
                        let (first, preview, step) = modal.get();
                        if first || preview {
                            Some(disclaimer(s, preview))
                        } else if let Some(step) = step {
                            Some(anchored_tutorial(
                                s,
                                step,
                                if step == 0 { subscription_tab } else { globe },
                            ))
                        } else {
                            None
                        }
                    })),
            )
    })
}

#[cfg(any(target_os = "android", target_os = "macos"))]
fn anchored_tutorial(s: Style, step: u8, target: nsh_core::element::ElementRef) -> AnyElement {
    let ui = Ui::get();
    let empty = ui.observe(|a| a.nodes.is_empty() && !a.loading_initial);
    let first = step == 0;
    let advance = {
        let ui = ui.clone();
        move || {
            ui.send(Message::TutorialNext);
            if !first && empty.get_untracked() {
                ui.send(Message::Navigate(ActivePane::Import));
            }
        }
    };
    #[cfg(target_os = "macos")]
    {
        bind("escape", Message::TutorialSkip);
        bind("left", Message::TutorialPrev);
        for key in ["enter", "space", "right"] {
            let advance = advance.clone();
            on_key(key, move |_| advance());
        }
    }
    let overlay = element_ref();
    let layout = signal(None);
    let p = s.pal;

    layer()
        .element_ref(&overlay)
        .pointer_events(nsh_core::PointerEvents::BoxNone)
        .on_layout(move |_: &nsh_core::Bounds<Points>| {
            spawn(async move {
                if let (Some(root), Some(control)) =
                    (overlay.measure().await, target.measure().await)
                {
                    let x = (control.page.x - root.page.x).0;
                    let y = (control.page.y - root.page.y).0;
                    layout.set(Some((root.frame.size, x, y, control.frame.size)));
                }
            });
        })
        .child(dynamic(move || {
            let (area, x, y, size) = layout.get()?;
            let (w, h) = (area.width.0, area.height.0);
            let gap = 12.;
            let inset = if first && cfg!(target_os = "android") {
                4.
            } else {
                0.
            };
            let cutout = Rect {
                x: x + inset,
                y: y + inset,
                width: size.width.0 - inset * 2.,
                height: size.height.0 - inset * 2.,
            };
            let mask = canvas(
                TutorialSpotlightCanvas {
                    cutout,
                    is_circle: !first,
                    is_dark: p.is_dark,
                    accent: p.accent,
                }
                .paint(w, h, 1.),
            )
            .w_full()
            .h_full()
            .pointer_events(nsh_core::PointerEvents::None);

            let beside = !first && w > h;
            let available_width = if beside { x } else { w };
            let card_width = (available_width - 2. * gap).clamp(1., 360.);
            let left =
                (x + (size.width.0 - card_width) / 2.).clamp(gap, (w - card_width - gap).max(gap));
            let card = view()
                .absolute()
                .left(px(if beside {
                    (x - card_width - gap).max(gap)
                } else {
                    left
                }))
                .w(px(card_width))
                .px(px(14.))
                .py(px(10.))
                .gap(px(6.))
                .rounded(px(10.))
                .border(px(1.))
                .border_color(p.border)
                .bg(p.window_bg);
            let card = if first {
                card.bottom(px((h - y + gap).max(gap)))
            } else if beside {
                card.top(px(gap))
            } else {
                card.top(px(y + size.height.0 + gap))
            };
            let go_import = !first && empty.get();
            let card = card
                .child(
                    s.row(8.)
                        .child(s.text(
                            if first { "导入订阅" } else { "连接 VPN" },
                            16.,
                            p.text_primary,
                            true,
                        ))
                        .child(spacer())
                        .child(s.text(
                            if first { "1 / 2" } else { "2 / 2" },
                            12.,
                            p.text_muted,
                            false,
                        )),
                )
                .child(s.text(
                    if first {
                        if cfg!(target_os = "macos") {
                            "点左下角的「节点」打开订阅页，即可添加订阅链接或本地 YAML。"
                        } else {
                            "点下方「订阅」即可添加订阅链接或本地 YAML。"
                        }
                    } else {
                        "在「节点」选好节点，再点右上角的地球连接。首次连接时，按系统提示授权。"
                    },
                    14.,
                    p.text_secondary,
                    false,
                ))
                .child(
                    s.row(8.)
                        .child(guide_button(
                            s,
                            if first { "跳过" } else { "上一步" },
                            false,
                            ui.action(if first {
                                Message::TutorialSkip
                            } else {
                                Message::TutorialPrev
                            }),
                        ))
                        .child(spacer())
                        .child(guide_button(
                            s,
                            if first {
                                "下一步"
                            } else if go_import {
                                "去导入"
                            } else {
                                "完成"
                            },
                            true,
                            advance.clone(),
                        )),
                );
            Some(
                layer()
                    .pointer_events(nsh_core::PointerEvents::BoxNone)
                    .child(mask)
                    .child(card),
            )
        }))
        .into_element()
}

#[cfg(any(target_os = "android", target_os = "macos"))]
fn guide_button(
    s: Style,
    label: &'static str,
    primary: bool,
    action: impl Fn() + 'static,
) -> impl IntoElement {
    let p = s.pal;
    button()
        .accessibility_label(label)
        .min_h(if cfg!(target_os = "macos") {
            s.p(30.)
        } else {
            px(48.)
        })
        .px(px(14.))
        .rounded(px(6.))
        .items_center()
        .justify_center()
        .bg(if primary { p.accent } else { p.surface_card })
        .on_press(action)
        .child(s.text(
            label,
            14.,
            if primary {
                p.window_bg
            } else {
                p.text_secondary
            },
            true,
        ))
}
