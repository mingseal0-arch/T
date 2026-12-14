use crate::{
    app::{ActivePane, ConnSort, DnsKind, Message, SettingsModal},
    controls::{Style, layer, spacer},
    desktop::Ui,
    format::{format_bytes, format_delay, subscription_expiry, subscription_quota, truncate_visual},
    globe::{ModeSliderCanvas, ToggleSwitchCanvas},
    icons::PhosphorIcon as I,
    theme::TPalette,
};
use nsh_base::button;
use nsh_core::prelude::*;
use t_core::config::{AppSettings, ProfileSource, ProxyMode, ThemeMode};

#[cfg(windows)]
use t_core::win_net::{HelperServiceState, is_process_elevated};

pub fn delay_color(ms: Option<u32>, p: TPalette) -> Rgba {
    match ms {
        Some(0..=300) => p.success,
        Some(301..=600) => p.warning,
        Some(_) => p.delay_slow,
        None => p.text_muted,
    }
}
fn heading(s: Style, icon: I, label: &str) -> View {
    s.row(6.)
        .items_center()
        .child(s.image(icon, 16., s.pal.accent))
        .child(s.text(label, 13., s.pal.text_primary, true))
}
fn header(s: Style, title: &str) -> View {
    let p = s.pal;
    view()
        .relative()
        .h(s.p(36.))
        .flex_none()
        .items_center()
        .justify_center()
        .border_b(s.p(1.))
        .border_b_color(p.border_subtle)
        .child(s.text(title, 14., p.text_primary, true))
        .child(
            view()
                .absolute()
                .left(s.p(8.))
                .h_full()
                .justify_center()
                .child(
                    button()
                        .accessibility_label("返回节点")
                        .h(s.p(26.))
                        .px(s.p(6.))
                        .rounded(s.p(5.))
                        .items_center()
                        .flex_row()
                        .gap(s.p(4.))
                        .hover(move |v| v.bg(p.surface_hover))
                        .on_press(Ui::get().action(Message::Navigate(ActivePane::Nodes)))
                        .child(s.image(I::ArrowLeftDuotone, 14., p.accent))
                        .child(s.text("返回节点", 12., p.accent, true)),
                ),
        )
}
fn banner(s: Style, nodes: bool) -> AnyElement {
    let msg = Ui::get().observe(move |a| {
        a.banner_msg
            .clone()
            .map(|(err, txt)| (err, txt, true))
            .or_else(|| {
                if nodes {
                    a.active_node_probe_banner().map(|txt| (true, txt, false))
                } else {
                    None
                }
            })
    });
    dynamic(move || {
        msg.get().map(|(err, txt, dismiss)| {
            let p = s.pal;
            let fg = if err { p.danger } else { p.success };
            let bg = if err { p.danger_soft } else { p.success_soft };
            let item = s
                .row(6.)
                .px(s.p(9.))
                .py(s.p(5.))
                .bg(bg)
                .rounded(s.p(6.))
                .child(s.image(
                    if err {
                        I::WarningCircleFill
                    } else {
                        I::CheckCircleFill
                    },
                    14.,
                    fg,
                ))
                .child(s.text(txt, 12., fg, false).flex_1())
                .child(dismiss.then(|| {
                    button()
                        .accessibility_label("关闭提示")
                        .on_press(Ui::get().action(Message::DismissBanner))
                        .child(s.image(I::XRegular, 12., fg))
                }));
            if nodes {
                view().px(s.p(12.)).py(s.p(3.)).child(item)
            } else {
                view().child(item)
            }
        })
    })
}
fn chip(
    s: Style,
    label: &str,
    icon: Option<I>,
    msg: Message,
    active: bool,
    enabled: bool,
) -> AnyElement {
    let p = s.pal;
    let ink = if !enabled {
        p.text_muted
    } else if active {
        p.accent
    } else {
        p.text_secondary
    };
    button()
        .accessibility_label(label.to_owned())
        .disabled(!enabled)
        .h(s.p(24.))
        .px(s.p(7.))
        .rounded(s.p(5.))
        .border(s.p(1.))
        .border_color(if active { p.accent } else { p.border })
        .bg(if active {
            p.row_selected_bg
        } else {
            p.surface_card
        })
        .hover(move |v| v.bg(p.surface_hover))
        .flex_row()
        .gap(s.p(4.))
        .items_center()
        .justify_center()
        .accessibility_label(label.to_owned())
        .on_press(Ui::get().action(msg))
        .child(icon.map(|i| {
            s.image(
                i,
                12.,
                if matches!(i, I::LightningFill) && enabled {
                    p.warning
                } else if matches!(i, I::TrashDuotone) {
                    p.danger
                } else {
                    ink
                },
            )
        }))
        .child(s.text(
            label,
            12.,
            ink,
            active || label == "测速" || label == "取消",
        ))
        .into_element()
}
pub fn nodes(s: Style) -> AnyElement {
    let ui = Ui::get();
    let p = s.pal;
    let mode = ui.observe(|a| a.settings.mode);
    let subhead = ui.observe(|a| {
        (
            a.active_profile()
                .map(|p| truncate_visual(&p.name, 16))
                .unwrap_or_else(|| "未导入配置".into()),
            a.nodes.len(),
            a.delay_progress(),
            a.loading_initial,
            a.nodes.iter().any(|n| n.delay_ms.is_some()),
            a.sort_by_delay,
            a.settings.compact_nodes,
            a.profiles.len(),
            a.profile_switcher_open,
        )
    });
    let switcher_state = ui.observe(|a| {
        (
            a.profile_switcher_open,
            a.profiles.clone(),
            a.settings.active_profile_id.clone(),
            a.rename_profile_id.clone(),
        )
    });
    let rename_draft_nodes = ui.observe(|a| a.rename_profile_draft.clone());
    let modes = [ProxyMode::Rule, ProxyMode::Global, ProxyMode::Direct];
    let pill = signal(
        modes
            .iter()
            .position(|m| *m == mode.get_untracked())
            .unwrap_or(0) as f32,
    );
    let pill_epoch = signal(0u64);
    effect(move || {
        let target = modes.iter().position(|m| *m == mode.get()).unwrap_or(0) as f32;
        if target != pill.get_untracked() {
            let generation = pill_epoch.get_untracked().wrapping_add(1);
            pill_epoch.set(generation);
            spawn(async move {
                loop {
                    timer(std::time::Duration::from_millis(16)).await;
                    if pill_epoch.get_untracked() != generation {
                        break;
                    }
                    let n = pill.get_untracked();
                    if (n - target).abs() < 0.005 {
                        pill.set(target);
                        break;
                    }
                    pill.set(n + (target - n) * 0.3);
                }
            });
        }
    });
    let mode_row = s
        .row(0.)
        .h(s.p(40.))
        .px(s.p(12.))
        .flex_none()
        .bg(p.mode_bar_bg)
        .border_b(s.p(1.))
        .border_b_color(p.border)
        .child(
            view()
                .relative()
                .w(s.p(134.))
                .h(s.p(28.))
                .child(
                    canvas(move || {
                        ModeSliderCanvas {
                            palette: p,
                            pill_pos: pill.get(),
                        }
                        .paint(134., 28., s.scale)
                    })
                    .w_full()
                    .h_full(),
                )
                .child(
                    layer()
                        .p(s.p(2.))
                        .flex_row()
                        .gap(s.p(2.))
                        .child(modes.map(|m| {
                            let active = move || mode.get() == m;
                            button()
                                .w(s.p(42.))
                                .h_full()
                                .selected(active)
                                .items_center()
                                .justify_center()
                                .accessibility_label(m.label_zh())
                                .on_press(Ui::get().action(Message::SelectMode(m)))
                                .child(s.text(m.label_zh(), 12., p.text_secondary, false)
                                    .style_when(active, move |v| {
                                        v.text_color(p.seg_active_text).font_weight(FontWeight::BOLD)
                                    }))
                        })),
                ),
        );
    let sub = dynamic(move || {
        let (name, n, progress, loading, delays, sort, compact, profile_count, switcher_open) = subhead.get();
        let busy = progress.is_some();
        let title = match progress {
            Some((_, done)) => format!("测速中  {done}/{n}"),
            None if loading => "正在加载订阅…".into(),
            None => name,
        };
        s.row(6.)
            .h(s.p(32.))
            .px(s.p(12.))
            .flex_none()
            .border_b(s.p(1.))
            .border_b_color(p.border_subtle)
            .child(if profile_count > 0 && !busy && !loading {
                button()
                    .flex_1()
                    .h(s.p(24.))
                    .px(s.p(6.))
                    .rounded(s.p(5.))
                    .flex_row()
                    .items_center()
                    .gap(s.p(4.))
                    .bg(if switcher_open { p.accent_soft } else { p.window_bg })
                    .hover(move |v| v.bg(p.surface_hover))
                    .accessibility_label("切换订阅")
                    .on_press(Ui::get().action(Message::ToggleProfileSwitcher))
                    .child(s.image(I::FoldersDuotone, 13., p.accent))
                    .child(
                        s.text(title, 12., p.text_primary, true)
                            .number_of_lines(1),
                    )
                    .child(s.image(I::CaretDownRegular, 11., p.text_muted))
                    .into_element()
            } else {
                s.text(title, 12., p.text_secondary, true)
                    .flex_1()
                    .number_of_lines(1)
                    .into_element()
            })
            .child(chip(
                s,
                if busy { "取消" } else { "测速" },
                (!busy).then_some(I::LightningFill),
                progress.map_or(Message::StartDelayTest, |(id, _)| Message::CancelDelayTest(id)),
                false,
                n > 0,
            ))
            .child(chip(
                s,
                if compact { "标准" } else { "紧凑" },
                Some(I::SlidersHorizontalDuotone),
                Message::ToggleCompactNodes,
                compact,
                n > 0,
            ))
            .child((delays && !busy).then(|| {
                chip(
                    s,
                    if sort { "按延迟" } else { "排序" },
                    Some(if sort {
                        I::SortAscendingFill
                    } else {
                        I::SortAscendingDuotone
                    }),
                    Message::ToggleSortByDelay,
                    sort,
                    true,
                )
            }))
    });
    let switcher_panel = dynamic(move || {
        let (open, profs, active_id, rename_id) = switcher_state.get();
        if !open || profs.is_empty() {
            return None;
        }
        let mut col = s
            .card()
            .mx(s.p(12.))
            .mt(s.p(6.))
            .mb(s.p(2.))
            .px(s.p(8.))
            .py(s.p(6.))
            .gap(s.p(4.));
        for prof in profs {
            let is_active = active_id.as_ref() == Some(&prof.id);
            let is_renaming = rename_id.as_ref() == Some(&prof.id);
            if is_renaming {
                col = col.child(
                    s.row(6.)
                        .child(s.field(
                            "输入新的订阅名称…",
                            rename_draft_nodes,
                            Message::RenameProfileInputChanged,
                            Some(Message::CommitRenameProfile),
                        ))
                        .child(chip(s, "保存", None, Message::CommitRenameProfile, true, true))
                        .child(chip(s, "取消", None, Message::CancelRenameProfile, false, true)),
                );
            } else {
                col = col.child(
                    s.row(6.)
                        .items_center()
                        .child(
                            button()
                                .flex_1()
                                .px(s.p(6.))
                                .py(s.p(4.))
                                .rounded(s.p(5.))
                                .flex_row()
                                .items_center()
                                .gap(s.p(6.))
                                .bg(if is_active { p.row_selected_bg } else { p.surface_card })
                                .hover(move |v| v.bg(p.surface_hover))
                                .on_press(Ui::get().action(Message::ActivateProfile(prof.id.clone())))
                                .child(s.text(
                                    truncate_visual(&prof.name, 22),
                                    12.,
                                    if is_active { p.accent } else { p.text_primary },
                                    is_active,
                                )),
                        )
                        .child(chip(
                            s,
                            "改名",
                            Some(I::SlidersHorizontalDuotone),
                            Message::StartRenameProfile(prof.id.clone()),
                            false,
                            true,
                        )),
                );
            }
        }
        Some(col)
    });
    let count = ui.observe(|a| a.nodes.len());
    let has = computed(move || count.get() > 0);
    let loading = ui.observe(|a| a.loading_initial);
    view()
        .flex_1()
        .min_h(px(0.))
        .child(mode_row)
        .child(sub)
        .child(switcher_panel)
        .child(banner(s, true))
        .child(when(
            move || !has.get() && !loading.get(),
            move || {
                view()
                    .flex_1()
                    .justify_center()
                    .items_center()
                    .gap(s.p(8.))
                    .child(s.text("先导入订阅或本地 YAML", 14., p.text_primary, true))
                    .child(view().h(s.p(4.)))
                    .child(
                        s.row(8.)
                            .child(s.action(
                                "导入订阅链接",
                                Some(I::CloudArrowDownFill),
                                Message::Navigate(ActivePane::Import),
                                32.,
                                14.,
                                true,
                                true,
                            ))
                            .child(s.action(
                                "导入本地 YAML",
                                Some(I::FileCodeDuotone),
                                Message::PickLocalYaml,
                                32.,
                                12.,
                                false,
                                true,
                            )),
                    )
            },
        ))
        .child({
            let compact_sig = ui.observe(|a| a.settings.compact_nodes);
            dynamic(move || {
                let is_compact = compact_sig.get();
                has.get().then(|| node_list(s, count, is_compact))
            })
        })
        .into_element()
}
fn node_list(s: Style, count: Memo<usize>, compact_now: bool) -> View {
    let ui = Ui::get();
    let p = s.pal;
    let row_px = if compact_now { 34. } else { 44. };
    // Fractional desktop row heights accumulate rounding error over thousands of rows.
    #[cfg(not(target_os = "android"))]
    let row_height = px(s.p(row_px).0.round());
    #[cfg(target_os = "android")]
    let row_height = s.p(row_px);
    let query = ui.observe(|a| a.node_query.clone());
    let nodes = ui.observe(|a| a.nodes.clone());
    let aliases = ui.observe(|a| a.settings.node_aliases.clone());
    let rename_node_target = ui.observe(|a| a.rename_node_target.clone());
    let rename_node_draft = ui.observe(|a| a.rename_node_draft.clone());
    let sort = ui.observe(|a| a.sort_by_delay);
    // Keep only indices for the filtered order; the model and the visible rows share one snapshot.
    let rows = computed(move || {
        let q = query.with(|text| text.trim().to_lowercase());
        let all = nodes.get();
        let alias_map = aliases.get();
        let mut order: Vec<_> = (0..all.len())
            .filter(|&i| {
                let n = &all[i];
                let disp = alias_map.get(&n.name).map(String::as_str).unwrap_or("");
                q.is_empty()
                    || [n.name.as_str(), disp, n.region_code.as_str(), n.protocol.as_str()]
                        .iter()
                        .any(|v| v.to_lowercase().contains(&q))
            })
            .collect();
        if sort.get() {
            order.sort_by_key(|&i| {
                let n = &all[i];
                (n.delay_ms.is_none(), n.delay_error.is_some(), n.delay_ms)
            });
        }
        (all, order)
    });
    let selected = ui.observe(|a| a.active_node().map(|n| n.name.clone()));
    let list_ref = element_ref();
    let idx = computed(move || {
        selected.with(|sel| {
            rows.with(|(all, order)| {
                order
                    .iter()
                    .position(|&i| Some(&all[i].name) == sel.as_ref())
            })
        })
    });
    let reveal = move |i: usize| {
        #[cfg(not(target_os = "android"))]
        if i + 1 == rows.with_untracked(|(_, order)| order.len()) {
            list_ref.scroll_to_end(false);
            return;
        }
        list_ref.scroll_to_index(i as u32, nsh_core::geometry::Percentage(0.5), px(0.), false);
    };
    effect(move || {
        if let Some(i) = idx.get() { reveal(i); }
    });
    let list = virtual_list(
        move || rows.with(|(_, order)| order.len()),
        move |at| {
            let row = computed(move || {
                rows.with(|(all, order)| order.get(at.index()).map(|&i| all[i].clone()))
            });
            let active = computed(move || {
                selected.with(|sel| {
                    row.with(|n| n.as_ref().is_some_and(|n| sel.as_ref() == Some(&n.name)))
                })
            });
            dynamic(move || {
                row.get().map(|n| {
                    let active = active.get();
                    let raw_name = n.name;
                    let disp_name = aliases.with(|m| {
                        m.get(&raw_name)
                            .map(String::as_str)
                            .filter(|s| !s.trim().is_empty())
                            .unwrap_or(&raw_name)
                            .to_string()
                    });
                    let geo = if n.region_code == "GLOBAL" {
                        "GL"
                    } else {
                        &n.region_code
                    };
                    let fg = if active {
                        p.geo_active_text
                    } else {
                        p.geo_text
                    };
                    let bg = if active { p.geo_active_bg } else { p.geo_bg };
                    let delay = format_delay(n.delay_ms, n.delay_error);
                    let geo = view()
                        .w(s.p(28.))
                        .h(s.p(19.))
                        .rounded(s.p(4.))
                        .bg(bg)
                        .items_center()
                        .justify_center()
                        .child(s.text(geo, 11., fg, true));
                    let content = s
                        .row(6.)
                        .flex_1()
                        .pl(s.p(9.))
                        .pr(s.p(14.))
                        .child(geo.mr(s.p(2.)))
                        .child(
                            s.text(
                                truncate_visual(&disp_name, 28),
                                12.5,
                                if active {
                                    p.text_primary
                                } else {
                                    p.text_secondary
                                },
                                active,
                            )
                            .number_of_lines(1)
                            .flex_1(),
                        )
                        .child(
                            view()
                                .px(s.p(5.))
                                .py(s.p(1.))
                                .rounded(s.p(4.))
                                .bg(p.pill_bg)
                                .child(s.text(n.protocol, 10.5, p.text_muted, false)),
                        )
                        .child(view().w(s.p(44.)).items_end().child(s.text(
                            delay,
                            12.,
                            delay_color(n.delay_ms, p),
                            n.delay_ms.is_some(),
                        )))
                        .child(
                            button()
                                .w(s.p(22.))
                                .h(s.p(22.))
                                .rounded(s.p(4.))
                                .items_center()
                                .justify_center()
                                .hover(move |v| v.bg(p.surface_hover))
                                .accessibility_label("修改节点名称")
                                .on_press(Ui::get().action(Message::StartRenameNode(raw_name.clone())))
                                .child(s.image(I::SlidersHorizontalDuotone, 12., p.text_muted)),
                        );
                    button()
                        .selected(active)
                        .accessibility_label(disp_name.clone())
                        .when(truncate_visual(&disp_name, 28) != disp_name, |v| {
                            v.tooltip(
                                s.text(disp_name.clone(), 12., p.text_primary, false)
                                    .bg(p.surface_card),
                            )
                        })
                        .h(row_height)
                        .border_b(s.p(1.))
                        .border_b_color(p.border_subtle)
                        .flex_row()
                        .items_center()
                        .bg(if active {
                            p.row_selected_bg
                        } else {
                            p.window_bg
                        })
                        .hover(move |v| v.bg(p.surface_hover))
                        .on_press(Ui::get().action(Message::SelectNode(raw_name)))
                        .child(view().h_full().w(s.p(3.)).bg(if active {
                            p.accent
                        } else {
                            p.window_bg
                        }))
                        .child(content)
                })
            })
        },
    )
    .keys(move || {
        rows.with(|(all, order)| {
            order
                .iter()
                .map(|&i| all[i].name.clone())
                .collect::<Vec<_>>()
        })
    });
    // Desktop mounts can run the selection effect before the list ref is attached.
    #[cfg(not(target_os = "android"))]
    let list = match idx.get_untracked() {
        Some(i) if i > 0 && i + 1 == rows.with_untracked(|(_, order)| order.len()) => list.initial_scroll_at_end(),
        Some(i) if i > 0 => list.initial_scroll_index(i),
        _ => list,
    };
    #[cfg(not(target_os = "android"))]
    let list = {
        // Scroll once with the measured viewport. The first render may still have
        // the provisional height from mounting the asynchronous profile.
        let mounted = std::cell::Cell::new(false);
        list.follow_end(px(1.)).on_layout(move |b: &nsh_core::Bounds<Points>| {
            if b.size.height.0 > 0. && !mounted.replace(true) && let Some(i) = idx.get_untracked() {
                request_animation_frame(move |_| {
                    if idx.get_untracked() == Some(i) { reveal(i); }
                });
            }
        })
    };
    let list = list.element_ref(&list_ref)
        .estimated_item_size(row_height)
        .empty(s.text("无匹配节点", 12., p.text_muted, false).p(s.p(12.)))
        .flex_1();
    let rename_node_panel = dynamic(move || {
        rename_node_target.get().map(|_| {
            s.row(6.)
                .px(s.p(12.))
                .py(s.p(4.))
                .child(s.field(
                    "输入新的节点名称（留空恢复原名）…",
                    rename_node_draft,
                    Message::RenameNodeInputChanged,
                    Some(Message::CommitRenameNode),
                ))
                .child(chip(s, "保存", None, Message::CommitRenameNode, true, true))
                .child(chip(s, "取消", None, Message::CancelRenameNode, false, true))
        })
    });
    view()
        .min_h(px(0.))
        .flex_1()
        .child(when(
            move || count.get() > 0,
            move || {
                s.row(6.)
                    .px(s.p(12.))
                    .py(s.p(4.))
                    .child(s.image(I::MagnifyingGlassDuotone, 14., p.text_muted))
                    .child(s.field(
                        "筛选节点（名称 / 地区 / 协议）…",
                        query,
                        Message::NodeSearchChanged,
                        None,
                    ))
                    .child(when(
                        move || !query.get().is_empty(),
                        move || {
                            button()
                                .w(s.p(24.))
                                .accessibility_label("清除筛选")
                                .on_press(Ui::get().action(Message::ClearNodeSearch))
                                .child(s.image(I::XCircleFill, 14., p.text_muted))
                        },
                    ))
            },
        ))
        .child(rename_node_panel)
        .child(list)
}
pub fn connections(s: Style) -> AnyElement {
    let ui = Ui::get();
    let p = s.pal;
    let connected = ui.observe(|a| a.is_connected());
    let conns = ui.observe(|a| a.connections.clone());
    let query = ui.observe(|a| a.conn_query.clone());
    let sort_mode = ui.observe(|a| a.conn_sort);
    let dns_logs = ui.observe(|a| a.dns_logs.clone());
    let toolbar = view()
        .px(s.p(12.))
        .py(s.p(6.))
        .gap(s.p(6.))
        .child(
            s.row(6.)
                .child(s.field(
                    "筛选连接（域名 / IP / 进程 / 规则）…",
                    query,
                    Message::ConnSearchChanged,
                    None,
                ))
                .child(when(
                    move || !query.get().is_empty(),
                    move || {
                        button()
                            .w(s.p(24.))
                            .accessibility_label("清除筛选")
                            .on_press(Ui::get().action(Message::ClearConnSearch))
                            .child(s.image(I::XCircleFill, 14., p.text_muted))
                    },
                )),
        )
        .child(
            s.row(6.)
                .child(dynamic(move || {
                    let mode = sort_mode.get();
                    chip(
                        s,
                        &format!("排序:{}", mode.label_zh()),
                        Some(I::SortAscendingDuotone),
                        Message::CycleConnSort,
                        false,
                        true,
                    )
                }))
                .child(chip(
                    s,
                    "历史与统计",
                    Some(I::FoldersDuotone),
                    Message::OpenSettingsModal(SettingsModal::ConnHistory),
                    false,
                    true,
                ))
                .child(spacer())
                .child(chip(
                    s,
                    "断开全部",
                    Some(I::TrashDuotone),
                    Message::CloseAllConnections,
                    false,
                    true,
                )),
        );
    let dns_box = s
        .card()
        .px(s.p(9.))
        .py(s.p(6.))
        .gap(s.p(5.))
        .child(
            s.row(6.)
                .items_center()
                .child(s.text("内核警告与诊断日志", 12., p.text_primary, true).flex_1())
                .child(chip(
                    s,
                    "刷新日志",
                    Some(I::ArrowsClockwiseDuotone),
                    Message::RefreshConnections,
                    false,
                    true,
                )),
        )
        .child(dynamic(move || {
            let logs = dns_logs.get();
            if logs.is_empty() {
                return s
                    .text("暂无内核警告日志（当前运行正常）", 11., p.text_muted, false)
                    .into_element();
            }
            let mut box_col = view().gap(s.p(2.));
            for line in logs.into_iter().take(8) {
                box_col = box_col.child(
                    s.text(line, 10.5, p.text_muted, false)
                        .number_of_lines(1),
                );
            }
            box_col.into_element()
        }));
    let body = dynamic(move || {
        if !connected.get() {
            return s
                .card()
                .px(s.p(12.))
                .py(s.p(14.))
                .items_center()
                .child(s.text("开启 TUN 连接后即可查看实时连接", 12.5, p.text_muted, false))
                .into_element();
        }
        let q = query.get().trim().to_ascii_lowercase();
        let mut list: Vec<_> = conns
            .get()
            .into_iter()
            .filter(|c| {
                q.is_empty()
                    || c.target.to_ascii_lowercase().contains(&q)
                    || c.destination_ip.to_ascii_lowercase().contains(&q)
                    || c.process.to_ascii_lowercase().contains(&q)
                    || c.rule.to_ascii_lowercase().contains(&q)
                    || c.chain.to_ascii_lowercase().contains(&q)
            })
            .collect();
        match sort_mode.get() {
            ConnSort::Traffic => list.sort_by(|a, b| (b.download + b.upload).cmp(&(a.download + a.upload))),
            ConnSort::Download => list.sort_by(|a, b| b.download.cmp(&a.download)),
            ConnSort::Upload => list.sort_by(|a, b| b.upload.cmp(&a.upload)),
            ConnSort::Target => list.sort_by(|a, b| a.target.cmp(&b.target)),
            ConnSort::Process => list.sort_by(|a, b| a.process.cmp(&b.process)),
        }
        if list.is_empty() {
            return s
                .card()
                .px(s.p(12.))
                .py(s.p(14.))
                .items_center()
                .child(s.text("暂无匹配的活跃连接", 12.5, p.text_muted, false))
                .into_element();
        }
        let mut col = view().gap(s.p(5.));
        for c in list {
            let target = c.target.clone();
            let proc_name = c.process.clone();
            let id = c.id.clone();
            let proto = if c.destination_port.is_empty() {
                c.network.clone()
            } else {
                format!("{}:{}", c.network, c.destination_port)
            };
            let traffic = format!("↓ {}  ↑ {}", format_bytes(c.download), format_bytes(c.upload));
            let mut meta_parts = Vec::new();
            if !proc_name.is_empty() {
                meta_parts.push(format!("[{proc_name}]"));
            }
            if !c.rule.is_empty() {
                meta_parts.push(c.rule.clone());
            }
            if !c.chain.is_empty() {
                meta_parts.push(c.chain.clone());
            }
            let meta = meta_parts.join(" · ");
            let chain_upper = c.chain.to_ascii_uppercase();
            let (route_label, route_fg, route_bg) = if chain_upper.contains("DIRECT") {
                ("直连", p.success, p.pill_bg)
            } else if chain_upper.contains("REJECT") {
                ("拦截", p.danger, p.pill_bg)
            } else {
                ("代理", p.accent, p.accent_soft)
            };
            let route_badge = view()
                .px(s.p(5.))
                .py(s.p(1.))
                .rounded(s.p(4.))
                .bg(route_bg)
                .child(s.text(route_label, 10.5, route_fg, true));
            let row_card = s
                .card()
                .px(s.p(9.))
                .py(s.p(6.))
                .gap(s.p(4.))
                .child(
                    s.row(6.)
                        .items_center()
                        .child(route_badge)
                        .child(
                            s.text(target.clone(), 12.5, p.text_primary, true)
                                .flex_1()
                                .number_of_lines(1),
                        )
                        .child(s.text(proto, 11., p.text_muted, false))
                        .child(s.text(traffic, 11., p.text_secondary, false)),
                )
                .child(
                    s.row(5.)
                        .child(
                            s.text(meta, 11., p.text_muted, false)
                                .flex_1()
                                .number_of_lines(1),
                        )
                        .child(chip(
                            s,
                            "直连",
                            None,
                            Message::AddDirectRuleValue(target.clone()),
                            false,
                            !target.is_empty(),
                        ))
                        .child(chip(
                            s,
                            "代理",
                            None,
                            Message::AddProxyRuleValue(target),
                            false,
                            !c.target.is_empty(),
                        ))
                        .child(
                            button()
                                .w(s.p(20.))
                                .h(s.p(20.))
                                .items_center()
                                .justify_center()
                                .accessibility_label("断开此连接")
                                .on_press(Ui::get().action(Message::CloseConnection(id)))
                                .child(s.image(I::XCircleFill, 13., p.text_muted)),
                        ),
                );
            col = col.child(row_card);
        }
        col.into_element()
    });
    view()
        .flex_1()
        .min_h(px(0.))
        .child(header(s, "实时连接监控"))
        .child(toolbar)
        .child(
            scroll()
                .flex_1()
                .child(
                    view()
                        .px(s.p(12.))
                        .pb(s.p(10.))
                        .gap(s.p(6.))
                        .child(banner(s, false))
                        .child(body)
                        .child(dns_box),
                ),
        )
        .into_element()
}

pub fn subscriptions(s: Style) -> AnyElement {
    let ui = Ui::get();
    let p = s.pal;
    let draft = ui.observe(|a| a.url_draft.clone());
    let busy = ui.observe(|a| a.importing_busy);
    let profiles = ui.observe(|a| (a.profiles.clone(), a.settings.active_profile_id.clone()));
    let refresh_hours = ui.observe(|a| a.settings.auto_refresh_hours);
    let url = s
        .card()
        .px(s.p(9.))
        .py(s.p(7.))
        .gap(s.p(6.))
        .child(heading(s, I::LinkSimpleDuotone, "订阅链接 / 节点 URI"))
        .child(
            s.row(6.)
                .child(s.field(
                    "粘贴订阅链接或节点 URI…",
                    draft,
                    Message::UrlInputChanged,
                    Some(Message::SubmitUrlImport),
                ))
                .child(dynamic(move || {
                    s.row(5.)
                        .child(s.action(
                            if busy.get() { "导入中" } else { "导入" },
                            None,
                            Message::SubmitUrlImport,
                            30.,
                            14.,
                            true,
                            !busy.get(),
                        ))
                        .child(s.action(
                            "剪贴板",
                            None,
                            Message::ImportFromClipboard,
                            30.,
                            10.,
                            false,
                            !busy.get(),
                        ))
                })),
        );
    let local = s
        .card()
        .px(s.p(9.))
        .py(s.p(7.))
        .flex_row()
        .items_center()
        .gap(s.p(6.))
        .child(
            view()
                .flex_1()
                .gap(s.p(2.))
                .child(heading(s, I::FolderOpenDuotone, "导入本地 YAML 配置文件"))
                .child(s.text(
                    "支持 Clash / sing-box .yaml、.yml 与 .json 文件",
                    12.,
                    p.text_muted,
                    false,
                )),
        )
        .child(dynamic(move || {
            s.action(
                "选择文件…",
                None,
                Message::PickLocalYaml,
                28.,
                10.,
                false,
                !busy.get(),
            )
        }));
    let rename_id_sub = ui.observe(|a| a.rename_profile_id.clone());
    let rename_draft_sub = ui.observe(|a| a.rename_profile_draft.clone());
    let saved = dynamic(move || {
        let (items, active) = profiles.get();
        let rename_target = rename_id_sub.get();
        if items.is_empty() {
            return view();
        }
        let mut col = view().gap(s.p(8.)).child(s.text(
            format!("已保存配置 ({})", items.len()),
            12.,
            p.text_secondary,
            true,
        ));
        for prof in items {
            let selected = active.as_ref() == Some(&prof.id);
            let (kind, refresh) = match prof.source {
                ProfileSource::Url { url } => (
                    "订阅",
                    Some(chip(
                        s,
                        "更新",
                        Some(I::ArrowsClockwiseDuotone),
                        Message::RefreshUrlProfile(prof.id.clone(), url),
                        false,
                        !busy.get(),
                    )),
                ),
                ProfileSource::LocalFile { .. } => ("本地", None),
            };
            let name = truncate_visual(&prof.name, if refresh.is_some() { 13 } else { 18 });
            let activate = button()
                .flex_1()
                .py(s.p(2.))
                .px(s.p(4.))
                .items_start()
                .gap(s.p(1.))
                .accessibility_label(prof.name)
                .on_press(Ui::get().action(Message::ActivateProfile(prof.id.clone())))
                .child(s.text(name, 14., p.text_primary, true).number_of_lines(1))
                .child(s.text(kind, 12., p.text_muted, false));
            let actions = s.row(6.)
                .child(activate)
                .child(refresh)
                .child(chip(
                    s,
                    "改名",
                    Some(I::SlidersHorizontalDuotone),
                    Message::StartRenameProfile(prof.id.clone()),
                    false,
                    true,
                ))
                .child(chip(
                    s,
                    "编辑",
                    Some(I::FileCodeDuotone),
                    Message::OpenProfileFile(prof.id.clone()),
                    false,
                    true,
                ))
                .child(chip(
                    s,
                    "删除",
                    Some(I::TrashDuotone),
                    Message::DeleteProfile(prof.id.clone()),
                    false,
                    true,
                ));
            let mut card = s.card()
                .px(s.p(9.))
                .py(s.p(6.))
                .gap(s.p(4.))
                .bg(if selected { p.row_selected_bg } else { p.surface_card })
                .border_color(if selected { p.accent } else { p.border })
                .child(actions);
            if rename_target.as_ref() == Some(&prof.id) {
                card = card.child(
                    s.row(6.)
                        .child(s.field(
                            "输入新的订阅名称…",
                            rename_draft_sub,
                            Message::RenameProfileInputChanged,
                            Some(Message::CommitRenameProfile),
                        ))
                        .child(chip(s, "保存", None, Message::CommitRenameProfile, true, true))
                        .child(chip(s, "取消", None, Message::CancelRenameProfile, false, true)),
                );
            }
            if let Some(info) = &prof.subscription {
                let quota = subscription_quota(info);
                let expiry = subscription_expiry(info.expire, t_core::config::now_epoch_secs());
                if quota.is_some() || expiry.is_some() {
                    let mut details = s.row(6.).flex_wrap().justify_between().px(s.p(4.)).pb(s.p(2.));
                    if let Some(quota) = quota {
                        details = details.child(s.text(quota, 12., p.text_secondary, false));
                    }
                    if let Some((label, expired)) = expiry {
                        let color = if expired { p.danger } else { p.text_secondary };
                        details = details.child(s.text(label, 12., color, false));
                    }
                    card = card.child(details);
                }
            }
            col = col.child(card);
        }
        col
    });
    let auto_refresh = {
        let seg = move |label: &str, hours: Option<u64>, active: bool| {
            button()
                .h(s.p(23.))
                .px(s.p(7.))
                .items_center()
                .justify_center()
                .rounded(s.p(5.))
                .border(s.p(1.))
                .border_color(if active { p.accent } else { p.border })
                .bg(if active { p.seg_active_bg } else { p.surface_card })
                .accessibility_label(label.to_owned())
                .on_press(Ui::get().action(Message::SetAutoRefreshHours(hours)))
                .child(s.text(
                    label,
                    11.5,
                    if active { p.seg_active_text } else { p.text_secondary },
                    active,
                ))
        };
        s.card()
            .px(s.p(9.))
            .py(s.p(7.))
            .gap(s.p(5.))
            .child(
                s.row(6.)
                    .child(heading(s, I::ArrowsClockwiseDuotone, "订阅定时自动刷新"))
                    .child(spacer())
                    .child(chip(
                        s,
                        "立即刷新全部",
                        None,
                        Message::RefreshAllUrlProfiles,
                        false,
                        true,
                    )),
            )
            .child(dynamic(move || {
                let cur = refresh_hours.get();
                s.row(5.)
                    .child(seg("跟随订阅", None, cur.is_none()))
                    .child(seg("6 小时", Some(6), cur == Some(6)))
                    .child(seg("12 小时", Some(12), cur == Some(12)))
                    .child(seg("关闭", Some(0), cur == Some(0)))
            }))
    };
    view()
        .flex_1()
        .min_h(px(0.))
        .child(header(s, "配置导入与管理"))
        .child(
            scroll().flex_1().child(
                view()
                    .px(s.p(12.))
                    .py(s.p(8.))
                    .gap(s.p(8.))
                    .child(banner(s, false))
                    .child(url)
                    .child(local)
                    .child(auto_refresh)
                    .child(saved),
            ),
        )
        .into_element()
}

fn toggle(
    s: Style,
    title: &'static str,
    subtitle: &'static str,
    icons: (I, I),
    read: fn(&AppSettings) -> bool,
    msg: Message,
) -> AnyElement {
    let state = Ui::get().observe(move |a| read(&a.settings));
    let p = s.pal;
    let progress = signal(if state.get_untracked() { 1f32 } else { 0. });
    let progress_epoch = signal(0u64);
    effect(move || {
        let to = if state.get() { 1f32 } else { 0. };
        if progress.get_untracked() != to {
            let generation = progress_epoch.get_untracked().wrapping_add(1);
            progress_epoch.set(generation);
            spawn(async move {
                loop {
                    timer(std::time::Duration::from_millis(16)).await;
                    if progress_epoch.get_untracked() != generation {
                        break;
                    }
                    let x = progress.get_untracked();
                    if (to - x).abs() < 0.005 {
                        progress.set(to);
                        break;
                    }
                    progress.set(x + (to - x) * 0.35);
                }
            });
        }
    });
    s.card()
        .role(AccessibilityRole::Switch)
        .label(title)
        .accessibility_state(move || nsh_core::AccessibilityState {
            checked: Some(if state.get() {
                nsh_core::Checked::True
            } else {
                nsh_core::Checked::False
            }),
            ..Default::default()
        })
        .flex_row()
        .items_center()
        .gap(s.p(8.))
        .h(s.p(40.))
        .px(s.p(10.))
        .on_press(Ui::get().action(msg))
        .hover(move |v| v.bg(p.surface_hover))
        .child(
            view()
                .flex_1()
                .gap(s.p(1.))
                .child(dynamic(move || {
                    s.row(6.)
                        .items_center()
                        .child(s.image(
                            if state.get() { icons.1 } else { icons.0 },
                            16.,
                            if state.get() {
                                p.accent
                            } else {
                                p.text_secondary
                            },
                        ))
                        .child(s.text(title, 13., p.text_primary, true))
                }))
                .child((!subtitle.is_empty()).then(|| s.text(subtitle, 12., p.text_muted, false))),
        )
        .child(
            canvas(move || {
                ToggleSwitchCanvas {
                    progress: progress.get(),
                    off_bg: p.toggle_off_bg,
                    on_bg: p.accent,
                    is_dark: p.is_dark,
                }
                .paint(36., 20., s.scale)
            })
            .w(s.p(36.))
            .h(s.p(20.)),
        )
        .into_element()
}
fn setting_title(s: Style, icon: I, title: &str, sub: &str) -> View {
    view()
        .flex_1()
        .gap(s.p(1.))
        .child(heading(s, icon, title))
        .child((!sub.is_empty()).then(|| s.text(sub, 12., s.pal.text_muted, false)))
}
fn removable_chip(
    s: Style,
    label: String,
    border_color: Rgba,
    text_color: Rgba,
    on_remove: Message,
) -> AnyElement {
    let p = s.pal;
    let display = truncate_visual(&label, 34);
    let truncated = display != label;
    view()
        .h(s.p(22.))
        .max_w(s.p(306.))
        .pl(s.p(7.))
        .pr(s.p(4.))
        .flex_row()
        .items_center()
        .gap(s.p(4.))
        .rounded(s.p(5.))
        .border(s.p(1.))
        .border_color(border_color)
        .bg(p.input_bg)
        .overflow_hidden()
        .child(
            s.text(display, 11.5, text_color, false)
                .number_of_lines(1)
                .min_w(px(0.))
                .flex_shrink(1.)
                .overflow_hidden()
                .when(truncated, |v| {
                    v.tooltip(
                        s.text(label.clone(), 11.5, p.text_primary, false)
                            .bg(p.surface_card),
                    )
                }),
        )
        .child(
            button()
                .w(s.p(16.))
                .h(s.p(16.))
                .flex_shrink_0()
                .items_center()
                .justify_center()
                .accessibility_label(format!("移除 {label}"))
                .on_press(Ui::get().action(on_remove))
                .child(s.image(I::XCircleFill, 12., p.text_muted)),
        )
        .into_element()
}

pub fn settings(s: Style) -> AnyElement {
    let p = s.pal;
    let ui = Ui::get();
    let rules = ui.observe(|a| a.settings.use_global_rules);
    let override_dns = ui.observe(|a| a.settings.override_dns);
    let direct_rules = ui.observe(|a| a.settings.direct_rules.clone());
    let proxy_rules = ui.observe(|a| a.settings.proxy_rules.clone());
    let proc_direct_rules = ui.observe(|a| a.settings.process_direct_rules.clone());
    let proc_proxy_rules = ui.observe(|a| a.settings.process_proxy_rules.clone());
    let kill_switch_engaged = ui.observe(|a| a.kill_switch_engaged);
    let core_info = ui.observe(|a| {
        (
            a.core_ver_display.clone(),
            a.core_update_busy,
            a.core_update_info.clone(),
        )
    });
    let direct_dns = ui.observe(|a| a.settings.direct_dns.clone());
    let proxy_dns = ui.observe(|a| a.settings.proxy_dns.clone());
    let bootstrap_dns = ui.observe(|a| a.settings.bootstrap_dns.clone());
    let tun_stack = ui.observe(|a| a.settings.tun_stack);
    let dns_strategy = ui.observe(|a| a.settings.dns_strategy);
    #[cfg(not(target_os = "android"))]
    let pref = ui.observe(|a| a.settings.ui_scale_percent);
    #[cfg(windows)]
    let helper = ui.observe(|a| (a.helper_state.clone(), a.helper_busy));
    #[cfg(windows)]
    let warn = ui.observe(|a| a.system_proxy_warning.clone());
    let rule_section = when(
        move || rules.get(),
        move || {
            let action = |name: &str, icon: Option<I>, msg: Message| {
                button()
                    .h(s.p(24.))
                    .px(s.p(4.))
                    .flex_row()
                    .items_center()
                    .gap(s.p(3.))
                    .rounded(s.p(5.))
                    .border(s.p(1.))
                    .border_color(p.border)
                    .bg(p.surface_card)
                    .accessibility_label(name.to_owned())
                    .on_press(Ui::get().action(msg))
                    .child(icon.map(|i| s.image(i, 12., p.text_secondary)))
                    .child(
                        s.text(name, 11.5, p.text_secondary, false)
                            .number_of_lines(1),
                    )
            };
            s.card()
                .px(s.p(9.))
                .py(s.p(5.))
                .flex_row()
                .items_center()
                .gap(s.p(5.))
                .child(
                    s.text(if cfg!(target_os = "android") { "自定义 YAML 分流规则" } else { "支持外部编辑 global-rules.yaml" }, 11.5, p.text_muted, false)
                        .flex_1()
                        .number_of_lines(1),
                )
                .child(action(
                    if cfg!(target_os = "android") { "导入规则" } else { "打开规则文件" },
                    Some(I::FileCodeDuotone),
                    Message::OpenGlobalRulesFile,
                ))
                .child(action("恢复默认", None, Message::ResetGlobalRulesFile))
        },
    );
    let direct_section = s
        .card()
        .h(s.p(40.))
        .px(s.p(10.))
        .flex_row()
        .items_center()
        .gap(s.p(8.))
        .child(s.image(I::GlobeSimpleDuotone, 16., p.accent))
        .child(
            s.text("直连地址 / 域名", 13., p.text_primary, true)
                .flex_1(),
        )
        .child(dynamic(move || {
            let total = direct_rules.get().len() + proxy_rules.get().len();
            (total > 0).then(|| s.text(format!("{total} 条"), 11., p.text_muted, false))
        }))
        .child(chip(
            s,
            "管理规则",
            Some(I::SlidersHorizontalDuotone),
            Message::OpenSettingsModal(SettingsModal::Rules),
            false,
            true,
        ));
    let dns_section = when(
        move || override_dns.get(),
        move || {
            s.card()
                .h(s.p(40.))
                .px(s.p(10.))
                .flex_row()
                .items_center()
                .gap(s.p(8.))
                .child(s.image(I::ShieldCheckDuotone, 16., p.accent))
                .child(
                    s.text("直连 / 代理 / 节点 DNS", 13., p.text_primary, true)
                        .flex_1(),
                )
                .child(dynamic(move || {
                    let total = direct_dns.get().len() + proxy_dns.get().len() + bootstrap_dns.get().len();
                    (total > 0).then(|| s.text(format!("{total} 项"), 11., p.text_muted, false))
                }))
                .child(chip(
                    s,
                    "管理 DNS",
                    Some(I::SlidersHorizontalDuotone),
                    Message::OpenSettingsModal(SettingsModal::Dns),
                    false,
                    true,
                ))
        },
    );
    let segment = move |label: &str, icon: Option<I>, msg: Message, active: bool| {
        let ink = if active {
            p.seg_active_text
        } else {
            p.text_secondary
        };
        button()
            .h(s.p(24.))
            .px(s.p(6.))
            .rounded(s.p(4.))
            .flex_row()
            .gap(s.p(4.))
            .items_center()
            .justify_center()
            .bg(if active { p.seg_active_bg } else { p.seg_track })
            .selected(active)
            .accessibility_label(label.to_owned())
            .on_press(Ui::get().action(msg))
            .child(icon.map(|i| s.image(i, 12., ink)))
            .child(s.text(label, 12., ink, active))
    };
    let theme = s
        .card()
        .h(s.p(40.))
        .px(s.p(10.))
        .flex_row()
        .items_center()
        .gap(s.p(6.))
        .child(setting_title(
            s,
            if p.is_dark {
                I::MoonStarsDuotone
            } else {
                I::SunDuotone
            },
            "昼 / 夜主题",
            "",
        ))
        .child(
            s.row(2.)
                .p(s.p(2.))
                .bg(p.seg_track)
                .rounded(s.p(6.))
                .child(segment(
                    "瓷白 · 浅色",
                    Some(if !p.is_dark {
                        I::SunFill
                    } else {
                        I::SunDuotone
                    }),
                    Message::SetTheme(ThemeMode::Light),
                    !p.is_dark,
                ))
                .child(segment(
                    "赤曜 · 暗色",
                    Some(if p.is_dark {
                        I::MoonStarsFill
                    } else {
                        I::MoonStarsDuotone
                    }),
                    Message::SetTheme(ThemeMode::Dark),
                    p.is_dark,
                )),
        );
    #[cfg(not(target_os = "android"))]
    let zoom = s
        .card()
        .h(s.p(40.))
        .px(s.p(10.))
        .justify_center()
        .child(
            s.row(6.)
                .items_center()
                .child(s.image(I::SlidersHorizontalDuotone, 16., p.accent))
                .child(s.text("界面缩放", 13., p.text_primary, true))
                .child(spacer())
                .child(
                    s.row(2.)
                        .p(s.p(2.))
                        .rounded(s.p(6.))
                        .bg(p.seg_track)
                        .child(dynamic(move || {
                            [
                                (None, "自动"),
                                (Some(90), "90%"),
                                (Some(100), "100%"),
                                (Some(125), "125%"),
                            ]
                            .into_iter()
                            .map(|(v, l)| segment(l, None, Message::SetScale(v), v == pref.get()))
                            .collect::<Vec<_>>()
                        })),
                ),
        );
    #[cfg(windows)]
    let service = dynamic(move || {
        let (state, busy) = helper.get();
        let status = match state {
            HelperServiceState::Running { port } => format!("运行中 (:{port})"),
            HelperServiceState::InstalledStopped => "已安装未启动".into(),
            HelperServiceState::NotInstalled if is_process_elevated() => "管理员模式".into(),
            _ => "未安装（首次 UAC）".into(),
        };
        s.card()
            .py(s.p(6.))
            .px(s.p(10.))
            .gap(s.p(4.))
            .child(
                s.row(5.)
                    .child(s.image(I::PlugsConnectedDuotone, 16., p.accent))
                    .child(s.text("TUN 权限服务", 14., p.text_primary, true))
                    .child(spacer())
                    .child(s.text(status, 12., p.text_secondary, true)),
            )
            .child(
                s.row(6.)
                    .child(chip(
                        s,
                        if busy {
                            "处理中…"
                        } else {
                            "安装 / 修复服务"
                        },
                        Some(I::PlugsConnectedDuotone),
                        Message::InstallHelper,
                        false,
                        !busy,
                    ))
                    .child(chip(
                        s,
                        "卸载服务",
                        Some(I::TrashDuotone),
                        Message::UninstallHelper,
                        false,
                        !busy && state != HelperServiceState::NotInstalled,
                    )),
            )
    });
    let section_label = |title: &'static str| {
        s.text(title, 11.5, p.text_muted, true).pt(s.p(4.))
    };
    let body = view()
        .px(s.p(12.))
        .pt(s.p(6.))
        .pb(s.p(12.))
        .gap(s.p(6.))
        .child(banner(s, false))
        .child(section_label("分流与规则"))
        .child(toggle(
            s,
            "全局分流规则",
            "",
            (I::SlidersHorizontalDuotone, I::SlidersHorizontalFill),
            |a| a.use_global_rules,
            Message::ToggleGlobalRules,
        ))
        .child(rule_section)
        .child(direct_section)
        .child(section_label("DNS 设置"))
        .child(toggle(
            s,
            "覆写 DNS",
            "",
            (I::ShieldCheckDuotone, I::ShieldCheckFill),
            |a| a.override_dns,
            Message::ToggleOverrideDns,
        ))
        .child(dns_section)
        .child(
            s.card()
                .h(s.p(40.))
                .px(s.p(10.))
                .flex_row()
                .items_center()
                .gap(s.p(8.))
                .child(s.image(I::GlobeSimpleDuotone, 16., p.accent))
                .child(
                    s.text("DNS 解析模式", 13., p.text_primary, true)
                        .flex_1(),
                )
                .child(dynamic(move || {
                    let mode = dns_strategy.get();
                    chip(
                        s,
                        mode.label(),
                        Some(I::ArrowsClockwiseDuotone),
                        Message::ToggleDnsStrategy,
                        false,
                        true,
                    )
                })),
        )
        .child(section_label("安全与防泄露"))
        .child(toggle(
            s,
            "启用 IPv6",
            "",
            (I::GlobeSimpleDuotone, I::GlobeSimpleFill),
            |a| a.ipv6,
            Message::ToggleIpv6,
        ))
        .child(toggle(
            s,
            "防 WebRTC 泄露",
            "",
            (I::ShieldCheckDuotone, I::ShieldCheckFill),
            |a| a.anti_webrtc,
            Message::ToggleAntiWebrtc,
        ))
        .child(toggle(
            s,
            "防 DNS 泄露",
            "",
            (I::ShieldCheckDuotone, I::ShieldCheckFill),
            |a| a.anti_dns_leak,
            Message::ToggleAntiDnsLeak,
        ))
        .child(toggle(
            s,
            "防 IP / IPv6 泄露",
            "",
            (I::ShieldCheckDuotone, I::ShieldCheckFill),
            |a| a.anti_ip_leak,
            Message::ToggleAntiIpLeak,
        ))
        .child(section_label("外观与系统"))
        .child(theme);
    #[cfg(not(target_os = "android"))]
    let body = body.child(zoom);
    let body = body
        .child(
            s.card()
                .h(s.p(40.))
                .px(s.p(10.))
                .flex_row()
                .items_center()
                .gap(s.p(8.))
                .child(s.image(I::FoldersDuotone, 16., p.accent))
                .child(
                    s.text("进程级分流规则", 13., p.text_primary, true)
                        .flex_1(),
                )
                .child(dynamic(move || {
                    let total = proc_direct_rules.get().len() + proc_proxy_rules.get().len();
                    (total > 0).then(|| s.text(format!("{total} 个"), 11., p.text_muted, false))
                }))
                .child(chip(
                    s,
                    "管理进程",
                    Some(I::SlidersHorizontalDuotone),
                    Message::OpenSettingsModal(SettingsModal::Process),
                    false,
                    true,
                )),
        )
        .child(toggle(
            s,
            "断流保护（Kill Switch）",
            "",
            (I::ShieldCheckDuotone, I::ShieldCheckFill),
            |a| a.kill_switch,
            Message::ToggleKillSwitch,
        ))
        .child(dynamic(move || {
            kill_switch_engaged.get().then(|| {
                s.card()
                    .px(s.p(9.))
                    .py(s.p(6.))
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .child(s.text("断流保护已触发，非局域网流量已阻断", 12., p.warning, true))
                    .child(chip(
                        s,
                        "解除断流保护",
                        None,
                        Message::ReleaseKillSwitch,
                        false,
                        true,
                    ))
            })
        }))
        .child(cfg!(windows).then(|| toggle(
            s,
            "开机静默自启",
            "",
            (I::PlugsConnectedDuotone, I::PlugsConnectedFill),
            |a| a.launch_on_startup,
            Message::ToggleLaunchOnStartup,
        )))
        .child(toggle(
            s,
            "本地混合端口 (127.0.0.1:7897)",
            "",
            (I::PlugsConnectedDuotone, I::PlugsConnectedFill),
            |a| a.enable_local_proxy,
            Message::ToggleLocalProxy,
        ))
        .child(
            s.card()
                .h(s.p(40.))
                .px(s.p(10.))
                .flex_row()
                .items_center()
                .gap(s.p(8.))
                .child(s.image(I::ArrowsClockwiseDuotone, 16., p.accent))
                .child(s.text("sing-box 内核", 13., p.text_primary, true))
                .child(dynamic(move || {
                    let (ver, busy, upd) = core_info.get();
                    let msg = if busy {
                        "处理中…".to_string()
                    } else if let Some(info) = upd {
                        format!("{ver} → {}", info.latest_version)
                    } else {
                        ver
                    };
                    s.text(msg, 11.5, p.text_muted, false).flex_1()
                }))
                .child(dynamic(move || {
                    let (_, busy, upd) = core_info.get();
                    if let Some(info) = upd {
                        chip(
                            s,
                            &format!("更新 {}", info.latest_version),
                            Some(I::ArrowsClockwiseDuotone),
                            Message::InstallCoreUpdate,
                            false,
                            !busy,
                        )
                    } else {
                        chip(
                            s,
                            if busy { "检查中…" } else { "检查更新" },
                            Some(I::ArrowsClockwiseDuotone),
                            Message::CheckCoreUpdate,
                            false,
                            !busy,
                        )
                    }
                })),
        )
        .child(
            s.card()
                .h(s.p(40.))
                .px(s.p(10.))
                .flex_row()
                .items_center()
                .gap(s.p(8.))
                .child(s.image(I::SlidersHorizontalDuotone, 16., p.accent))
                .child(
                    s.text("TUN 协议栈", 13., p.text_primary, true)
                        .flex_1(),
                )
                .child(dynamic(move || {
                    let st = tun_stack.get();
                    chip(
                        s,
                        st.label(),
                        Some(I::ArrowsClockwiseDuotone),
                        Message::CycleTunStack,
                        false,
                        true,
                    )
                })),
        )
        .child(toggle(
            s,
            "并发 TCP 拨号",
            "",
            (I::SlidersHorizontalDuotone, I::SlidersHorizontalDuotone),
            |a| a.tcp_concurrent,
            Message::ToggleTcpConcurrent,
        ))
        .child(toggle(
            s,
            "sing-mux 多路复用",
            "",
            (I::SlidersHorizontalDuotone, I::SlidersHorizontalDuotone),
            |a| a.enable_mux,
            Message::ToggleMux,
        ))
        .child(toggle(
            s,
            "TLS 分片抗干扰",
            "",
            (I::ShieldCheckDuotone, I::ShieldCheckFill),
            |a| a.enable_tls_fragment,
            Message::ToggleTlsFragment,
        ))
        .child(
            s.card()
                .h(s.p(40.))
                .px(s.p(10.))
                .flex_row()
                .items_center()
                .gap(s.p(8.))
                .child(s.image(I::ShieldCheckDuotone, 16., p.accent))
                .child(
                    view()
                        .flex_1()
                        .child(s.text("环境冲突体检", 13., p.text_primary, true)),
                )
                .child(chip(
                    s,
                    "节点抽检",
                    Some(I::ArrowsClockwiseDuotone),
                    Message::ProbeActiveHealth,
                    false,
                    true,
                ))
                .child(chip(
                    s,
                    "一键检测",
                    Some(I::ShieldCheckDuotone),
                    Message::RunEnvCheck,
                    false,
                    true,
                )),
        )
        .child(
            s.card()
                .h(s.p(40.))
                .px(s.p(10.))
                .flex_row()
                .items_center()
                .gap(s.p(8.))
                .child(s.image(I::TrashDuotone, 16., p.accent))
                .child(
                    view()
                        .flex_1()
                        .child(s.text("网络一键急救", 13., p.text_primary, true)),
                )
                .child(chip(
                    s,
                    "重置网络",
                    Some(I::TrashDuotone),
                    Message::EmergencyNetworkReset,
                    false,
                    true,
                )),
        )
        .child(
            s.card()
                .h(s.p(40.))
                .px(s.p(10.))
                .flex_row()
                .items_center()
                .gap(s.p(8.))
                .child(s.image(I::FileCodeDuotone, 16., p.accent))
                .child(
                    view()
                        .flex_1()
                        .child(s.text("一键诊断报告", 13., p.text_primary, true)),
                )
                .child(chip(
                    s,
                    "导出报告",
                    Some(I::FileCodeDuotone),
                    Message::ExportDiagnostics,
                    false,
                    true,
                )),
        );
    #[cfg(windows)]
    let body = body.child(service)
        .child(dynamic(move || {
            warn.get().map(|txt| {
                s.card()
                    .px(s.p(9.))
                    .py(s.p(6.))
                    .gap(s.p(5.))
                    .child(s.text(txt, 12., p.warning, false))
                    .child(chip(
                        s,
                        "一键清除系统代理",
                        Some(I::TrashDuotone),
                        Message::ClearSystemProxy,
                        false,
                        true,
                    ))
            })
        }));
    view()
        .flex_1()
        .min_h(px(0.))
        .child(header(s, "偏好设置"))
        .child(crate::controls::scroll_body(s, body))
        .into_element()
}

pub fn settings_modal(s: Style) -> AnyElement {
    let ui = Ui::get();
    let p = s.pal;
    let modal = ui.observe(|a| a.settings_modal);
    let direct_draft = ui.observe(|a| a.direct_rule_draft.clone());
    let rule_test_draft = ui.observe(|a| a.rule_test_draft.clone());
    let rule_test_result = ui.observe(|a| a.rule_test_result.clone());
    let direct_rules = ui.observe(|a| a.settings.direct_rules.clone());
    let proxy_rules = ui.observe(|a| a.settings.proxy_rules.clone());
    let direct_dns_draft = ui.observe(|a| a.direct_dns_draft.clone());
    let direct_dns = ui.observe(|a| a.settings.direct_dns.clone());
    let proxy_dns_draft = ui.observe(|a| a.proxy_dns_draft.clone());
    let proxy_dns = ui.observe(|a| a.settings.proxy_dns.clone());
    let bootstrap_dns_draft = ui.observe(|a| a.bootstrap_dns_draft.clone());
    let bootstrap_dns = ui.observe(|a| a.settings.bootstrap_dns.clone());
    let direct_dns_placeholder = ui.observe(|a| {
        t_core::singbox::effective_dns_labels_all(&a.settings, &a.system_dhcp_dns).0
    });
    let proxy_dns_placeholder = ui.observe(|a| {
        t_core::singbox::effective_dns_labels_all(&a.settings, &a.system_dhcp_dns).1
    });
    let bootstrap_dns_placeholder = ui.observe(|a| {
        t_core::singbox::effective_dns_labels_all(&a.settings, &a.system_dhcp_dns).2
    });
    let proc_draft = ui.observe(|a| a.process_rule_draft.clone());
    let proc_direct_rules = ui.observe(|a| a.settings.process_direct_rules.clone());
    let proc_proxy_rules = ui.observe(|a| a.settings.process_proxy_rules.clone());
    let local_procs = ui.observe(|a| a.local_processes.clone());
    let local_proc_query = ui.observe(|a| a.local_process_query.clone());
    let conn_history = ui.observe(|a| a.connection_history.clone());
    let conn_history_query = ui.observe(|a| a.conn_history_query.clone());

    dynamic(move || {
        let Some(kind) = modal.get() else {
            return None;
        };
        let (icon, title) = match kind {
            SettingsModal::Rules => (I::GlobeSimpleDuotone, "管理直连地址 / 域名"),
            SettingsModal::Dns => (I::ShieldCheckDuotone, "管理 DNS 服务器"),
            SettingsModal::Process => (I::FoldersDuotone, "管理进程级分流规则"),
            SettingsModal::ConnHistory => (I::FoldersDuotone, "连接历史与统计"),
        };
        let header_row = s
            .row(8.)
            .items_center()
            .child(s.image(icon, 16., p.accent))
            .child(s.text(title, 14., p.text_primary, true).flex_1())
            .child(
                button()
                    .w(s.p(24.))
                    .h(s.p(24.))
                    .rounded(s.p(5.))
                    .items_center()
                    .justify_center()
                    .hover(move |v| v.bg(p.surface_hover))
                    .accessibility_label("关闭")
                    .on_press(Ui::get().action(Message::CloseSettingsModal))
                    .child(s.image(I::XRegular, 14., p.text_secondary)),
            );

        let content: View = match kind {
            SettingsModal::Rules => {
                let chips = dynamic(move || {
                    let direct_items = direct_rules.get();
                    let proxy_items = proxy_rules.get();
                    if direct_items.is_empty() && proxy_items.is_empty() {
                        return None;
                    }
                    let mut row = s.row(5.).flex_wrap();
                    for item in direct_items {
                        let rm = item.clone();
                        row = row.child(removable_chip(
                            s,
                            item,
                            p.border,
                            p.text_secondary,
                            Message::RemoveDirectRule(rm),
                        ));
                    }
                    for item in proxy_items {
                        let rm = item.clone();
                        row = row.child(removable_chip(
                            s,
                            format!("代理 · {item}"),
                            p.accent,
                            p.accent,
                            Message::RemoveProxyRule(rm),
                        ));
                    }
                    Some(row)
                });
                let add_proxy_ui = Ui::get();
                let add_proxy_draft = direct_draft.clone();
                view()
                    .gap(s.p(8.))
                    .child(
                        s.row(6.)
                            .child(s.field(
                                "输入域名或 IP（如 example.com 或 10.0.0.0/8）…",
                                direct_draft,
                                Message::DirectRuleInputChanged,
                                Some(Message::AddDirectRule),
                            ))
                            .child(s.action("直连", None, Message::AddDirectRule, 27., 12., true, true))
                            .child(
                                button()
                                    .h(s.p(27.))
                                    .px(s.p(9.))
                                    .rounded(s.p(7.))
                                    .bg(p.surface_card)
                                    .border(s.p(1.))
                                    .border_color(p.border)
                                    .items_center()
                                    .justify_center()
                                    .on_press(move || {
                                        let v = add_proxy_draft.get_untracked();
                                        if !v.trim().is_empty() {
                                            add_proxy_ui.send(Message::AddProxyRuleValue(v));
                                        }
                                    })
                                    .child(s.text("代理", 12., p.accent, true)),
                            ),
                    )
                    .child(chips)
                    .child(
                        s.row(6.)
                            .child(s.field(
                                "规则命中自测（输入域名或 IP）…",
                                rule_test_draft,
                                Message::RuleTestInputChanged,
                                Some(Message::RunRuleTest),
                            ))
                            .child(s.action("测试", None, Message::RunRuleTest, 27., 12., false, true)),
                    )
                    .child(dynamic(move || {
                        rule_test_result
                            .get()
                            .map(|res| s.text(res, 11.5, p.text_secondary, false))
                    }))
            }
            SettingsModal::Dns => {
                let dns_group = |label: &'static str,
                                 field_label: &'static str,
                                 placeholder: Memo<String>,
                                 dns_kind: DnsKind,
                                 draft: Memo<String>,
                                 list: Memo<Vec<String>>,
                                 on_change: fn(String) -> Message| {
                    let chips = dynamic(move || {
                        let items = list.get();
                        if items.is_empty() {
                            return None;
                        }
                        let mut row = s.row(5.).flex_wrap();
                        for (idx, item) in items.into_iter().enumerate() {
                            let rm = item.clone();
                            let promote = item.clone();
                            if idx == 0 {
                                row = row.child(removable_chip(
                                    s,
                                    format!("主用 · {item}"),
                                    p.accent,
                                    p.accent,
                                    Message::RemoveDnsEntry(dns_kind, rm),
                                ));
                            } else {
                                let display = truncate_visual(&item, 34);
                                let truncated = display != item;
                                row = row.child(
                                    view()
                                        .h(s.p(22.))
                                        .max_w(s.p(306.))
                                        .pl(s.p(7.))
                                        .pr(s.p(4.))
                                        .flex_row()
                                        .items_center()
                                        .gap(s.p(4.))
                                        .rounded(s.p(5.))
                                        .border(s.p(1.))
                                        .border_color(p.border)
                                        .bg(p.input_bg)
                                        .overflow_hidden()
                                        .child(
                                            button()
                                                .min_w(px(0.))
                                                .flex_shrink(1.)
                                                .overflow_hidden()
                                                .accessibility_label(format!("设为主用 {item}"))
                                                .when(truncated, |v| {
                                                    v.tooltip(
                                                        s.text(item.clone(), 11.5, p.text_primary, false)
                                                            .bg(p.surface_card),
                                                    )
                                                })
                                                .on_press(Ui::get().action(
                                                    Message::PromoteDnsEntry(dns_kind, promote),
                                                ))
                                                .child(
                                                    s.text(display, 11.5, p.text_secondary, false)
                                                        .number_of_lines(1),
                                                ),
                                        )
                                        .child(
                                            button()
                                                .w(s.p(16.))
                                                .h(s.p(16.))
                                                .flex_shrink_0()
                                                .items_center()
                                                .justify_center()
                                                .accessibility_label(format!("移除 {item}"))
                                                .on_press(Ui::get().action(
                                                    Message::RemoveDnsEntry(dns_kind, rm),
                                                ))
                                                .child(s.image(I::XCircleFill, 12., p.text_muted)),
                                        ),
                                );
                            }
                        }
                        Some(row)
                    });
                    view()
                        .gap(s.p(5.))
                        .child(s.text(label, 12., p.text_primary, true))
                        .child(
                            s.row(6.)
                                .child(s.field_placeholder(
                                    field_label,
                                    placeholder,
                                    draft,
                                    on_change,
                                    Some(Message::AddDnsEntry(dns_kind)),
                                ))
                                .child(s.action(
                                    "添加",
                                    None,
                                    Message::AddDnsEntry(dns_kind),
                                    27.,
                                    12.,
                                    true,
                                    true,
                                )),
                        )
                        .child(chips)
                };
                view()
                    .gap(s.p(10.))
                    .child(dns_group(
                        "直连 DNS（国内与直连地址）",
                        "直连 DNS",
                        direct_dns_placeholder,
                        DnsKind::Direct,
                        direct_dns_draft,
                        direct_dns,
                        Message::DirectDnsInputChanged,
                    ))
                    .child(dns_group(
                        "代理 DNS（海外与代理地址）",
                        "代理 DNS",
                        proxy_dns_placeholder,
                        DnsKind::Proxy,
                        proxy_dns_draft,
                        proxy_dns,
                        Message::ProxyDnsInputChanged,
                    ))
                    .child(dns_group(
                        "节点 / 订阅 DNS（仅用于连接节点与拉取订阅）",
                        "节点 / 订阅 DNS",
                        bootstrap_dns_placeholder,
                        DnsKind::Bootstrap,
                        bootstrap_dns_draft,
                        bootstrap_dns,
                        Message::BootstrapDnsInputChanged,
                    ))
                    .child(s.text(
                        "支持 IP、https://、h3://、quic://、tls://；点击非主用标签可一键切换主用；配置代理 DNS 后海外域名直接由其解析（不经 Fake-IP）。",
                        11.,
                        p.text_muted,
                        false,
                    ))
            }
            SettingsModal::Process => {
                let configured_chips = dynamic(move || {
                    let d_items = proc_direct_rules.get();
                    let p_items = proc_proxy_rules.get();
                    if d_items.is_empty() && p_items.is_empty() {
                        return None;
                    }
                    let mut row = s.row(5.).flex_wrap();
                    for item in d_items {
                        let rm = item.clone();
                        row = row.child(removable_chip(
                            s,
                            format!("直连 · {item}"),
                            p.border,
                            p.text_secondary,
                            Message::RemoveProcessRule {
                                direct: true,
                                name: rm,
                            },
                        ));
                    }
                    for item in p_items {
                        let rm = item.clone();
                        row = row.child(removable_chip(
                            s,
                            format!("代理 · {item}"),
                            p.accent,
                            p.accent,
                            Message::RemoveProcessRule {
                                direct: false,
                                name: rm,
                            },
                        ));
                    }
                    Some(row)
                });
                let detected_list = dynamic(move || {
                    let q = local_proc_query.get().trim().to_ascii_lowercase();
                    let items: Vec<String> = local_procs
                        .get()
                        .into_iter()
                        .filter(|name| q.is_empty() || name.to_ascii_lowercase().contains(&q))
                        .take(80)
                        .collect();
                    if items.is_empty() {
                        return s
                            .text("未检测到匹配的本地进程", 11.5, p.text_muted, false)
                            .into_element();
                    }
                    let mut col = view().gap(s.p(4.));
                    for proc_name in items {
                        col = col.child(
                            s.row(6.)
                                .px(s.p(6.))
                                .py(s.p(4.))
                                .rounded(s.p(5.))
                                .border(s.p(1.))
                                .border_color(p.border_subtle)
                                .bg(p.window_bg)
                                .items_center()
                                .child(
                                    s.text(proc_name.clone(), 12., p.text_primary, false)
                                        .flex_1()
                                        .number_of_lines(1),
                                )
                                .child(chip(
                                    s,
                                    "直连",
                                    None,
                                    Message::AddProcessRule {
                                        direct: true,
                                        name: Some(proc_name.clone()),
                                    },
                                    false,
                                    true,
                                ))
                                .child(chip(
                                    s,
                                    "代理",
                                    None,
                                    Message::AddProcessRule {
                                        direct: false,
                                        name: Some(proc_name),
                                    },
                                    false,
                                    true,
                                )),
                        );
                    }
                    col.into_element()
                });
                view()
                    .gap(s.p(8.))
                    .child(
                        s.row(6.)
                            .child(s.field(
                                "输入进程名（如 qbittorrent.exe）…",
                                proc_draft,
                                Message::ProcessInputChanged,
                                Some(Message::AddProcessRule {
                                    direct: true,
                                    name: None,
                                }),
                            ))
                            .child(s.action(
                                "直连",
                                None,
                                Message::AddProcessRule {
                                    direct: true,
                                    name: None,
                                },
                                27.,
                                12.,
                                true,
                                true,
                            ))
                            .child(s.action(
                                "代理",
                                None,
                                Message::AddProcessRule {
                                    direct: false,
                                    name: None,
                                },
                                27.,
                                12.,
                                false,
                                true,
                            )),
                    )
                    .child(configured_chips)
                    .child(
                        s.row(6.)
                            .items_center()
                            .child(s.text("本地运行进程", 12., p.text_primary, true).flex_1())
                            .child(chip(
                                s,
                                "刷新",
                                Some(I::ArrowsClockwiseDuotone),
                                Message::RefreshLocalProcesses,
                                false,
                                true,
                            )),
                    )
                    .child(s.field(
                        "筛选本地进程名…",
                        local_proc_query,
                        Message::LocalProcessQueryChanged,
                        None,
                    ))
                    .child(detected_list)
            }
            SettingsModal::ConnHistory => {
                let stats_card = dynamic(move || {
                    let all = conn_history.get();
                    let total = all.len();
                    let mut direct_cnt = 0usize;
                    let mut proxy_cnt = 0usize;
                    let mut reject_cnt = 0usize;
                    let mut active_cnt = 0usize;
                    let mut total_down = 0u64;
                    let mut total_up = 0u64;
                    for item in &all {
                        let up_chain = item.chain.to_ascii_uppercase();
                        if up_chain.contains("DIRECT") {
                            direct_cnt += 1;
                        } else if up_chain.contains("REJECT") {
                            reject_cnt += 1;
                        } else {
                            proxy_cnt += 1;
                        }
                        if item.active {
                            active_cnt += 1;
                        }
                        total_down = total_down.saturating_add(item.download);
                        total_up = total_up.saturating_add(item.upload);
                    }
                    s.card()
                        .px(s.p(8.))
                        .py(s.p(6.))
                        .gap(s.p(4.))
                        .child(
                            s.row(8.)
                                .justify_between()
                                .child(s.text(format!("总记录: {total}"), 11.5, p.text_primary, true))
                                .child(s.text(format!("进行中: {active_cnt}"), 11.5, p.accent, false))
                                .child(s.text(format!("直连: {direct_cnt}"), 11.5, p.success, false))
                                .child(s.text(format!("代理: {proxy_cnt}"), 11.5, p.accent, false))
                                .child(s.text(format!("拦截: {reject_cnt}"), 11.5, p.danger, false)),
                        )
                        .child(
                            s.row(8.)
                                .justify_between()
                                .child(s.text(
                                    format!("累计下行: {}", format_bytes(total_down)),
                                    11.5,
                                    p.text_secondary,
                                    false,
                                ))
                                .child(s.text(
                                    format!("累计上行: {}", format_bytes(total_up)),
                                    11.5,
                                    p.text_secondary,
                                    false,
                                )),
                        )
                });
                let history_list = dynamic(move || {
                    let q = conn_history_query.get().trim().to_ascii_lowercase();
                    let items: Vec<_> = conn_history
                        .get()
                        .into_iter()
                        .filter(|c| {
                            q.is_empty()
                                || c.target.to_ascii_lowercase().contains(&q)
                                || c.process.to_ascii_lowercase().contains(&q)
                                || c.rule.to_ascii_lowercase().contains(&q)
                                || c.chain.to_ascii_lowercase().contains(&q)
                        })
                        .take(150)
                        .collect();
                    if items.is_empty() {
                        return s
                            .text("暂无连接历史记录", 12., p.text_muted, false)
                            .into_element();
                    }
                    let mut col = view().gap(s.p(4.));
                    for c in items {
                        let up_chain = c.chain.to_ascii_uppercase();
                        let (r_lbl, r_fg, r_bg) = if up_chain.contains("DIRECT") {
                            ("直连", p.success, p.pill_bg)
                        } else if up_chain.contains("REJECT") {
                            ("拦截", p.danger, p.pill_bg)
                        } else {
                            ("代理", p.accent, p.accent_soft)
                        };
                        let status_txt = if c.active { "进行中" } else { "已结束" };
                        let mut meta = Vec::new();
                        if !c.process.is_empty() {
                            meta.push(format!("[{}]", c.process));
                        }
                        if !c.rule.is_empty() {
                            meta.push(c.rule.clone());
                        }
                        if !c.chain.is_empty() {
                            meta.push(c.chain.clone());
                        }
                        col = col.child(
                            s.card()
                                .px(s.p(7.))
                                .py(s.p(5.))
                                .gap(s.p(3.))
                                .child(
                                    s.row(5.)
                                        .items_center()
                                        .child(
                                            view()
                                                .px(s.p(5.))
                                                .py(s.p(1.))
                                                .rounded(s.p(4.))
                                                .bg(r_bg)
                                                .child(s.text(r_lbl, 10.5, r_fg, true)),
                                        )
                                        .child(
                                            s.text(c.target, 12., p.text_primary, true)
                                                .flex_1()
                                                .number_of_lines(1),
                                        )
                                        .child(s.text(
                                            status_txt,
                                            10.5,
                                            if c.active { p.accent } else { p.text_muted },
                                            false,
                                        )),
                                )
                                .child(
                                    s.row(6.)
                                        .child(
                                            s.text(meta.join(" · "), 10.5, p.text_muted, false)
                                                .flex_1()
                                                .number_of_lines(1),
                                        )
                                        .child(s.text(
                                            format!("↓ {} ↑ {}", format_bytes(c.download), format_bytes(c.upload)),
                                            10.5,
                                            p.text_secondary,
                                            false,
                                        )),
                                ),
                        );
                    }
                    col.into_element()
                });
                view()
                    .gap(s.p(8.))
                    .child(stats_card)
                    .child(
                        s.row(6.)
                            .child(s.field(
                                "筛选历史连接（域名 / 进程 / 规则）…",
                                conn_history_query,
                                Message::ConnHistoryQueryChanged,
                                None,
                            ))
                            .child(chip(
                                s,
                                "清空",
                                Some(I::TrashDuotone),
                                Message::ClearConnHistory,
                                false,
                                true,
                            )),
                    )
                    .child(history_list)
            }
        };

        Some(
            layer()
                .items_center()
                .justify_center()
                .p(s.p(16.))
                .child(
                    layer()
                        .bg(rgba(0x00000073))
                        .on_press(Ui::get().action(Message::CloseSettingsModal)),
                )
                .child(
                    s.card()
                        .w(s.p(340.))
                        .h(s.p(440.))
                        .p(s.p(10.))
                        .gap(s.p(8.))
                        .child(header_row)
                        .child(banner(s, false))
                        .child(scroll().flex_1().child(content.pr(s.p(10.)))),
                )
                .into_element(),
        )
    })
    .into_element()
}

