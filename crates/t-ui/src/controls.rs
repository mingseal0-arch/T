//! Shared design-space metrics and the controls used by the four Orbsi panes.
use crate::{app::Message, desktop::Ui, icons::PhosphorIcon, theme::TPalette};
use nsh_base::button;
use nsh_core::{
    element::input,
    prelude::*,
};

pub const UI_FONT: &str = if cfg!(windows) { "Microsoft YaHei UI" } else if cfg!(target_os = "android") { "sans-serif" } else { "PingFang SC" };

#[derive(Clone, Copy)]
pub struct Style {
    pub scale: f32,
    pub pal: TPalette,
}
impl Style {
    pub fn p(self, v: f32) -> Points {
        px(v * self.scale)
    }
    pub fn row(self, gap: f32) -> View {
        view().flex_row().items_center().gap(self.p(gap))
    }
    pub fn text(self, value: impl Into<String>, size: f32, col: Rgba, bold: bool) -> Text {
        text(value.into())
            .font_family(UI_FONT)
            .font_weight(if bold {
                FontWeight::BOLD
            } else {
                FontWeight::NORMAL
            })
            .text_size(self.p(size))
            .line_height(self.p(size * 1.3))
            .text_color(col)
    }
    pub fn image(self, icon: PhosphorIcon, size: f32, col: Rgba) -> Svg {
        svg(icon.image_source())
            .w(self.p(size))
            .h(self.p(size))
            .flex_none()
            .text_color(col)
    }
    pub fn line(self) -> View {
        view()
            .w_full()
            .h(self.p(1.))
            .flex_none()
            .bg(self.pal.border)
    }
    pub fn card(self) -> View {
        view()
            .bg(self.pal.surface_card)
            .border(self.p(1.))
            .border_color(self.pal.border)
            .rounded(self.p(8.))
    }
    pub fn icon_button(
        self,
        icon: PhosphorIcon,
        label: &'static str,
        size: f32,
        col: Rgba,
        callback: impl Fn() + 'static,
    ) -> AnyElement {
        self.icon_button_with_image(self.image(icon, size, col), label, callback)
    }

    pub fn icon_button_with_image(
        self,
        image: Svg,
        label: &'static str,
        callback: impl Fn() + 'static,
    ) -> AnyElement {
        let side = if cfg!(target_os = "android") { px(44.) } else { self.p(32.) };
        let b = button()
            .w(side)
            .h(side)
            .rounded(self.p(5.))
            .items_center()
            .justify_center()
            .accessibility_label(label)
            .tooltip(
                self.text(label, 12., self.pal.text_primary, false)
                    .bg(self.pal.surface_card)
                    .px(self.p(5.)),
            )
            .hover(move |v| v.bg(self.pal.surface_hover))
            .on_press(callback)
            .child(image);
        view().window_drag(false).child(b).into_element()
    }
    #[allow(clippy::too_many_arguments)]
    pub fn action(
        self,
        label: &str,
        icon: Option<PhosphorIcon>,
        msg: Message,
        h: f32,
        padding: f32,
        primary: bool,
        enabled: bool,
    ) -> AnyElement {
        let fg = if !enabled {
            self.pal.text_muted
        } else if primary {
            rgb(0xffffff)
        } else {
            self.pal.text_primary
        };
        button()
            .accessibility_label(label.to_string())
            .disabled(!enabled)
            .h(self.p(h))
            .px(self.p(padding))
            .flex_none()
            .flex_row()
            .items_center()
            .justify_center()
            .gap(self.p(4.))
            .rounded(self.p(5.))
            .border(self.p(1.))
            .border_color(if primary {
                self.pal.accent
            } else {
                self.pal.border
            })
            .bg(if primary {
                self.pal.accent
            } else {
                self.pal.input_bg
            })
            .hover(move |v| {
                v.bg(if primary {
                    self.pal.accent_hover
                } else {
                    self.pal.surface_hover
                })
            })
            .on_press(Ui::get().action(msg))
            .child(icon.map(|i| self.image(i, if h >= 28. { 14. } else { 12. }, fg)))
            .child(self.text(label, 12., fg, true).number_of_lines(1))
            .into_element()
    }
    pub fn field(
        self,
        label: &'static str,
        value: Memo<String>,
        change: fn(String) -> Message,
        submit: Option<Message>,
    ) -> AnyElement {
        self.field_placeholder(label, label, value, change, submit)
    }
    pub fn field_placeholder(
        self,
        label: &'static str,
        placeholder: impl IntoReactive<String>,
        value: Memo<String>,
        change: fn(String) -> Message,
        submit: Option<Message>,
    ) -> AnyElement {
        let ui = Ui::get();
        let sender = ui.clone();
        let mut f = input()
            .label(label)
            .placeholder(placeholder)
            .value(move || value.get())
            .on_change(move |v: &str| sender.send(change(v.into())))
            .font_family(UI_FONT)
            .text_size(self.p(12.))
            .text_color(self.pal.text_primary)
            .placeholder_color(Hsla::from(self.pal.text_muted))
            .flex_1()
            .min_w(px(0.))
            .h(self.p(if submit.is_some() { 27. } else { 23. }))
            .px(self.p(8.))
            .bg(self.pal.input_bg)
            .border(self.p(1.))
            .border_color(self.pal.border)
            .rounded(self.p(5.));
        if let Some(msg) = submit {
            let send = ui.action(msg);
            f = f
                .keyboard_type(KeyboardType::Url)
                .auto_capitalize(AutoCapitalize::None)
                .auto_correct(false)
                .on_submit(move |_: &str| send());
        }
        f.into_element()
    }
}
pub fn layer() -> View {
    view()
        .absolute()
        .top(px(0.))
        .bottom(px(0.))
        .left(px(0.))
        .right(px(0.))
}
pub fn spacer() -> View {
    view().flex_1()
}

/// The 22-point fades follow the remaining scroll distance. They never
/// participate in hit testing, so the first and last rows stay clickable.
pub fn scroll_body(s: Style, body: View) -> View {
    let height = signal(0f32);
    let content = signal(0f32);
    let offset = signal(0f32);
    let fade = 22. * s.scale;
    let top = computed(move || (offset.get() / fade).clamp(0., 1.));
    let bottom =
        computed(move || ((content.get() - height.get() - offset.get()) / fade).clamp(0., 1.));
    let scroller = scroll()
        .flex_1()
        .on_layout(move |b: &nsh_core::Bounds<Points>| height.set(b.size.height.0))
        .on_scroll(move |e: &nsh_core::element::ScrollEvent| {
            height.set(e.size.height.0);
            content.set(e.content_size.height.0);
            offset.set(e.offset.y.0);
        })
        .child(body.on_layout(move |b: &nsh_core::Bounds<Points>| content.set(b.size.height.0)));
    let overlay = move |strength: Memo<f32>, upper: bool| {
        let v = view()
            .absolute()
            .left(px(0.))
            .right(px(0.))
            .h(s.p(22.))
            .pointer_events(nsh_core::PointerEvents::None)
            .gradient_from(s.pal.window_bg)
            .gradient_to(s.pal.window_bg.opacity(0.))
            .opacity(move || strength.get());
        if upper {
            v.top(px(0.)).bg_linear_to_b()
        } else {
            v.bottom(px(0.)).bg_linear_to_t()
        }
    };
    view()
        .relative()
        .flex_1()
        .min_h(px(0.))
        .child(scroller)
        .child(overlay(top, true))
        .child(overlay(bottom, false))
}

pub fn scrollbars(s: Style) {
    use nsh_base::{ScrollbarLook, ScrollbarMode, ScrollbarTheme, set_scrollbar_theme};
    let mut look = ScrollbarLook::default();
    look.class = Some(
        format!(
            "absolute inset-y-0 right-0 w-[{}px] px-[{}px]",
            6. * s.scale,
            s.scale
        )
        .into(),
    );
    let ink = s.pal.text_muted;
    let opacity = if s.pal.is_dark { 0.36 } else { 0.32 };
    let color: u32 = ink.opacity(opacity).into();
    look.thumb_class = Some(format!("w-full rounded-full bg-[#{color:08x}]").into());
    let mut theme = ScrollbarTheme::default();
    theme.mode = ScrollbarMode::Always;
    theme.min_thumb_length = s.p(16.);
    theme.vertical = Some(look);
    set_scrollbar_theme(Some(theme));
}
