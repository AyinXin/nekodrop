// SPDX-License-Identifier: GPL-2.0-only
//! Standalone preview of the NekoDrop "super device" card (382 x 504).
//! Independent of the app crate: `cargo run --release` in this folder.
use gpui::prelude::*;
use gpui::*;
use std::cell::Cell;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const CARD_W: f32 = 382.;
const CARD_H: f32 = 504.;
const ORBIT_TOP: f32 = 39.;
const ORBIT_H: f32 = 288.;

static UI_FONT: OnceLock<String> = OnceLock::new();
static ICON_FONT: OnceLock<String> = OnceLock::new();

fn ui_face() -> &'static str {
    UI_FONT.get().map(String::as_str).unwrap_or("Segoe UI")
}

fn icon_face() -> &'static str {
    ICON_FONT.get().map(String::as_str).unwrap_or("Segoe UI Symbol")
}

thread_local! {
    static CARD_LABEL: Cell<usize> = const { Cell::new(0) };
}

fn ink(a: f32) -> Rgba {
    Rgba { a, ..gpui::rgb(0xffffff) }
}

fn tint(hex: u32, a: f32) -> Rgba {
    Rgba { a, ..gpui::rgb(hex) }
}

fn fade(angle: f32, from: Rgba, to: Rgba) -> Background {
    linear_gradient(angle, linear_color_stop(from, 0.), linear_color_stop(to, 1.))
}

fn soft_shadow(y: f32, blur: f32, color: Rgba) -> Vec<BoxShadow> {
    vec![BoxShadow {
        inset: false,
        color: color.into(),
        offset: point(px(0.), px(y)),
        blur_radius: px(blur),
        spread_radius: px(0.),
    }]
}

fn box_at(x: f32, y: f32, w: f32, h: f32) -> Div {
    div().absolute().left(px(x)).top(px(y)).w(px(w)).h(px(h))
}

fn text(t: impl Into<SharedString>, size: f32, color: Rgba) -> Div {
    let t: SharedString = t.into();
    let index = CARD_LABEL.with(|n| {
        let i = n.get();
        n.set(i + 1);
        i
    });
    div()
        .text_size(px(size))
        .line_height(px(size + 4.))
        .text_color(color)
        .whitespace_nowrap()
        .child(gpui::Text::new(("card", index).into(), t))
}

fn glyph(ch: &'static str, size: f32, color: Rgba) -> Div {
    div()
        .flex()
        .items_center()
        .justify_center()
        .font_family(icon_face())
        .text_size(px(size))
        .line_height(px(size))
        .text_color(color)
        .child(ch)
}

/// One satellite per visible orbit: (name, icon glyph, orbit index, start angle rad, angular speed rad/s).
const DEVICES: [(&str, &str, usize, f32, f32); 4] = [
    ("Mate 60 Pro", "\u{e8ea}", 1, 3.6, 0.20),
    ("iPhone 16 Pro", "\u{e8ea}", 3, -0.9, -0.13),
    ("MatePad Pro", "\u{e70a}", 2, 2.4, 0.16),
    ("MateBook", "\u{e7f8}", 0, 0.6, -0.26),
];

/// Four concentric orbit lanes shown around the hub (radius in card px).
/// Kept inside the header (segmented control ends at y=73) and above the switches.
const ORBITS: [f32; 4] = [60., 73., 86., 99.];

const HUB_CX: f32 = CARD_W / 2.;
const HUB_CY: f32 = ORBIT_TOP + ORBIT_H / 2. + 20.;
const DISC_R: f32 = 131.;

const MODES: [&str; 3] = ["iPhone", "华为荣耀", "安卓"];

struct Sat {
    radius: f32,
    angle: f32,
    omega: f32,
}

struct CardPreview {
    auto_accept: bool,
    notify_done: bool,
    mode: usize,
    sats: [Sat; 4],
    selected: Option<usize>,
    last_click: Option<(usize, Instant)>,
    sending: Option<(usize, Instant)>,
    sent: Option<(usize, Instant)>,
}

impl CardPreview {
    fn new(cx: &mut Context<Self>) -> Self {
        let sats = DEVICES.map(|(_, _, lane, angle, omega)| Sat {
            radius: ORBITS[lane],
            angle,
            omega,
        });
        cx.spawn(async move |weak, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(16))
                    .await;
                if weak.upgrade().is_none() {
                    break;
                }
                let _ = weak.update(cx, |this, cx| {
                    this.step(1. / 60.);
                    cx.notify();
                });
            }
        })
        .detach();
        Self {
            auto_accept: false,
            notify_done: true,
            mode: 1,
            sats,
            selected: None,
            last_click: None,
            sending: None,
            sent: None,
        }
    }

    fn step(&mut self, dt: f32) {
        for i in 0..self.sats.len() {
            if self.selected != Some(i) {
                self.sats[i].angle += self.sats[i].omega * dt;
            }
        }
        let now = Instant::now();
        if let Some((i, t)) = self.sending {
            if now.duration_since(t) >= Duration::from_millis(1100) {
                self.sending = None;
                self.sent = Some((i, now));
            }
        }
        if let Some((_, t)) = self.sent {
            if now.duration_since(t) >= Duration::from_millis(1800) {
                self.sent = None;
                self.last_click = None;
            }
        }
    }

    fn click(&mut self, i: usize) {
        let now = Instant::now();
        let double = self.selected == Some(i)
            && self
                .last_click
                .is_some_and(|(j, t)| j == i && now.duration_since(t) < Duration::from_millis(450));
        if double && self.sending.is_none() {
            self.sending = Some((i, now));
            self.sent = None;
            self.last_click = None;
        } else {
            self.selected = Some(i);
            self.last_click = Some((i, now));
            self.sending = None;
            self.sent = None;
        }
    }

    fn device(
        &self,
        i: usize,
        name: &'static str,
        icon: &'static str,
        x: f32,
        y: f32,
        selected: bool,
        sending: bool,
        sent: bool,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        let side = if selected { 54. } else { 44. };
        let icon_size = if selected { 26. } else { 22. };
        let mut circle = div()
            .w(px(side))
            .h(px(side))
            .rounded_full()
            .flex()
            .items_center()
            .justify_center()
            .bg(fade(180., gpui::rgb(0xffffff), gpui::rgb(0xf0f2f5)))
            .border_1()
            .border_color(ink(0.65))
            .shadow(soft_shadow(4., 10., tint(0x1a2842, 0.22)))
            .child(glyph(icon, icon_size, gpui::rgb(0x4a4f57)));
        if selected {
            circle = circle
                .border_2()
                .border_color(gpui::rgb(0x3a8bf8))
                .shadow(vec![
                    BoxShadow {
                        inset: false,
                        color: tint(0x2f74ef, 0.42).into(),
                        offset: point(px(0.), px(6.)),
                        blur_radius: px(16.),
                        spread_radius: px(0.),
                    },
                    BoxShadow {
                        inset: false,
                        color: tint(0x243858, 0.18).into(),
                        offset: point(px(0.), px(2.)),
                        blur_radius: px(4.),
                        spread_radius: px(0.),
                    },
                ]);
        }
        let mut node = box_at(x - 55., y - 27., 110., 88.)
            .flex()
            .flex_col()
            .items_center()
            .child(
                div()
                    .w(px(54.))
                    .h(px(54.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(circle),
            )
            .child(div().mt(px(2.)).child(text(name, 11., ink(0.95))));
        if selected {
            let hint = if sending {
                "正在发送…"
            } else if sent {
                "已发送 ✓"
            } else {
                "双击发送文件"
            };
            node = node.child(
                div()
                    .mt(px(1.))
                    .px(px(6.))
                    .rounded(px(7.))
                    .bg(tint(0x16243d, 0.55))
                    .child(text(hint, 9.5, ink(0.94))),
            );
        }
        node.id(("card-dev", i))
            .cursor_pointer()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _: &MouseDownEvent, _, cx| {
                    this.click(i);
                    cx.notify();
                }),
            )
    }

    fn toggle(
        &self,
        id: &'static str,
        label: &'static str,
        on: bool,
        cx: &mut Context<Self>,
        f: impl Fn(&mut Self) + 'static,
    ) -> Stateful<Div> {
        let knob_left = if on { 11.5 } else { 1.5 };
        div()
            .h(px(26.))
            .flex()
            .items_center()
            .gap(px(6.))
            .px(px(10.))
            .h(px(26.))
            .rounded(px(13.))
            .bg(if on { ink(0.27) } else { ink(0.13) })
            .border_1()
            .border_color(if on { ink(0.42) } else { ink(0.24) })
            .child(
                div()
                    .relative()
                    .w(px(24.))
                    .h(px(14.))
                    .rounded_full()
                    .bg(if on { gpui::rgb(0x3a8bf8) } else { ink(0.22) })
                    .border_1()
                    .border_color(if on { gpui::rgb(0x3a8bf8) } else { ink(0.38) })
                    .child(
                        div()
                            .absolute()
                            .left(px(knob_left))
                            .top(px(1.5))
                            .w(px(9.))
                            .h(px(9.))
                            .rounded_full()
                            .bg(ink(1.)),
                    ),
            )
            .child(text(label, 11., ink(0.92)))
            .id(id)
            .cursor_pointer()
            .on_click(cx.listener(move |this, _, _, cx| {
                f(this);
                cx.notify();
            }))
    }

    fn card(&self, cx: &mut Context<Self>) -> Div {
        let mut card = div()
            .relative()
            .w(px(CARD_W))
            .h(px(CARD_H))
            .rounded(px(32.))
            .overflow_hidden()
            .font_family(ui_face())
            .bg(fade(180., gpui::rgb(0x8e99aa), gpui::rgb(0xa8b3c2)))
            .shadow(vec![
                BoxShadow {
                    inset: false,
                    color: tint(0x243858, 0.30).into(),
                    offset: point(px(0.), px(24.)),
                    blur_radius: px(52.),
                    spread_radius: px(0.),
                },
                BoxShadow {
                    inset: false,
                    color: tint(0x243858, 0.16).into(),
                    offset: point(px(0.), px(8.)),
                    blur_radius: px(16.),
                    spread_radius: px(0.),
                },
            ]);

        // Soft light wash from the top and a cooler falloff at the bottom.
        card = card
            .child(box_at(0., 0., CARD_W, 210.).bg(fade(180., ink(0.30), ink(0.0))))
            .child(
                box_at(0., CARD_H - 230., CARD_W, 230.)
                    .bg(fade(180., ink(0.0), tint(0x7c8ba0, 0.62))),
            )
            .child(
                div()
                    .absolute()
                    .left(px(-70.))
                    .top(px(20.))
                    .w(px(260.))
                    .h(px(210.))
                    .rounded_full()
                    .bg(tint(0xecebff, 0.20)),
            )
            .child(
                div()
                    .absolute()
                    .left(px(210.))
                    .top(px(40.))
                    .w(px(250.))
                    .h(px(220.))
                    .rounded_full()
                    .bg(tint(0xfff0e4, 0.18)),
            );

        // Orbit stage: translucent disc plus the four visible lanes.
        card = card.child(
            box_at(HUB_CX - DISC_R, HUB_CY - DISC_R, DISC_R * 2., DISC_R * 2.)
                .rounded_full()
                .bg(ink(0.075))
                .border_1()
                .border_color(ink(0.13)),
        );
        for r in ORBITS {
            let hot = self.selected.map(|i| self.sats[i].radius) == Some(r);
            card = card.child(
                box_at(HUB_CX - r, HUB_CY - r, r * 2., r * 2.)
                    .rounded_full()
                    .border_1()
                    .border_color(if hot { ink(0.30) } else { ink(0.10) }),
            );
        }

        // Hub: this device. Painted under the satellites so their labels stay
        // legible when a button rests against the hub; radii never overlap.
        card = card.child(
            box_at(HUB_CX - 32., HUB_CY - 32., 64., 64.)
                .rounded_full()
                .flex()
                .items_center()
                .justify_center()
                .bg(fade(135., gpui::rgb(0x5fb0ff), gpui::rgb(0x2f74ef)))
                .border_1()
                .border_color(ink(0.24))
                .shadow(soft_shadow(8., 18., tint(0x2f74ef, 0.42)))
                .child(glyph("\u{e753}", 30., ink(1.))),
        );

        // Paint the selected device last so its enlarged button and hint sit on top.
        let mut order = [0usize, 1, 2, 3];
        let mut n = 0;
        for i in 0..4 {
            if self.selected != Some(i) {
                order[n] = i;
                n += 1;
            }
        }
        if let Some(sel) = self.selected {
            order[3] = sel;
        }
        for i in order {
            let d = &DEVICES[i];
            let sat = &self.sats[i];
            let x = HUB_CX + sat.radius * sat.angle.cos();
            let y = HUB_CY + sat.radius * sat.angle.sin();
            let selected = self.selected == Some(i);
            let sending = self.sending.is_some_and(|(j, _)| j == i);
            let sent = self.sent.is_some_and(|(j, _)| j == i);
            card = card.child(self.device(
                i, d.0, d.1, x, y, selected, sending, sent, cx,
            ));
        }

        // Header row: title and mode pill.
        card = card
            .child(
                box_at(21., 15., 160., 24.).flex().items_center().child(
                    text("NekoDrop", 17., ink(1.)).font_weight(FontWeight::MEDIUM),
                ),
            )
            .child(
                div()
                    .absolute()
                    .right(px(16.))
                    .top(px(16.))
                    .h(px(22.))
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .px(px(9.))
                    .rounded(px(11.))
                    .bg(ink(0.19))
                    .border_1()
                    .border_color(ink(0.28))
                    .child(div().w(px(5.)).h(px(5.)).rounded_full().bg(gpui::rgb(0xb8f2e8)))
                    .child(text("华为荣耀兼容模式", 10.5, ink(0.95))),
            );

        // Segmented control, centered under the title.
        let seg = div()
            .absolute()
            .left(px(0.))
            .right(px(0.))
            .top(px(45.))
            .flex()
            .justify_center();
        let mut pill = div()
            .flex()
            .items_center()
            .p(px(2.))
            .rounded(px(10.))
            .bg(ink(0.16))
            .border_1()
            .border_color(ink(0.26));
        for (i, name) in MODES.iter().enumerate() {
            let selected = self.mode == i;
            let fg = if selected { ink(1.) } else { ink(0.82) };
            let mut item = div()
                .px(px(10.))
                .py(px(4.))
                .rounded(px(7.))
                .text_size(px(11.))
                .line_height(px(16.))
                .text_color(fg)
                .cursor_pointer()
                .child(text(*name, 11., fg));
            if selected {
                item = item.bg(ink(0.34)).font_weight(FontWeight::SEMIBOLD);
            }
            let item = item.id(("card-mode", i)).on_click(cx.listener(
                move |this, _, _, cx| {
                    this.mode = i;
                    cx.notify();
                },
            ));
            pill = pill.child(item);
        }
        card = card.child(seg.child(pill));

        // Switches and send action form one centered stack under the orbit.
        let toggles = div()
            .absolute()
            .left(px(0.))
            .right(px(0.))
            .top(px(366.))
            .flex()
            .items_center()
            .justify_center()
            .gap(px(10.))
            .child(self.toggle(
                "card-auto-accept",
                "自动同意接收",
                self.auto_accept,
                cx,
                |this| this.auto_accept = !this.auto_accept,
            ))
            .child(self.toggle(
                "card-notify",
                "传完提醒",
                self.notify_done,
                cx,
                |this| this.notify_done = !this.notify_done,
            ));
        card = card.child(toggles);

        let send = div()
            .flex()
            .items_center()
            .gap(px(7.))
            .px(px(16.))
            .h(px(36.))
            .rounded(px(18.))
            .bg(ink(0.17))
            .border_1()
            .border_color(ink(0.27))
            .child(glyph("\u{e898}", 15., ink(1.)))
            .child(text("选择文件发送", 12.5, ink(1.)));
        card = card.child(
            div()
                .absolute()
                .left(px(0.))
                .right(px(0.))
                .top(px(420.))
                .flex()
                .justify_center()
                .child(send),
        );

        // Settings gear, bottom-right.
        card = card.child(
            div()
                .absolute()
                .right(px(14.))
                .bottom(px(14.))
                .w(px(30.))
                .h(px(30.))
                .rounded_full()
                .flex()
                .items_center()
                .justify_center()
                .bg(ink(0.16))
                .border_1()
                .border_color(ink(0.26))
                .id("card-gear")
                .cursor_pointer()
                .child(glyph("\u{e713}", 15., ink(0.92))),
        );

        card
    }
}

impl Render for CardPreview {
    fn render(&mut self, _w: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        CARD_LABEL.with(|n| n.set(0));
        div()
            .size_full()
            .flex()
            .items_center()
            .justify_center()
            .font_family(ui_face())
            .bg(fade(160., gpui::rgb(0xe7eef7), gpui::rgb(0xd5e0ee)))
            .child(self.card(cx))
    }
}

fn pick(names: &[String], candidates: &[&str], fallback: &str) -> String {
    for c in candidates {
        if names.iter().any(|n| n.eq_ignore_ascii_case(c)) {
            return (*c).to_string();
        }
    }
    fallback.to_string()
}

fn main() {
    gpui_platform::application().run(|cx: &mut App| {
        let names = cx.text_system().all_font_names();
        let _ = UI_FONT.set(pick(
            &names,
            &["Segoe UI Variable Text", "Segoe UI", "Microsoft YaHei UI", "Microsoft YaHei"],
            "Segoe UI",
        ));
        let _ = ICON_FONT.set(pick(
            &names,
            &["Segoe Fluent Icons", "Segoe MDL2 Assets", "Segoe UI Symbol"],
            "Segoe UI Symbol",
        ));
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit()
            }
        })
        .detach();
        let bounds = Bounds::new(point(px(160.), px(60.)), size(px(470.), px(640.)));
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                kind: WindowKind::Normal,
                is_resizable: false,
                ..Default::default()
            },
            |win, cx| {
                win.set_window_title("NekoDrop · Card Preview");
                cx.new(|cx| CardPreview::new(cx))
            },
        )
        .detach();
        cx.activate(true);
    });
}
