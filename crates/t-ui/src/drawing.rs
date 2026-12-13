//! Paths shared by Orbsi's instrument artwork, recorded as native NSH canvas operations.
pub use nsh_core::{
    Rgba as Color,
    canvas::{FillRule, LineCap, LineJoin},
};
use nsh_core::{
    canvas::{CanvasGradient, Num, PathOp},
    element::CanvasPaint,
    geometry::Percentage,
    prelude::{Painter, px},
};
pub type Point = nsh_core::Point<f32>;
pub type Size = nsh_core::Size<f32>;
#[derive(Clone, Copy)]
pub struct Rect {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}
pub fn rgba(r: f32, g: f32, b: f32, a: f32) -> Color {
    Color { r, g, b, a }
}
pub fn rgb(r: f32, g: f32, b: f32) -> Color {
    rgba(r, g, b, 1.)
}
pub fn rgba8(r: u8, g: u8, b: u8, a: f32) -> Color {
    rgba(r as f32 / 255., g as f32 / 255., b as f32 / 255., a)
}
pub fn rgb8(r: u8, g: u8, b: u8) -> Color {
    rgba8(r, g, b, 1.)
}
pub fn white() -> Color {
    rgb(1., 1., 1.)
}

pub struct Linear(CanvasGradient);
impl Linear {
    pub fn new(from: Point, to: Point) -> Self {
        Self(CanvasGradient::linear(
            nsh_core::Point::new(px(from.x), px(from.y)),
            nsh_core::Point::new(px(to.x), px(to.y)),
        ))
    }
    pub fn add_stop(self, offset: f32, color: Color) -> Self {
        Self(self.0.add_color_stop(Percentage(offset), color))
    }
}
pub struct Path(nsh_core::canvas::Path);
#[derive(Default)]
pub struct PathBuilder(Vec<PathOp>);
impl PathBuilder {
    pub fn move_to(&mut self, p: Point) {
        self.0
            .push(PathOp::MoveTo(Num::Const(p.x), Num::Const(p.y)));
    }
    pub fn line_to(&mut self, p: Point) {
        self.0
            .push(PathOp::LineTo(Num::Const(p.x), Num::Const(p.y)));
    }
    pub fn quadratic_curve_to(&mut self, c: Point, p: Point) {
        self.0
            .push(PathOp::QuadTo([c.x, c.y, p.x, p.y].map(Num::Const)));
    }
    pub fn rectangle(&mut self, p: Point, s: Size) {
        self.0
            .push(PathOp::Rect([p.x, p.y, s.width, s.height].map(Num::Const)));
    }
    pub fn circle(&mut self, p: Point, r: f32) {
        self.move_to(Point::new(p.x + r, p.y));
        self.0.push(PathOp::Arc {
            x: Num::Const(p.x),
            y: Num::Const(p.y),
            radius: Num::Const(r),
            start: Num::Const(0.),
            end: Num::Const(std::f32::consts::TAU),
            ccw: false,
        });
        self.close();
    }
    pub fn close(&mut self) {
        self.0.push(PathOp::Close);
    }
}
impl Path {
    pub fn new(build: impl FnOnce(&mut PathBuilder)) -> Self {
        let mut b = PathBuilder::default();
        build(&mut b);
        Self(b.0.into())
    }
    pub fn circle(p: Point, r: f32) -> Self {
        Self::new(|b| b.circle(p, r))
    }
    pub fn line(from: Point, to: Point) -> Self {
        Self::new(|b| {
            b.move_to(from);
            b.line_to(to)
        })
    }
    pub fn rectangle(p: Point, s: Size) -> Self {
        Self::new(|b| b.rectangle(p, s))
    }
    pub fn rounded_rectangle(p: Point, s: Size, r: f32) -> Self {
        Self(
            vec![PathOp::RoundRect(
                [p.x, p.y, s.width, s.height].map(Num::Const),
                [Num::Const(r); 4],
            )]
            .into(),
        )
    }
}
pub struct PaintFill {
    pub style: CanvasPaint,
    pub rule: FillRule,
}
impl From<Color> for PaintFill {
    fn from(c: Color) -> Self {
        Self {
            style: c.into(),
            rule: FillRule::NonZero,
        }
    }
}
impl From<Linear> for PaintFill {
    fn from(g: Linear) -> Self {
        Self {
            style: g.0.into(),
            rule: FillRule::NonZero,
        }
    }
}
#[derive(Default)]
pub struct Stroke {
    pub width: f32,
    pub color: Color,
    pub line_cap: LineCap,
    pub line_join: LineJoin,
}
impl Stroke {
    pub fn with_width(mut self, v: f32) -> Self {
        self.width = v;
        self
    }
    pub fn with_color(mut self, v: Color) -> Self {
        self.color = v;
        self
    }
    pub fn with_line_cap(mut self, v: LineCap) -> Self {
        self.line_cap = v;
        self
    }
    pub fn with_line_join(mut self, v: LineJoin) -> Self {
        self.line_join = v;
        self
    }
}
pub struct Frame(pub Painter);
impl Frame {
    pub fn fill(&mut self, path: &Path, fill: impl Into<PaintFill>) {
        let f = fill.into();
        self.0 = std::mem::take(&mut self.0)
            .fill_style(f.style)
            .fill_path(&path.0, f.rule);
    }
    pub fn stroke(&mut self, path: &Path, s: Stroke) {
        self.0 = std::mem::take(&mut self.0)
            .stroke_color(s.color)
            .line_width(s.width)
            .line_join(s.line_join)
            .line_cap(s.line_cap)
            .stroke_path(&path.0);
    }
}
