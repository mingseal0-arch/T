use crate::drawing::*;
use nsh_core::prelude::Painter;
use std::f32::consts::{PI, TAU};
use std::sync::LazyLock;

use crate::theme::TPalette;

/// Exact 56x20 world continent dot mask (from the converged Orbsi World Map prototype).
const WORLD_GRID: [&str; 20] = [
    "..................1111..................................",
    ".....1111........122211..........111..111111111.........",
    "...112222111....122221....111..11222112222222221111.....",
    "..122222222211..11221....1221.1222222222222222222211....",
    "...112222222211..11.....122221222222222222222222211.....",
    ".....12222222221.......12222222222222222222222211.......",
    "......1222222221.......12222122222222222222221...1......",
    ".......12222221........1111.11222222222222221...11......",
    "........122221.........122211122222222222221...12.......",
    ".........1221.........12222221122221222221....11........",
    "..........111........1222222221.1221.1221..1............",
    "...........11.1......1222222221..121..111...............",
    "............12211.....112222221...1....1.1..............",
    "............122221......1222221........11...............",
    ".............1222221.....122221.........1111............",
    "..............122221.....12221..............1111........",
    "..............12221.......1221.............122221.......",
    "..............1221........11..............1222221.......",
    "..............11...........................11121........",
    "...............1..............................1...11....",
];

struct MapDot {
    col: f32,
    row: f32,
    density: u8,
}

static MAP_DOTS: LazyLock<Vec<MapDot>> = LazyLock::new(|| {
    let mut out = Vec::with_capacity(420);
    for (r, line) in WORLD_GRID.iter().enumerate() {
        for (c, b) in line.bytes().enumerate() {
            if b == b'1' || b == b'2' {
                out.push(MapDot {
                    col: c as f32,
                    row: r as f32,
                    density: if b == b'2' { 2 } else { 1 },
                });
            }
        }
    }
    out
});

fn region_grid_pos(code: &str) -> (f32, f32) {
    match code {
        "JP" => (48.0, 8.0),
        "KR" => (46.0, 8.0),
        "TW" => (43.0, 10.0),
        "HK" => (41.0, 10.0),
        "SG" => (40.0, 13.0),
        "AU" => (47.0, 17.0),
        "IN" => (36.0, 10.0),
        "UK" => (25.0, 4.5),
        "DE" => (27.5, 4.8),
        "FR" => (26.0, 5.5),
        "NL" => (26.8, 4.5),
        "US" => (8.0, 8.0),
        "CA" => (10.0, 4.5),
        _ => (48.0, 8.0),
    }
}

/// Real world continent polygons (lat, lon in degrees) for 3D solid-continent Earth switch.
const WORLD_CONTINENTS: &[&[(f32, f32)]] = &[
    &[
        (70.0, -162.0),
        (70.0, -130.0),
        (64.0, -92.0),
        (55.0, -78.0),
        (47.0, -60.0),
        (41.0, -70.0),
        (30.0, -81.0),
        (25.0, -81.0),
        (29.0, -90.0),
        (26.0, -97.0),
        (18.0, -96.0),
        (15.0, -84.0),
        (9.0, -79.0),
        (16.0, -94.0),
        (21.0, -105.0),
        (32.0, -117.0),
        (48.0, -125.0),
        (59.0, -139.0),
        (60.0, -152.0),
        (65.0, -166.0),
    ],
    &[
        (82.0, -35.0),
        (76.0, -19.0),
        (68.0, -28.0),
        (60.0, -44.0),
        (67.0, -54.0),
        (76.0, -68.0),
    ],
    &[
        (11.0, -75.0),
        (10.0, -62.0),
        (2.0, -50.0),
        (-5.0, -35.0),
        (-15.0, -39.0),
        (-23.0, -43.0),
        (-35.0, -53.0),
        (-46.0, -66.0),
        (-54.0, -69.0),
        (-48.0, -75.0),
        (-33.0, -72.0),
        (-18.0, -71.0),
        (-5.0, -81.0),
        (4.0, -77.0),
    ],
    &[
        (70.0, 28.0),
        (65.0, 42.0),
        (56.0, 42.0),
        (47.0, 40.0),
        (45.0, 29.0),
        (41.0, 28.0),
        (37.0, 23.0),
        (40.0, 18.0),
        (44.0, 12.0),
        (43.0, 4.0),
        (36.0, -5.0),
        (43.0, -9.0),
        (48.0, -5.0),
        (51.0, 2.0),
        (55.0, 8.0),
        (60.0, 5.0),
        (68.0, 15.0),
    ],
    &[
        (58.5, -5.0),
        (57.5, -1.8),
        (51.2, 1.3),
        (50.2, -5.2),
        (54.5, -4.5),
    ],
    &[
        (36.0, -6.0),
        (37.0, 10.0),
        (32.0, 15.0),
        (31.0, 32.0),
        (22.0, 37.0),
        (12.0, 44.0),
        (11.0, 51.0),
        (2.0, 45.0),
        (-10.0, 40.0),
        (-24.0, 35.0),
        (-34.0, 25.0),
        (-34.0, 18.0),
        (-20.0, 13.0),
        (-6.0, 12.0),
        (4.0, 9.0),
        (5.0, -4.0),
        (14.0, -17.0),
        (28.0, -13.0),
    ],
    &[
        (-13.0, 49.0),
        (-18.0, 49.0),
        (-25.0, 46.0),
        (-22.0, 44.0),
        (-16.0, 45.0),
    ],
    &[
        (66.0, 42.0),
        (72.0, 72.0),
        (74.0, 105.0),
        (70.0, 138.0),
        (65.0, 168.0),
        (59.0, 162.0),
        (53.0, 140.0),
        (44.0, 135.0),
        (39.0, 128.0),
        (35.0, 129.0),
        (38.0, 121.0),
        (31.0, 122.0),
        (22.0, 114.0),
        (19.0, 106.0),
        (10.0, 106.0),
        (1.0, 104.0),
        (10.0, 99.0),
        (17.0, 97.0),
        (22.0, 90.0),
        (15.0, 80.0),
        (8.0, 77.0),
        (22.0, 69.0),
        (25.0, 62.0),
        (29.0, 48.0),
        (22.0, 59.0),
        (13.0, 45.0),
        (28.0, 35.0),
        (37.0, 27.0),
        (41.0, 29.0),
        (42.0, 41.0),
        (52.0, 42.0),
    ],
    &[
        (44.0, 145.0),
        (40.0, 141.0),
        (35.0, 140.0),
        (33.0, 131.0),
        (36.0, 136.0),
        (41.0, 140.0),
    ],
    &[(25.3, 122.0), (21.9, 121.0), (24.0, 120.0)],
    &[
        (18.5, 122.5),
        (13.0, 124.0),
        (7.0, 126.0),
        (9.5, 122.0),
        (15.5, 120.0),
    ],
    &[
        (5.0, 96.0),
        (-5.0, 105.0),
        (-7.5, 114.0),
        (-8.5, 106.0),
        (-1.0, 100.0),
    ],
    &[
        (6.5, 118.0),
        (1.0, 118.5),
        (-3.5, 115.0),
        (-2.5, 110.0),
        (3.5, 112.0),
    ],
    &[
        (-12.0, 131.0),
        (-12.0, 136.0),
        (-16.0, 141.0),
        (-11.0, 143.0),
        (-20.0, 149.0),
        (-28.0, 153.0),
        (-37.0, 150.0),
        (-38.0, 141.0),
        (-32.0, 132.0),
        (-35.0, 118.0),
        (-32.0, 115.0),
        (-22.0, 114.0),
        (-15.0, 124.0),
    ],
    &[
        (-36.0, 175.0),
        (-41.0, 176.0),
        (-46.0, 168.0),
        (-42.0, 171.0),
        (-37.0, 174.0),
    ],
];

struct SpherePoint {
    x: f32,
    y: f32,
    z: f32,
}

static CONTINENTS_SUBDIV: LazyLock<Vec<Vec<SpherePoint>>> = LazyLock::new(|| {
    let deg = PI / 180.0;
    WORLD_CONTINENTS
        .iter()
        .map(|poly| {
            let mut out = Vec::with_capacity(poly.len() * 3);
            for i in 0..poly.len() {
                let (la1, lo1) = poly[i];
                let (la2, lo2) = poly[(i + 1) % poly.len()];
                let steps = (((la2 - la1).hypot(lo2 - lo1) / 7.5).ceil() as usize).max(1);
                for s in 0..steps {
                    let t = s as f32 / steps as f32;
                    let lat = (la1 + (la2 - la1) * t) * deg;
                    let lon = (lo1 + (lo2 - lo1) * t) * deg;
                    let (sin_lon, cos_lon) = lon.sin_cos();
                    let (sin_lat, cos_lat) = lat.sin_cos();
                    out.push(SpherePoint {
                        x: cos_lat * sin_lon,
                        y: -sin_lat,
                        z: cos_lat * cos_lon,
                    });
                }
            }
            out
        })
        .collect()
});

/* ============================================================================
1. COMPACT LEFT-SIDE 56x20 WORLD MAP CANVAS
============================================================================ */

pub struct WorldMapCanvas {
    pub palette: TPalette,
    pub connected: bool,
    pub region_code: String,
}

const MAP_LEFT: f32 = 12.;
const MAP_TOP: f32 = 9.;

fn map_spacing(width: f32, height: f32) -> (f32, f32) {
    (
        (width - MAP_LEFT - 114.).max(130.) / 55.,
        (height - 2. * MAP_TOP).max(66.) / 19.,
    )
}

impl WorldMapCanvas {
    pub fn paint(&self, width: f32, height: f32, scale: f32) -> Painter {
        let mut painter = Frame(Painter::new().scale(scale, scale));
        let (dx, dy) = map_spacing(width, height);
        let (tc, tr) = region_grid_pos(&self.region_code);

        // Batch the resting map into two native paths, one per dot density.
        let draw = |frame: &mut Frame| {
            if !self.connected {
                let (op_hi, op_lo) = if self.palette.is_dark {
                    (0.56, 0.32)
                } else {
                    (0.68, 0.42)
                };
                let hi_path = Path::new(|b| {
                    for d in MAP_DOTS.iter().filter(|d| d.density == 2) {
                        b.circle(
                            Point::new(MAP_LEFT + d.col * dx, MAP_TOP + d.row * dy),
                            1.38,
                        );
                    }
                });
                let lo_path = Path::new(|b| {
                    for d in MAP_DOTS.iter().filter(|d| d.density != 2) {
                        b.circle(
                            Point::new(MAP_LEFT + d.col * dx, MAP_TOP + d.row * dy),
                            0.90,
                        );
                    }
                });
                frame.fill(&lo_path, with_alpha(self.palette.map_dim, op_lo));
                frame.fill(&hi_path, with_alpha(self.palette.map_dim, op_hi));
            } else {
                let base_op = if self.palette.is_dark { 0.30 } else { 0.22 };
                let hi_far = Path::new(|b| {
                    for d in MAP_DOTS.iter() {
                        if d.density == 2 && (d.col - tc).hypot(d.row - tr) >= 14.0 {
                            b.circle(
                                Point::new(MAP_LEFT + d.col * dx, MAP_TOP + d.row * dy),
                                1.38,
                            );
                        }
                    }
                });
                let lo_far = Path::new(|b| {
                    for d in MAP_DOTS.iter() {
                        if d.density != 2 && (d.col - tc).hypot(d.row - tr) >= 14.0 {
                            b.circle(
                                Point::new(MAP_LEFT + d.col * dx, MAP_TOP + d.row * dy),
                                0.90,
                            );
                        }
                    }
                });
                frame.fill(&lo_far, with_alpha(self.palette.map_mid, base_op + 0.08));
                frame.fill(&hi_far, with_alpha(self.palette.map_mid, base_op + 0.22));
                for d in MAP_DOTS.iter() {
                    let dist = (d.col - tc).hypot(d.row - tr);
                    if dist >= 14.0 {
                        continue;
                    }
                    let boost = 1.0 - dist / 14.0;
                    let base_r = if d.density == 2 { 1.38 } else { 0.90 };
                    let r = base_r + boost * 0.36;
                    let base_col = if boost > 0.45 {
                        self.palette.map_hot
                    } else {
                        self.palette.map_mid
                    };
                    let op = base_op + (if d.density == 2 { 0.22 } else { 0.08 }) + boost * 0.44;
                    frame.fill(
                        &Path::circle(Point::new(MAP_LEFT + d.col * dx, MAP_TOP + d.row * dy), r),
                        with_alpha(base_col, op.min(0.95)),
                    );
                }
            }
        };
        draw(&mut painter);
        painter.0
    }

    pub fn beacon(&self, width: f32, height: f32, scale: f32, phase: f32) -> Painter {
        let mut painter = Frame(Painter::new().scale(scale, scale));
        let beacon = &mut painter;
        let (tc, tr) = region_grid_pos(&self.region_code);
        let (dx, dy) = map_spacing(width, height);
        let (bx, by) = (MAP_LEFT + tc * dx, MAP_TOP + tr * dy);
        let pulse = (phase * 1.15).fract();
        let ring_r = 3.6 + pulse * 7.5;
        beacon.fill(
            &Path::circle(Point::new(bx, by), ring_r),
            with_alpha(self.palette.map_hot, (1.0 - pulse) * 0.30),
        );
        beacon.fill(
            &Path::circle(Point::new(bx, by), 4.6),
            with_alpha(self.palette.map_hot, 0.24),
        );
        beacon.fill(&Path::circle(Point::new(bx, by), 2.2), self.palette.map_hot);
        beacon.fill(&Path::circle(Point::new(bx, by), 0.9), white());

        painter.0
    }
}

/* ============================================================================
2. 3D ROTATING SOLID-CONTINENT EARTH CLICK-SWITCH CANVAS
   - Light Theme = 创意 3 · 瓷白钴蓝仪 (Matte Porcelain + Klein Cobalt 3D Continents)
   - Dark  Theme = 创意 1 · 赤曜红陆球 (Obsidian Sphere + Signal Vermilion 3D Continents)
============================================================================ */

pub struct EarthSwitchCanvas {
    pub is_dark: bool,
    pub connected: bool,
    pub connecting: bool,
    pub phase: f32,
    /// Smoothly eased hover progress in 0.0..=1.0 driven only while the instrument is moving.
    pub hover_t: f32,
    /// Smoothly eased connect/disconnect state morph in 0.0..=1.0 (~220ms transition).
    pub conn_morph_t: f32,
}

fn ease_in_out_cubic(t: f32) -> f32 {
    let x = t.clamp(0.0, 1.0);
    if x < 0.5 {
        4.0 * x * x * x
    } else {
        1.0 - (-2.0 * x + 2.0).powi(3) * 0.5
    }
}

fn lerp_color(a: Color, b: Color, t: f32) -> Color {
    let k = t.clamp(0.0, 1.0);
    Color {
        r: a.r + (b.r - a.r) * k,
        g: a.g + (b.g - a.g) * k,
        b: a.b + (b.b - a.b) * k,
        a: a.a + (b.a - a.a) * k,
    }
}

impl EarthSwitchCanvas {
    pub fn paint(&self, width: f32, height: f32, scale: f32) -> Painter {
        let bounds = Size::new(width, height);
        let mut painter = Frame(Painter::new().scale(scale, scale));
        let draw = |frame: &mut Frame| {
            let w = bounds.width;
            let h = bounds.height;
            let cx = w * 0.5;
            let cy = h * 0.5;
            let hv = ease_in_out_cubic(self.hover_t);
            let m = ease_in_out_cubic(self.conn_morph_t);
            let wake = (m + hv * 0.62).min(1.0);
            let scale = 0.96 + m * 0.04 + hv * (0.055 - m * 0.010);
            // Keep all outer arcs, ripples, ticks & orbital star strictly <= 45.5px inside 100x100
            let r = w.min(h) * 0.275 * scale;
            let t_sec = self.phase;
            let star_sz = (r * 0.115).max(2.4);
            let ripple_period = if self.connecting { 1.55 } else { 2.85 };
            let ripple_boost = if self.connected {
                1.0
            } else if self.connecting {
                1.15
            } else {
                0.85
            };

            // Smooth continuous rotation driven by app-managed anim_phase (coasts smoothly to rest on leave)
            let rot_y = -1.75 - t_sec * 0.42;
            let tilt_x = 0.34_f32;

            if self.is_dark {
                // ================================================================
                // DARK THEME = 创意 1 · 赤曜红陆球 (Crimson Astrolabe Obsidian)
                // ================================================================
                let hot_rgb = rgb8(255, 86, 51);
                let muted_major = rgb8(125, 134, 150);
                let muted_minor = rgb8(72, 78, 92);

                if m > 0.01 {
                    draw_breathing_ripple(
                        frame,
                        cx,
                        cy,
                        r,
                        t_sec,
                        ripple_period,
                        hot_rgb,
                        (0.42 * m * ripple_boost).min(0.54),
                    );
                }

                let tick_angle = t_sec * 0.24;
                let tick_major = lerp_color(muted_major, hot_rgb, wake);
                let tick_minor = lerp_color(muted_minor, rgb8(220, 62, 38), wake);
                draw_bezel_ticks(
                    frame,
                    cx,
                    cy,
                    r * (1.25 + hv * 0.03),
                    36,
                    tick_angle,
                    with_alpha(tick_major, 0.46 + m * 0.44 + hv * 0.24),
                    with_alpha(tick_minor, 0.28 + m * 0.22 + hv * 0.14),
                    9,
                );

                let arc_a = (0.32 * m + hv * (0.46 - 0.20 * m)).clamp(0.0, 0.72);
                if arc_a > 0.004 {
                    let arc_col = lerp_color(rgb8(148, 156, 174), hot_rgb, wake);
                    draw_segmented_arcs(
                        frame,
                        cx,
                        cy,
                        r * (1.41 + hv * 0.03),
                        4,
                        0.38,
                        -t_sec * 0.36,
                        with_alpha(arc_col, arc_a),
                        1.0,
                    );
                }

                let orbit_col = lerp_color(rgb8(118, 126, 142), rgb8(255, 92, 54), wake);
                let track_col = with_alpha(orbit_col, 0.24 + m * 0.18 + hv * 0.16);
                let spin = 0.35 + t_sec * 1.45;
                let comet_tail = m.max(hv * 0.72);
                let orbit_star = star_sz * (0.76 + wake * 0.26);
                draw_comet_orbit_half(
                    frame,
                    cx,
                    cy,
                    r * 1.35,
                    -0.36,
                    0.38,
                    spin,
                    true,
                    track_col,
                    1.05,
                    hot_rgb,
                    comet_tail,
                    rgb8(255, 123, 89),
                    orbit_star,
                );

                // Obsidian sphere body with smooth diagonal spherical shading (zero hard inner circle)
                let body_hi = lerp_color(rgb8(36, 40, 50), rgb8(64, 28, 24), wake);
                let body_mid = lerp_color(rgb8(22, 25, 32), rgb8(26, 14, 15), wake);
                let body_lo = lerp_color(rgb8(13, 15, 20), rgb8(13, 8, 10), wake);
                let dark_sphere_grad = Linear::new(
                    Point::new(cx - r * 0.92, cy - r * 0.92),
                    Point::new(cx + r * 0.92, cy + r * 0.92),
                )
                .add_stop(0.0, body_hi)
                .add_stop(0.46, body_mid)
                .add_stop(1.0, body_lo);
                frame.fill(&Path::circle(Point::new(cx, cy), r), dark_sphere_grad);

                // Solid 3D Vermilion-Crimson Continents
                let land_col = lerp_color(rgb8(94, 102, 118), rgb8(248, 76, 42), wake);
                draw_solid_continents_3d(frame, cx, cy, r - 0.35, rot_y, tilt_x, land_col);

                // Clean sphere contour
                let rim_col = lerp_color(rgb8(74, 82, 98), rgb8(245, 76, 44), wake);
                frame.stroke(
                    &Path::circle(Point::new(cx, cy), r),
                    Stroke::default()
                        .with_width(1.25)
                        .with_color(with_alpha(rim_col, 0.58 + m * 0.35 + hv * 0.18)),
                );

                // Front half of uniform seamless crimson orbit
                draw_comet_orbit_half(
                    frame,
                    cx,
                    cy,
                    r * 1.35,
                    -0.36,
                    0.38,
                    spin,
                    false,
                    track_col,
                    1.05,
                    hot_rgb,
                    comet_tail,
                    rgb8(255, 123, 89),
                    orbit_star,
                );
            } else {
                // ================================================================
                // LIGHT THEME = 创意 3 · 瓷白钴蓝仪 (Matte Porcelain & Klein Cobalt)
                // ================================================================
                let cobalt = rgb8(37, 99, 235);
                let cobalt_deep = rgb8(29, 78, 216);
                let cobalt_soft = rgb8(147, 197, 253);

                if m > 0.01 {
                    draw_breathing_ripple(
                        frame,
                        cx,
                        cy,
                        r,
                        t_sec,
                        ripple_period,
                        cobalt,
                        (0.34 * m * ripple_boost).min(0.44),
                    );
                }

                let tick_angle = t_sec * 0.24;
                let tick_major = lerp_color(rgb8(148, 163, 184), cobalt, wake);
                let tick_minor = lerp_color(rgb8(196, 204, 218), cobalt_soft, wake);
                draw_bezel_ticks(
                    frame,
                    cx,
                    cy,
                    r * (1.25 + hv * 0.03),
                    36,
                    tick_angle,
                    with_alpha(tick_major, 0.48 + m * 0.44 + hv * 0.22),
                    with_alpha(tick_minor, 0.44 + m * 0.30 + hv * 0.12),
                    9,
                );

                let arc_a = (0.34 * m + hv * (0.46 - 0.22 * m)).clamp(0.0, 0.72);
                if arc_a > 0.004 {
                    let arc_col = lerp_color(rgb8(148, 163, 184), cobalt, wake);
                    draw_segmented_arcs(
                        frame,
                        cx,
                        cy,
                        r * (1.41 + hv * 0.03),
                        4,
                        0.40,
                        -t_sec * 0.36,
                        with_alpha(arc_col, arc_a),
                        1.05,
                    );
                }

                let orbit_col = lerp_color(rgb8(160, 170, 186), cobalt, wake);
                let track_col = with_alpha(orbit_col, 0.34 + m * 0.06 + hv * 0.18);
                let spin = 0.35 + t_sec * 1.42;
                let comet_tail = m.max(hv * 0.70);
                let orbit_star = star_sz * (0.76 + wake * 0.26);
                draw_comet_orbit_half(
                    frame,
                    cx,
                    cy,
                    r * 1.35,
                    -0.35,
                    0.38,
                    spin,
                    true,
                    track_col,
                    1.05,
                    cobalt,
                    comet_tail,
                    cobalt_deep,
                    orbit_star,
                );

                // Matte Architectural Ceramic Porcelain Sphere (smooth spherical gradient — zero hard rings)
                let p_hi = rgb8(255, 255, 255);
                let p_mid = lerp_color(rgb8(239, 243, 249), rgb8(236, 244, 255), wake);
                let p_rim = lerp_color(rgb8(214, 222, 234), rgb8(204, 222, 250), wake);
                let light_sphere_grad = Linear::new(
                    Point::new(cx - r * 0.92, cy - r * 0.92),
                    Point::new(cx + r * 0.92, cy + r * 0.92),
                )
                .add_stop(0.0, p_hi)
                .add_stop(0.48, p_mid)
                .add_stop(1.0, p_rim);
                frame.fill(&Path::circle(Point::new(cx, cy), r), light_sphere_grad);

                // Minimal architectural latitude/longitude hairline drafting grid
                let wire_col = lerp_color(rgb8(186, 194, 208), cobalt_soft, wake);
                draw_wireframe_3d(
                    frame,
                    cx,
                    cy,
                    r - 0.5,
                    rot_y,
                    tilt_x,
                    with_alpha(wire_col, 0.50),
                );

                // Solid 3D Continents: wakes smoothly toward Klein Cobalt on hover
                let land_col = lerp_color(rgb8(146, 157, 174), cobalt, wake);
                draw_solid_continents_3d(frame, cx, cy, r - 0.35, rot_y, tilt_x, land_col);

                // Architectural contour ring
                let rim_col = lerp_color(rgb8(174, 183, 198), cobalt, wake);
                frame.stroke(
                    &Path::circle(Point::new(cx, cy), r),
                    Stroke::default()
                        .with_width(1.25)
                        .with_color(with_alpha(rim_col, 0.74 + m * 0.20 + hv * 0.14)),
                );

                // Front half of uniform seamless cobalt comet orbit
                draw_comet_orbit_half(
                    frame,
                    cx,
                    cy,
                    r * 1.35,
                    -0.35,
                    0.38,
                    spin,
                    false,
                    track_col,
                    1.05,
                    cobalt,
                    comet_tail,
                    cobalt_deep,
                    orbit_star,
                );
            }
        };
        draw(&mut painter);
        painter.0
    }
}

/* ============================================================================
3. SPARKLINE, TRAFFIC DONUT & TUTORIAL SPOTLIGHT CANVASES
============================================================================ */

pub struct SparklineCanvas {
    pub samples: Vec<u64>,
    pub connected: bool,
    pub accent: Color,
    pub muted: Color,
}

impl SparklineCanvas {
    pub fn paint(&self, width: f32, height: f32, scale: f32) -> Painter {
        let bounds = Size::new(width, height);
        let mut painter = Frame(Painter::new().scale(scale, scale));
        let draw = |frame: &mut Frame| {
            let w = bounds.width;
            let h = bounds.height;
            let col = if self.connected {
                self.accent
            } else {
                self.muted
            };
            let path = Path::new(|b| {
                if !self.connected || self.samples.len() < 2 {
                    let y = h * 0.62;
                    b.move_to(Point::new(0.0, y));
                    b.line_to(Point::new(w, y));
                } else {
                    let max_v = self.samples.iter().copied().max().unwrap_or(1).max(1024) as f32;
                    let n = self.samples.len();
                    for (i, &val) in self.samples.iter().enumerate() {
                        let x = (i as f32 / (n - 1) as f32) * w;
                        let norm = (val as f32 / max_v).clamp(0.0, 1.0);
                        let y = h - 1.8 - norm * (h - 3.6);
                        if i == 0 {
                            b.move_to(Point::new(x, y));
                        } else {
                            b.line_to(Point::new(x, y));
                        }
                    }
                }
            });
            frame.stroke(
                &path,
                Stroke {
                    width: 1.45,
                    line_cap: LineCap::Round,
                    line_join: LineJoin::Round,
                    ..Stroke::default()
                }
                .with_color(col),
            );
        };
        draw(&mut painter);
        painter.0
    }
}

pub struct DonutCanvas {
    pub down_total: u64,
    pub up_total: u64,
    pub connected: bool,
    pub accent: Color,
    pub track: Color,
}

impl DonutCanvas {
    pub fn paint(&self, width: f32, height: f32, scale: f32) -> Painter {
        let bounds = Size::new(width, height);
        let mut painter = Frame(Painter::new().scale(scale, scale));
        let draw = |frame: &mut Frame| {
            let cx = bounds.width * 0.5;
            let cy = bounds.height * 0.5;
            let r = (bounds.width.min(bounds.height) * 0.5 - 1.5).max(3.0);

            frame.stroke(
                &Path::circle(Point::new(cx, cy), r),
                Stroke::default().with_width(2.0).with_color(self.track),
            );

            if self.connected {
                let total = self.down_total.saturating_add(self.up_total);
                let frac = if total == 0 {
                    0.38
                } else {
                    (self.down_total as f32 / total as f32).clamp(0.15, 0.92)
                };
                let arc = Path::new(|b| {
                    const STEPS: usize = 24;
                    for i in 0..=STEPS {
                        let a = -PI * 0.5 + (i as f32 / STEPS as f32) * TAU * frac;
                        let pt = Point::new(cx + a.cos() * r, cy + a.sin() * r);
                        if i == 0 {
                            b.move_to(pt);
                        } else {
                            b.line_to(pt);
                        }
                    }
                });
                frame.stroke(
                    &arc,
                    Stroke {
                        width: 2.1,
                        line_cap: LineCap::Round,
                        ..Stroke::default()
                    }
                    .with_color(self.accent),
                );
            }
        };
        draw(&mut painter);
        painter.0
    }
}

/// Spotlight cutout overlay for the 2-step onboarding tutorial:
/// darkens surrounding chrome while keeping the highlighted target crisp and glowing.
/// The tutorial mask has its own retained canvas, separate from the moving Earth.
pub struct TutorialSpotlightCanvas {
    pub cutout: Rect,
    pub is_dark: bool,
    pub accent: Color,
    pub is_circle: bool,
}

impl TutorialSpotlightCanvas {
    pub fn paint(&self, width: f32, height: f32, scale: f32) -> Painter {
        let bounds = Size::new(width, height);
        let mut painter = Frame(Painter::new().scale(scale, scale));
        let draw = |frame: &mut Frame| {
            let w = bounds.width;
            let h = bounds.height;
            let c = self.cutout;
            let scrim = if self.is_dark {
                rgba8(4, 6, 10, 0.72)
            } else {
                rgba8(15, 23, 42, 0.46)
            };

            if self.is_circle {
                let cx = c.x + c.width * 0.5;
                let cy = c.y + c.height * 0.5;
                let r = c.width.min(c.height) * 0.5 - 2.0;

                // True seamless circular hole using EvenOdd fill rule (zero square corners!)
                let mask = Path::new(|b| {
                    b.rectangle(Point::new(0., 0.), Size::new(w, h));
                    b.circle(Point::new(cx, cy), r);
                });
                frame.fill(
                    &mask,
                    PaintFill {
                        style: scrim.into(),
                        rule: FillRule::EvenOdd,
                    },
                );

                frame.stroke(
                    &Path::circle(Point::new(cx, cy), r + 3.0),
                    Stroke::default()
                        .with_width(4.0)
                        .with_color(with_alpha(self.accent, 0.26)),
                );
                frame.stroke(
                    &Path::circle(Point::new(cx, cy), r),
                    Stroke::default().with_width(2.0).with_color(self.accent),
                );
            } else {
                // Crisp rectangular hole using EvenOdd fill rule
                let mask = Path::new(|b| {
                    b.rectangle(Point::new(0., 0.), Size::new(w, h));
                    b.rectangle(Point::new(c.x, c.y), Size::new(c.width, c.height));
                });
                frame.fill(
                    &mask,
                    PaintFill {
                        style: scrim.into(),
                        rule: FillRule::EvenOdd,
                    },
                );

                frame.stroke(
                    &Path::rectangle(
                        Point::new(c.x - 1.5, c.y - 1.5),
                        Size::new(c.width + 3.0, c.height + 3.0),
                    ),
                    Stroke::default()
                        .with_width(4.0)
                        .with_color(with_alpha(self.accent, 0.24)),
                );
                frame.stroke(
                    &Path::rectangle(
                        Point::new(c.x + 1.0, c.y + 1.0),
                        Size::new(c.width - 2.0, c.height - 2.0),
                    ),
                    Stroke::default().with_width(2.0).with_color(self.accent),
                );
            }
        };
        draw(&mut painter);
        painter.0
    }
}

/* ============================================================================
3D GEOMETRY & ASTROLABE HELPERS
============================================================================ */

fn with_alpha(c: Color, a: f32) -> Color {
    Color {
        a: a.clamp(0.0, 1.0),
        ..c
    }
}

fn orbit_pt(
    cx: f32,
    cy: f32,
    rad: f32,
    a: f32,
    cos_a: f32,
    sin_a: f32,
    sin_b: f32,
) -> (Point, bool) {
    let px = a.cos() * rad;
    let pz = a.sin() * rad;
    let y1 = -pz * sin_b;
    let pt = Point::new(
        cx + (px * cos_a - y1 * sin_a),
        cy + (px * sin_a + y1 * cos_a),
    );
    let on_back = a.rem_euclid(TAU) > PI;
    (pt, on_back)
}

#[allow(clippy::too_many_arguments)]
fn draw_comet_orbit_half(
    frame: &mut Frame,
    cx: f32,
    cy: f32,
    rad: f32,
    tilt_a: f32,
    tilt_b: f32,
    spin_angle: f32,
    is_back: bool,
    track_col: Color,
    track_lw: f32,
    comet_col: Color,
    comet_alpha: f32,
    star_col: Color,
    star_sz: f32,
) {
    const STEPS: usize = 42;
    let (start_a, end_a) = if is_back { (PI, TAU) } else { (0.0, PI) };
    let (cos_a, sin_a, sin_b) = (tilt_a.cos(), tilt_a.sin(), tilt_b.sin());

    let track = Path::new(|b| {
        for i in 0..=STEPS {
            let a = start_a + (i as f32 / STEPS as f32) * (end_a - start_a);
            let (pt, _) = orbit_pt(cx, cy, rad, a, cos_a, sin_a, sin_b);
            if i == 0 {
                b.move_to(pt);
            } else {
                b.line_to(pt);
            }
        }
    });
    frame.stroke(
        &track,
        Stroke {
            width: track_lw,
            line_cap: LineCap::Round,
            ..Stroke::default()
        }
        .with_color(track_col),
    );

    if comet_alpha > 0.02 && star_sz > 0.0 {
        const SEGS: usize = 10;
        const TAIL_LEN: f32 = 1.25;
        for i in 0..SEGS {
            let t0 = i as f32 / SEGS as f32;
            let t1 = (i + 1) as f32 / SEGS as f32;
            let a0 = spin_angle - TAIL_LEN * (1.0 - t0);
            let a1 = spin_angle - TAIL_LEN * (1.0 - t1);
            let (p0, b0) = orbit_pt(cx, cy, rad, a0, cos_a, sin_a, sin_b);
            let (p1, b1) = orbit_pt(cx, cy, rad, a1, cos_a, sin_a, sin_b);
            if b0 != is_back && b1 != is_back {
                continue;
            }
            if b1 != is_back {
                continue;
            }
            let seg = Path::line(p0, p1);
            let lw = (track_lw * 0.65 + t1 * star_sz * 0.72).max(0.6);
            frame.stroke(
                &seg,
                Stroke {
                    width: lw,
                    line_cap: LineCap::Round,
                    ..Stroke::default()
                }
                .with_color(with_alpha(comet_col, comet_alpha * t1 * t1 * 0.90)),
            );
        }
    }

    if star_sz > 0.0 {
        let (head, head_back) = orbit_pt(cx, cy, rad, spin_angle, cos_a, sin_a, sin_b);
        if head_back == is_back {
            if comet_alpha > 0.02 {
                frame.fill(
                    &Path::circle(head, star_sz * 1.85),
                    with_alpha(comet_col, comet_alpha * 0.22),
                );
            }
            let s_col = if comet_alpha > 0.02 {
                star_col
            } else {
                with_alpha(track_col, 0.95)
            };
            draw_sparkle_star(frame, head, star_sz, s_col);
        }
    }
}

fn draw_sparkle_star(frame: &mut Frame, center: Point, sz: f32, color: Color) {
    let outer = sz * 1.48;
    let inner = sz * 0.44;
    let star = Path::new(|b| {
        for i in 0..8 {
            let rad = if i % 2 == 0 { outer } else { inner };
            let ang = i as f32 * PI / 4.0;
            let pt = Point::new(center.x + ang.cos() * rad, center.y + ang.sin() * rad);
            if i == 0 {
                b.move_to(pt);
            } else {
                b.line_to(pt);
            }
        }
        b.close();
    });
    frame.fill(&star, color);
    frame.fill(&Path::circle(center, sz * 0.45), white());
}

#[allow(clippy::too_many_arguments)]
fn draw_bezel_ticks(
    frame: &mut Frame,
    cx: f32,
    cy: f32,
    r_inner: f32,
    count: usize,
    angle_offset: f32,
    col_major: Color,
    col_minor: Color,
    major_every: usize,
) {
    // Batched into 2 Paths (major + minor) instead of 36 individual strokes!
    let major_path = Path::new(|b| {
        for i in (0..count).step_by(major_every.max(1)) {
            let a = angle_offset + (i as f32 / count as f32) * TAU;
            let (ca, sa) = (a.cos(), a.sin());
            b.move_to(Point::new(cx + ca * r_inner, cy + sa * r_inner));
            b.line_to(Point::new(
                cx + ca * (r_inner + 3.6),
                cy + sa * (r_inner + 3.6),
            ));
        }
    });
    let minor_path = Path::new(|b| {
        for i in 0..count {
            if i % major_every.max(1) == 0 {
                continue;
            }
            let a = angle_offset + (i as f32 / count as f32) * TAU;
            let (ca, sa) = (a.cos(), a.sin());
            b.move_to(Point::new(cx + ca * r_inner, cy + sa * r_inner));
            b.line_to(Point::new(
                cx + ca * (r_inner + 1.9),
                cy + sa * (r_inner + 1.9),
            ));
        }
    });
    frame.stroke(
        &minor_path,
        Stroke {
            width: 0.75,
            line_cap: LineCap::Round,
            ..Stroke::default()
        }
        .with_color(col_minor),
    );
    frame.stroke(
        &major_path,
        Stroke {
            width: 1.15,
            line_cap: LineCap::Round,
            ..Stroke::default()
        }
        .with_color(col_major),
    );
}

fn draw_breathing_ripple(
    frame: &mut Frame,
    cx: f32,
    cy: f32,
    r: f32,
    t_sec: f32,
    period: f32,
    col: Color,
    max_alpha: f32,
) {
    let phase = (t_sec % period) / period;
    let ease = 1.0 - (1.0 - phase).powf(2.2);
    let rad = r * (1.03 + ease * 0.44);
    let alpha = (phase * PI).sin() * (1.0 - phase) * max_alpha;
    if alpha > 0.01 {
        frame.stroke(
            &Path::circle(Point::new(cx, cy), rad),
            Stroke::default()
                .with_width(1.0)
                .with_color(with_alpha(col, alpha)),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_segmented_arcs(
    frame: &mut Frame,
    cx: f32,
    cy: f32,
    rad: f32,
    count: usize,
    sweep: f32,
    rot: f32,
    col: Color,
    lw: f32,
) {
    // Batched into 1 Path instead of 4 separate strokes!
    let arcs = Path::new(|b| {
        const STEPS: usize = 10;
        for i in 0..count {
            let a0 = rot + (i as f32 / count as f32) * TAU;
            for s in 0..=STEPS {
                let a = a0 + sweep * (s as f32 / STEPS as f32);
                let pt = Point::new(cx + a.cos() * rad, cy + a.sin() * rad);
                if s == 0 {
                    b.move_to(pt);
                } else {
                    b.line_to(pt);
                }
            }
        }
    });
    frame.stroke(
        &arcs,
        Stroke {
            width: lw,
            line_cap: LineCap::Round,
            ..Stroke::default()
        }
        .with_color(col),
    );
}

fn draw_wireframe_3d(
    frame: &mut Frame,
    cx: f32,
    cy: f32,
    r: f32,
    rot_y: f32,
    tilt_x: f32,
    col: Color,
) {
    let (cos_t, sin_t) = (tilt_x.cos(), tilt_x.sin());
    let stroke = Stroke::default().with_width(0.65).with_color(col);

    // Batched into 1 single Path (6 meridians + 3 parallels)!
    let grid = Path::new(|b| {
        for k in 0..6 {
            let lon = (k as f32 / 6.0) * TAU;
            let (s_lon, c_lon) = (lon + rot_y).sin_cos();
            let mut pen = false;
            for i in 0..=20 {
                let lat = -PI * 0.48 + (i as f32 / 20.0) * PI * 0.96;
                let (sl, cl) = lat.sin_cos();
                let x0 = cl * s_lon;
                let y0 = -sl;
                let z0 = cl * c_lon;
                let y1 = y0 * cos_t - z0 * sin_t;
                let z1 = y0 * sin_t + z0 * cos_t;
                if z1 >= 0.0 {
                    let pt = Point::new(cx + x0 * r, cy + y1 * r);
                    if !pen {
                        b.move_to(pt);
                        pen = true;
                    } else {
                        b.line_to(pt);
                    }
                } else {
                    pen = false;
                }
            }
        }

        for lat in [-0.6_f32, 0.0, 0.6] {
            let (sl, cl) = lat.sin_cos();
            let mut pen = false;
            for i in 0..=30 {
                let lon = (i as f32 / 30.0) * TAU;
                let (s_lon, c_lon) = (lon + rot_y).sin_cos();
                let x0 = cl * s_lon;
                let y0 = -sl;
                let z0 = cl * c_lon;
                let y1 = y0 * cos_t - z0 * sin_t;
                let z1 = y0 * sin_t + z0 * cos_t;
                if z1 >= 0.0 {
                    let pt = Point::new(cx + x0 * r, cy + y1 * r);
                    if !pen {
                        b.move_to(pt);
                        pen = true;
                    } else {
                        b.line_to(pt);
                    }
                } else {
                    pen = false;
                }
            }
        }
    });
    frame.stroke(&grid, stroke);
}

fn draw_solid_continents_3d(
    frame: &mut Frame,
    cx: f32,
    cy: f32,
    r: f32,
    rot_y: f32,
    tilt_x: f32,
    color: Color,
) {
    let (cos_t, sin_t) = (tilt_x.cos(), tilt_x.sin());
    let (sin_rot, cos_rot) = rot_y.sin_cos();
    // Reuse 2 small scratch buffers and batch ALL visible continents into 1 single Path fill!
    let mut proj = Vec::with_capacity(96);
    let mut clipped = Vec::with_capacity(112);

    let all_land = Path::new(|b| {
        for poly in CONTINENTS_SUBDIV.iter() {
            proj.clear();
            let mut any_front = false;
            for pt in poly {
                let x0 = pt.x * cos_rot + pt.z * sin_rot;
                let y0 = pt.y;
                let z0 = pt.z * cos_rot - pt.x * sin_rot;
                let y1 = y0 * cos_t - z0 * sin_t;
                let z1 = y0 * sin_t + z0 * cos_t;
                if z1 > 0.04 {
                    any_front = true;
                }
                if z1 >= 0.0 {
                    proj.push((cx + x0 * r, cy + y1 * r));
                } else {
                    let len = x0.hypot(y1).max(1e-5);
                    proj.push((cx + (x0 / len) * (r * 1.03), cy + (y1 / len) * (r * 1.03)));
                }
            }
            if !any_front {
                continue;
            }
            clip_polygon_to_circle_into(&proj, cx, cy, r, &mut clipped);
            if clipped.len() < 3 {
                continue;
            }
            let n = clipped.len();
            let mx0 = (clipped[n - 1].0 + clipped[0].0) * 0.5;
            let my0 = (clipped[n - 1].1 + clipped[0].1) * 0.5;
            b.move_to(Point::new(mx0, my0));
            for i in 0..n {
                let cur = clipped[i];
                let nxt = clipped[(i + 1) % n];
                let mx = (cur.0 + nxt.0) * 0.5;
                let my = (cur.1 + nxt.1) * 0.5;
                b.quadratic_curve_to(Point::new(cur.0, cur.1), Point::new(mx, my));
            }
            b.close();
        }
    });
    frame.fill(&all_land, color);
}

fn clip_polygon_to_circle_into(
    pts: &[(f32, f32)],
    cx: f32,
    cy: f32,
    r: f32,
    out: &mut Vec<(f32, f32)>,
) {
    out.clear();
    let r2 = r * r;
    let n = pts.len();
    for i in 0..n {
        let a = pts[i];
        let b = pts[(i + 1) % n];
        let da2 = (a.0 - cx).powi(2) + (a.1 - cy).powi(2);
        let db2 = (b.0 - cx).powi(2) + (b.1 - cy).powi(2);
        let a_in = da2 <= r2;
        let b_in = db2 <= r2;

        if a_in {
            out.push(a);
        } else {
            let d = da2.sqrt().max(1e-5);
            out.push((cx + (a.0 - cx) / d * r, cy + (a.1 - cy) / d * r));
        }

        if a_in != b_in {
            if let Some(hit) = segment_circle_hit(a, b, cx, cy, r) {
                out.push(hit);
            }
        }
    }
}

fn segment_circle_hit(
    a: (f32, f32),
    b: (f32, f32),
    cx: f32,
    cy: f32,
    r: f32,
) -> Option<(f32, f32)> {
    let dx = b.0 - a.0;
    let dy = b.1 - a.1;
    let fx = a.0 - cx;
    let fy = a.1 - cy;
    let qa = dx * dx + dy * dy;
    if qa < 1e-6 {
        return None;
    }
    let qb = 2.0 * (fx * dx + fy * dy);
    let qc = fx * fx + fy * fy - r * r;
    let disc = qb * qb - 4.0 * qa * qc;
    if disc < 0.0 {
        return None;
    }
    let sd = disc.sqrt();
    let t1 = (-qb - sd) / (2.0 * qa);
    let t2 = (-qb + sd) / (2.0 * qa);
    let t = if (0.0..=1.0).contains(&t1) {
        t1
    } else if (0.0..=1.0).contains(&t2) {
        t2
    } else {
        return None;
    };
    Some((a.0 + dx * t, a.1 + dy * t))
}

/// Crisp Tokline-style presence/status dot with a soft concentric translucent halo ring.
pub struct GlowingDotCanvas {
    pub color: Color,
    pub glow: bool,
}

impl GlowingDotCanvas {
    pub fn paint(&self, width: f32, height: f32, scale: f32) -> Painter {
        let bounds = Size::new(width, height);
        let mut painter = Frame(Painter::new().scale(scale, scale));
        let frame = &mut painter;
        let cx = bounds.width * 0.5;
        let cy = bounds.height * 0.5;
        if self.glow {
            let halo = Color {
                a: 0.22,
                ..self.color
            };
            frame.fill(&Path::circle(Point::new(cx, cy), 5.2), halo);
        }
        frame.fill(&Path::circle(Point::new(cx, cy), 3.3), self.color);
        painter.0
    }
}

/// Tokline `MiniStyle::Meter`-inspired translucent area sparkline rendered behind stacked speed figures.
pub struct MiniWaveCanvas {
    pub samples: Vec<u64>,
    pub color: Color,
    pub active: bool,
}

impl MiniWaveCanvas {
    pub fn paint(&self, width: f32, height: f32, scale: f32) -> Painter {
        let bounds = Size::new(width, height);
        let mut painter = Frame(Painter::new().scale(scale, scale));
        let draw = |frame: &mut Frame| {
            let w = bounds.width;
            let h = bounds.height;
            if w < 4.0 || h < 4.0 || !self.active || self.samples.len() < 2 {
                return;
            }
            let max_v = self.samples.iter().copied().max().unwrap_or(0);
            if max_v == 0 {
                return;
            }
            let pad_x = 2.0_f32;
            let pad_b = 1.0_f32;
            let inner_w = (w - pad_x * 2.0).max(2.0);
            let inner_h = (h - pad_b - 2.0).max(2.0);
            let top = (max_v as f32) * 1.25;
            let last = (self.samples.len() - 1) as f32;
            let pts: Vec<Point> = self
                .samples
                .iter()
                .enumerate()
                .map(|(i, &v)| {
                    let x = pad_x + (i as f32 / last) * inner_w;
                    let y = (h - pad_b) - ((v as f32 / top).clamp(0.0, 0.90)) * inner_h;
                    Point::new(x, y)
                })
                .collect();

            let area = Path::new(|b| {
                b.move_to(Point::new(pad_x, h - pad_b));
                for p in &pts {
                    b.line_to(*p);
                }
                b.line_to(Point::new(pad_x + inner_w, h - pad_b));
                b.close();
            });
            frame.fill(
                &area,
                Color {
                    a: 0.14,
                    ..self.color
                },
            );

            let line = Path::new(|b| {
                b.move_to(pts[0]);
                for p in &pts[1..] {
                    b.line_to(*p);
                }
            });
            frame.stroke(
                &line,
                Stroke::default()
                    .with_width(1.15)
                    .with_line_cap(LineCap::Round)
                    .with_line_join(LineJoin::Round)
                    .with_color(Color {
                        a: 0.56,
                        ..self.color
                    }),
            );
        };
        draw(&mut painter);
        painter.0
    }
}

/* ============================================================================
9. BACKGROUND-FREE THEME-ADAPTIVE ORBSI SOLAR-ECLIPSE LOGO (0% idle cost!)
============================================================================ */

/// Renders the Orbsi total-solar-eclipse ("日冕") mark directly without any opaque dark
/// square tile, adapting its corona palette so every detail (crescent corona + occulted disc +
/// 2-o'clock diamond-ring star flare) stays razor-sharp on BOTH pure-white Light and Obsidian Dark.
pub struct TLogoCanvas {
    pub is_dark: bool,
    pub connected: bool,
}

impl TLogoCanvas {
    pub fn paint(&self, width: f32, height: f32, scale: f32) -> Painter {
        let bounds = Size::new(width, height);
        let mut painter = Frame(Painter::new().scale(scale, scale));
        let draw = |frame: &mut Frame| {
            let s = bounds.width.min(bounds.height);
            let cx = bounds.width * 0.5;
            let cy = bounds.height * 0.5;
            let r = s * 0.42;

            // Soft outer aura when connected
            if self.connected {
                let glow = if self.is_dark {
                    rgb8(56, 189, 248)
                } else {
                    rgb8(37, 99, 235)
                };
                frame.fill(&Path::circle(Point::new(cx, cy), r * 1.18), with_alpha(glow, 0.16));
            }

            // Deep navy-to-indigo circular badge matching the T icon
            let bg_grad = Linear::new(
                Point::new(cx - r, cy - r),
                Point::new(cx + r, cy + r),
            )
            .add_stop(0.0, rgb8(15, 23, 42))
            .add_stop(0.55, rgb8(30, 58, 138))
            .add_stop(1.0, rgb8(37, 99, 235));
            frame.fill(&Path::circle(Point::new(cx, cy), r), bg_grad);

            let rim_col = if self.connected {
                rgb8(96, 165, 250)
            } else if self.is_dark {
                rgba(0.58, 0.72, 0.96, 0.45)
            } else {
                rgba(0.15, 0.39, 0.92, 0.38)
            };
            frame.stroke(
                &Path::circle(Point::new(cx, cy), r * 0.96),
                Stroke::default()
                    .with_width((s * 0.04).max(1.0))
                    .with_color(rim_col),
            );

            // Crisp geometric white "T" monogram (top bar + vertical stem)
            let bar_w = s * 0.46;
            let bar_h = s * 0.105;
            let stem_w = s * 0.125;
            let stem_h = s * 0.37;
            let top_y = cy - s * 0.215;

            let top_bar = Path::new(|b| {
                let x0 = cx - bar_w * 0.5;
                let x1 = cx + bar_w * 0.5;
                let y0 = top_y;
                let y1 = top_y + bar_h;
                b.move_to(Point::new(x0, y0));
                b.line_to(Point::new(x1, y0));
                b.line_to(Point::new(x1, y1));
                b.line_to(Point::new(x0, y1));
                b.close();
            });
            frame.fill(&top_bar, white());

            let stem = Path::new(|b| {
                let x0 = cx - stem_w * 0.5;
                let x1 = cx + stem_w * 0.5;
                let y0 = top_y + bar_h * 0.85;
                let y1 = y0 + stem_h;
                b.move_to(Point::new(x0, y0));
                b.line_to(Point::new(x1, y0));
                b.line_to(Point::new(x1, y1));
                b.line_to(Point::new(x0, y1));
                b.close();
            });
            frame.fill(&stem, white());
        };
        draw(&mut painter);
        painter.0
    }
}

/* ============================================================================
10. SMOOTH SLIDING MODE SEGMENT TRACK (`规则 | 全局 | 直连`, ~160ms ease)
============================================================================ */

pub struct ModeSliderCanvas {
    pub palette: TPalette,
    /// Continuous pill index in `0.0..=2.0` (0=Rule, 1=Global, 2=Direct).
    pub pill_pos: f32,
}

impl ModeSliderCanvas {
    pub fn paint(&self, width: f32, height: f32, scale: f32) -> Painter {
        let bounds = Size::new(width, height);
        let mut painter = Frame(Painter::new().scale(scale, scale));
        let draw = |frame: &mut Frame| {
            let pal = self.palette;
            let w = bounds.width;
            let h = bounds.height;
            // Track background
            let track = Path::rounded_rectangle(Point::new(0., 0.), Size::new(w, h), 6.0);
            frame.fill(&track, pal.seg_track);
            if pal.is_dark {
                frame.stroke(
                    &Path::rounded_rectangle(
                        Point::new(0.5, 0.5),
                        Size::new((w - 1.0).max(0.0), (h - 1.0).max(0.0)),
                        6.0,
                    ),
                    Stroke::default().with_width(1.0).with_color(pal.border),
                );
            }

            // Sliding active pill (3 slots x 42px width + 2px spacing inside 2px track padding)
            let pad = 2.0_f32;
            let slot_w = 42.0_f32;
            let gap = 2.0_f32;
            let pos = self.pill_pos.clamp(0.0, 2.0);
            let pill_x = pad + pos * (slot_w + gap);
            let pill_h = (h - pad * 2.0).max(0.0);
            let pill =
                Path::rounded_rectangle(Point::new(pill_x, pad), Size::new(slot_w, pill_h), 4.5);
            frame.fill(&pill, pal.seg_active_bg);
        };
        draw(&mut painter);
        painter.0
    }
}

/* ============================================================================
11. LIQUID-SMOOTH ANIMATED SETTINGS TOGGLE SWITCH (~150ms glide)
============================================================================ */

pub struct ToggleSwitchCanvas {
    pub progress: f32,
    pub off_bg: Color,
    pub on_bg: Color,
    pub is_dark: bool,
}

impl ToggleSwitchCanvas {
    pub fn paint(&self, width: f32, height: f32, scale: f32) -> Painter {
        let bounds = Size::new(width, height);
        let mut painter = Frame(Painter::new().scale(scale, scale));
        let frame = &mut painter;
        let w = bounds.width;
        let h = bounds.height;
        let t = ease_in_out_cubic(self.progress);

        // Track with smooth color crossfade
        let track_col = lerp_color(self.off_bg, self.on_bg, t);
        let track = Path::rounded_rectangle(Point::new(0., 0.), Size::new(w, h), h * 0.5);
        frame.fill(&track, track_col);

        // Subtle mid-flight pill stretch (Apple/Linear tactile spring feel, 0 stretch at rest)
        let pad = 3.0_f32;
        let base_d = (h - pad * 2.0).max(8.0);
        let stretch = (self.progress.clamp(0.0, 1.0) * PI).sin() * 2.4;
        let thumb_w = base_d + stretch;
        let travel = (w - pad * 2.0 - thumb_w).max(0.0);
        let thumb_x = pad + travel * t;

        // Crisp subtle outline around white thumb on light off-track for tactile depth
        if !self.is_dark {
            frame.fill(
                &Path::rounded_rectangle(
                    Point::new(thumb_x, pad + 0.6),
                    Size::new(thumb_w, base_d),
                    base_d * 0.5,
                ),
                rgba(0.06, 0.09, 0.16, 0.12),
            );
        }

        let thumb = Path::rounded_rectangle(
            Point::new(thumb_x, pad),
            Size::new(thumb_w, base_d),
            base_d * 0.5,
        );
        frame.fill(&thumb, white());

        painter.0
    }
}
