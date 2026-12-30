//! The arrows next to a listing that show where jumps go.

use gpui::{Bounds, Hsla, IntoElement, Pixels, Styled, canvas, fill, point, px, size};

use super::ROW_HEIGHT;

const LANES: usize = 5;
const LANE: f32 = 8.;
/// How wide all of it is.
pub const WIDTH: Pixels = px(LANES as f32 * LANE + 10.);

/// A row on screen: its address, and where it jumps to if it does.
#[derive(Clone, Copy, Debug)]
pub struct Row {
    pub address: u64,
    pub jumps_to: Option<u64>,
    pub always: bool,
}

/// What one arrow draws in one row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece {
    lane: usize,
    /// Whether the line goes on to the row above, and to the one below.
    up: bool,
    down: bool,
    /// Whether it leaves or arrives in this row.
    joins: bool,
    arrives: bool,
    always: bool,
}

/// Says for every row which pieces of arrows are next to it. Short arrows are closest to the text.
pub fn pieces(rows: &[Row]) -> Vec<Vec<Piece>> {
    let mut arrows: Vec<(usize, isize, bool)> = rows
        .iter()
        .enumerate()
        .filter_map(|(from, row)| {
            let target = row.jumps_to?;
            let to = match rows.iter().position(|row| row.address == target) {
                Some(to) => to as isize,
                None if target < row.address => -1,
                None => rows.len() as isize,
            };
            Some((from, to, row.always))
        })
        .collect();
    arrows.sort_by_key(|(from, to, _)| (*from as isize - to).unsigned_abs());
    let mut drawn = vec![Vec::<Piece>::new(); rows.len()];
    for (from, to, always) in arrows {
        let start = to.clamp(0, from as isize) as usize;
        let end = (to.min(rows.len() as isize - 1) as usize).max(from);
        let end = if to < 0 { from } else { end };
        let taken = |lane| {
            drawn[start..=end]
                .iter()
                .flatten()
                .any(|piece: &Piece| piece.lane == lane)
        };
        let Some(lane) = (0..LANES).find(|&lane| !taken(lane)) else {
            continue;
        };
        for (row, pieces) in drawn.iter_mut().enumerate().take(end + 1).skip(start) {
            let arrives = row as isize == to;
            pieces.push(Piece {
                lane,
                up: row > start || to < 0,
                down: row < end || to >= rows.len() as isize,
                joins: row == from || arrives,
                arrives,
                always,
            });
        }
    }
    drawn
}

pub fn draw(pieces: Vec<Piece>, color: Hsla, strong: Hsla) -> impl IntoElement {
    canvas(
        |_, _, _| {},
        move |bounds, (), window, _| {
            let middle = bounds.top() + ROW_HEIGHT / 2.;
            let right = bounds.right() - px(2.);
            for piece in pieces {
                let color = if piece.always { strong } else { color };
                let x = right - px(6. + LANE * (piece.lane as f32 + 0.5));
                let mut line = |from: Pixels, to: Pixels| {
                    // Jumps that are not always taken have dashed lines.
                    let (long, step) = if piece.always {
                        (to - from, to - from)
                    } else {
                        (px(3.), px(5.))
                    };
                    let mut y = from;
                    while y < to {
                        let area = Bounds::new(point(x, y), size(px(1.), long.min(to - y)));
                        window.paint_quad(fill(area, color));
                        y += step.max(px(1.));
                    }
                };
                if piece.up {
                    line(bounds.top(), middle);
                }
                if piece.down {
                    line(middle, bounds.bottom());
                }
                if piece.joins {
                    let area = Bounds::new(point(x, middle), size(right - x, px(1.)));
                    window.paint_quad(fill(area, color));
                }
                if piece.arrives {
                    for step in 0..4 {
                        let step = px(step as f32);
                        let area = Bounds::new(
                            point(right - step, middle - step),
                            size(px(1.), step * 2. + px(1.)),
                        );
                        window.paint_quad(fill(area, color));
                    }
                }
            }
        },
    )
    .w(WIDTH)
    .h(ROW_HEIGHT)
}

/// Whether an instruction goes somewhere else without coming back, and if so, whether it always
/// does. The names are those of the most common processors.
pub fn jump(mnemonic: &str) -> Option<bool> {
    let name = mnemonic.trim().to_lowercase();
    let first = name.split(['.', ' ']).next().unwrap_or_default();
    match first {
        "jmp" | "j" => Some(true),
        "b" => Some(!name.contains('.')),
        "cbz" | "cbnz" | "tbz" | "tbnz" | "loop" | "loope" | "loopne" => Some(false),
        _ if first.starts_with('j') && !first.starts_with("jal") => Some(false),
        "beq" | "bne" | "bcs" | "bcc" | "bmi" | "bpl" | "bvs" | "bvc" | "bhi" | "bls" | "bge"
        | "blt" | "bgt" | "ble" | "bltu" | "bgeu" | "beqz" | "bnez" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(address: u64, jumps_to: Option<u64>) -> Row {
        Row {
            address,
            jumps_to,
            always: false,
        }
    }

    #[test]
    fn arrows_go_from_the_jump_to_its_target() {
        let rows = [row(1, None), row(2, None), row(3, Some(1)), row(4, None)];
        let pieces = pieces(&rows);
        assert!(pieces[0][0].arrives && pieces[0][0].down && !pieces[0][0].up);
        assert!(pieces[1][0].up && pieces[1][0].down && !pieces[1][0].joins);
        assert!(pieces[2][0].joins && !pieces[2][0].arrives && !pieces[2][0].down);
        assert!(pieces[3].is_empty());
    }

    #[test]
    fn arrows_leave_the_screen() {
        let rows = [
            row(10, None),
            row(11, Some(1)),
            row(12, Some(99)),
            row(13, None),
        ];
        let pieces = pieces(&rows);
        assert!(pieces[0][0].up && pieces[1][0].joins && !pieces[1][0].down);
        assert!(pieces[3][0].down && pieces[2][0].joins && !pieces[2][0].up);
    }

    #[test]
    fn arrows_that_would_cross_have_their_own_lanes() {
        let rows = [row(1, Some(4)), row(2, Some(3)), row(3, None), row(4, None)];
        let pieces = pieces(&rows);
        assert_eq!(pieces[1].len(), 2);
        assert_ne!(pieces[1][0].lane, pieces[1][1].lane);
        // More than there is room for are left out.
        let many: Vec<_> = (0..20)
            .map(|i| row(i, Some(39 - i)))
            .chain((20..40).map(|i| row(i, None)))
            .collect();
        assert!(
            super::pieces(&many)
                .iter()
                .all(|pieces| pieces.len() <= LANES)
        );
    }

    #[test]
    fn knows_jumps_from_calls() {
        assert_eq!(jump("jmp "), Some(true));
        assert_eq!(jump("jnz"), Some(false));
        assert_eq!(jump("b.eq"), Some(false));
        assert_eq!(jump("b"), Some(true));
        for other in ["call", "bl", "jal", "mov", "bsf", "bt", ""] {
            assert_eq!(jump(other), None, "{other}");
        }
    }
}
