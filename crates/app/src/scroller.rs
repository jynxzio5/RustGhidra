//! Scrolling measured in rows instead of pixels.
//!
//! Pixel offsets are 32-bit floats, which cannot place rows exactly once a list is around a
//! million rows long. Large programs have far more, so the position here is a 64-bit row number.

use std::ops::Range;

#[derive(Clone, Debug, Default)]
pub struct Scroller {
    /// The row at the top edge, with a fraction for a partly hidden row.
    top: f64,
    total: usize,
    /// How many rows fit, with a fraction. Zero until the first layout.
    visible: f64,
    /// A row to show as soon as the height is known.
    waiting: Option<usize>,
}

impl Scroller {
    pub fn total(&self) -> usize {
        self.total
    }

    pub fn set_total(&mut self, total: usize) {
        self.total = total;
        self.clamp();
    }

    /// Records how many rows fit. Returns whether that changed.
    pub fn set_visible(&mut self, visible: f64) -> bool {
        let changed = (self.visible - visible).abs() > 0.01;
        self.visible = visible.max(0.0);
        self.clamp();
        if self.visible >= 1.0
            && let Some(row) = self.waiting.take()
        {
            self.reveal(row);
        }
        changed
    }

    fn last_top(&self) -> f64 {
        (self.total as f64 - self.visible).max(0.0)
    }

    fn clamp(&mut self) {
        self.top = self.top.clamp(0.0, self.last_top());
    }

    pub fn scroll_by(&mut self, rows: f64) {
        self.top += rows;
        self.clamp();
    }

    pub fn page(&self) -> usize {
        (self.visible as usize).saturating_sub(1).max(1)
    }

    /// The rows to draw, including ones that are partly hidden.
    pub fn rows(&self) -> Range<usize> {
        let first = self.top as usize;
        let last = (self.top + self.visible).ceil() as usize;
        first.min(self.total)..last.min(self.total)
    }

    /// How much of the first drawn row is above the top edge, from 0 to 1.
    pub fn hidden_fraction(&self) -> f32 {
        self.top.fract() as f32
    }

    /// Moves just far enough to show a row, or puts it a third of the way down if it was far away.
    pub fn reveal(&mut self, row: usize) {
        if self.visible < 1.0 {
            self.waiting = Some(row);
            return;
        }
        let row = row as f64;
        if row >= self.top && row + 1.0 <= self.top + self.visible {
            return;
        }
        let near = row >= self.top - 2.0 && row <= self.top + self.visible + 1.0;
        self.top = match near {
            true if row < self.top => row,
            true => row + 1.0 - self.visible,
            false => row - self.visible / 3.0,
        };
        self.clamp();
    }

    /// Where the scrollbar thumb starts and how long it is, as fractions of the track.
    /// `None` when everything fits.
    pub fn thumb(&self, shortest: f32) -> Option<(f32, f32)> {
        if self.last_top() <= 0.0 || self.visible <= 0.0 {
            return None;
        }
        let length = ((self.visible / self.total as f64) as f32)
            .max(shortest)
            .min(1.0);
        let start = (self.top / self.last_top()) as f32 * (1.0 - length);
        Some((start, length))
    }

    /// Puts the thumb's start at a fraction of the track.
    pub fn drag_thumb_to(&mut self, start: f32, shortest: f32) {
        if let Some((_, length)) = self.thumb(shortest)
            && length < 1.0
        {
            self.top = f64::from(start / (1.0 - length)).clamp(0.0, 1.0) * self.last_top();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scroller(total: usize, visible: f64) -> Scroller {
        let mut s = Scroller::default();
        s.set_total(total);
        s.set_visible(visible);
        s
    }

    #[test]
    fn stays_inside_the_list() {
        let mut s = scroller(100, 10.0);
        s.scroll_by(-5.0);
        assert_eq!(s.rows(), 0..10);
        s.scroll_by(1e9);
        assert_eq!(s.rows(), 90..100);
        s.set_total(5);
        assert_eq!(s.rows(), 0..5);
        assert!(s.thumb(0.1).is_none());
    }

    #[test]
    fn single_rows_stay_exact_in_huge_lists() {
        let mut s = scroller(2_000_000_000, 40.0);
        s.reveal(1_999_999_000);
        let before = s.rows().start;
        s.scroll_by(1.0);
        assert_eq!(s.rows().start, before + 1);
    }

    #[test]
    fn reveal_moves_only_when_needed() {
        let mut s = scroller(1000, 30.0);
        s.reveal(29);
        assert_eq!(s.rows().start, 0);
        s.reveal(30);
        assert_eq!(s.rows(), 1..31);
        s.reveal(500);
        assert_eq!(s.rows().start, 490);
    }

    #[test]
    fn reveal_before_the_first_layout_still_shows_the_row() {
        let mut s = Scroller::default();
        s.set_total(1000);
        s.reveal(500);
        s.reveal(500);
        s.set_visible(30.0);
        assert!(s.rows().contains(&500));
        assert_eq!(s.rows().start, 490);
    }

    #[test]
    fn dragging_the_thumb_reaches_both_ends() {
        let mut s = scroller(1_000_000, 50.0);
        let (_, length) = s.thumb(0.05).unwrap();
        s.drag_thumb_to(1.0 - length, 0.05);
        assert_eq!(s.rows().end, 1_000_000);
        s.drag_thumb_to(-0.5, 0.05);
        assert_eq!(s.rows().start, 0);
    }
}
