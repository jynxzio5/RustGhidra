//! Places the blocks of a function in layers, with control flowing down, and routes the arrows
//! between them around the blocks.
//!
//! Every arrow is a chain of vertical and horizontal pieces. Where it passes a layer it takes up
//! room there like a thin block, so arrows never run through blocks. Arrows to the same block join
//! into one lane, which keeps a function with hundreds of jumps to its exit readable, and small.

use std::collections::{HashMap, HashSet};

/// Room between neighbours in a layer.
const SIDE_GAP: f32 = 28.;
const TRACK_GAP: f32 = 9.;
/// Room above and below the horizontal pieces between two layers.
const LAYER_GAP: f32 = 18.;
const PORT_GAP: f32 = 14.;
const SWEEPS: usize = 10;
/// Slots times sweeps. Very large graphs get fewer sweeps instead of a long wait.
const MOST_WORK: usize = 4_000_000;

pub type Point = (f32, f32);

#[derive(Debug, Default, PartialEq)]
pub struct Layout {
    /// The top left corner of every block.
    pub blocks: Vec<Point>,
    pub arrows: Vec<Arrow>,
    pub size: (f32, f32),
}

#[derive(Debug, Default, PartialEq)]
pub struct Arrow {
    /// The corners, from the bottom of one block to the top of another.
    pub corners: Vec<Point>,
    /// Whether it ends in the lane of an earlier arrow, which leads on to the block.
    pub joins: bool,
}

/// A block, or the place where a lane passes a layer.
struct Slot {
    layer: usize,
    width: f32,
    above: Vec<usize>,
    below: Vec<usize>,
    /// The block a returning arrow leaves or enters in this same layer.
    beside: Option<usize>,
    /// The middle.
    x: f32,
}

/// Lays out blocks of the given sizes. The first one is the entry.
pub fn layout(sizes: &[(f32, f32)], edges: &[(usize, usize)]) -> Layout {
    if sizes.is_empty() {
        return Layout::default();
    }
    let (layers, order) = layers(sizes.len(), edges);
    let mut slots: Vec<Slot> = sizes
        .iter()
        .zip(&layers)
        .map(|(size, &layer)| Slot::new(layer, size.0))
        .collect();
    let mut lanes = HashMap::new();
    let chains: Vec<Vec<usize>> = edges
        .iter()
        .map(|&(from, to)| add_chain(&mut slots, &mut lanes, from, to))
        .collect();

    let mut rows = vec![Vec::new(); layers.iter().max().map_or(0, |last| last + 1)];
    for &block in &order {
        rows[slots[block].layer].push(block);
    }
    for slot in sizes.len()..slots.len() {
        rows[slots[slot].layer].push(slot);
    }
    let sweeps = (MOST_WORK / slots.len()).clamp(2, SWEEPS);
    reduce_crossings(&mut rows, &slots, sweeps);
    place_sideways(&rows, &mut slots, sweeps);
    route(sizes, edges, &rows, &slots, &chains)
}

impl Slot {
    fn new(layer: usize, width: f32) -> Self {
        Self {
            layer,
            width,
            above: vec![],
            below: vec![],
            beside: None,
            x: 0.,
        }
    }
}

/// The layer of every block, and the blocks in the order they are reached. Arrows go to a lower
/// layer unless they close a loop.
fn layers(count: usize, edges: &[(usize, usize)]) -> (Vec<usize>, Vec<usize>) {
    let mut next = vec![Vec::new(); count];
    for &(from, to) in edges {
        next[from].push(to);
    }
    let mut state = vec![0u8; count];
    let mut returning = HashSet::new();
    let mut finished = Vec::with_capacity(count);
    let mut order = Vec::with_capacity(count);
    for root in 0..count {
        if state[root] != 0 {
            continue;
        }
        // Depth first without recursion: functions can have very long chains of blocks.
        let mut stack = vec![(root, 0)];
        state[root] = 1;
        order.push(root);
        while let Some((block, position)) = stack.last_mut() {
            let from = *block;
            let Some(&to) = next[from].get(*position) else {
                state[from] = 2;
                finished.push(from);
                stack.pop();
                continue;
            };
            *position += 1;
            match state[to] {
                0 => {
                    state[to] = 1;
                    order.push(to);
                    stack.push((to, 0));
                }
                1 => {
                    returning.insert((from, to));
                }
                _ => {}
            }
        }
    }
    let mut layers = vec![0; count];
    for &from in finished.iter().rev() {
        for &to in &next[from] {
            if !returning.contains(&(from, to)) {
                layers[to] = layers[to].max(layers[from] + 1);
            }
        }
    }
    (layers, order)
}

/// Finds or reserves room for an arrow in the layers it passes. A returning arrow also passes the
/// layers of both its blocks, because it leaves at the bottom and enters at the top. `lanes` has the
/// slot for each target and layer.
fn add_chain(
    slots: &mut Vec<Slot>,
    lanes: &mut HashMap<(usize, usize), usize>,
    from: usize,
    to: usize,
) -> Vec<usize> {
    let (start, end) = (slots[from].layer, slots[to].layer);
    let down = start < end;
    let passed: Vec<usize> = if down {
        (start + 1..end).collect()
    } else {
        (end..=start).rev().collect()
    };
    let mut chain = Vec::with_capacity(passed.len());
    // Once an arrow is in a lane, the way from there to the target exists.
    let mut joined = false;
    let mut last = from;
    for layer in passed {
        let next_free = slots.len();
        let slot = *lanes.entry((to, layer)).or_insert(next_free);
        if slot == next_free {
            slots.push(Slot::new(layer, 0.));
        }
        if !joined {
            if down {
                link(slots, last, slot);
            } else if last != from {
                link(slots, slot, last);
            } else if slot == next_free {
                slots[slot].beside = Some(from);
            }
        }
        joined = slot != next_free;
        last = slot;
        chain.push(slot);
    }
    if !joined {
        if down {
            link(slots, last, to);
        } else {
            slots[last].beside = Some(to);
        }
    }
    chain
}

fn link(slots: &mut [Slot], above: usize, below: usize) {
    slots[above].below.push(below);
    slots[below].above.push(above);
}

/// Sorts every layer by where its neighbours are, going down and up a few times.
fn reduce_crossings(rows: &mut [Vec<usize>], slots: &[Slot], sweeps: usize) {
    let mut place = vec![0f32; slots.len()];
    let number = |row: &[usize], place: &mut Vec<f32>| {
        for (index, &slot) in row.iter().enumerate() {
            place[slot] = index as f32;
        }
    };
    rows.iter().for_each(|row| number(row, &mut place));
    for sweep in 0..sweeps {
        let down = sweep % 2 == 0;
        for step in 0..rows.len() {
            let index = if down { step } else { rows.len() - 1 - step };
            let row = &mut rows[index];
            let wanted: Vec<f32> = row
                .iter()
                .map(|&slot| {
                    let slot_ = &slots[slot];
                    let near = if down { &slot_.above } else { &slot_.below };
                    match (near.len(), slot_.beside) {
                        (0, Some(block)) => place[block] + 0.5,
                        (0, None) => place[slot],
                        (count, _) => near.iter().map(|&n| place[n]).sum::<f32>() / count as f32,
                    }
                })
                .collect();
            let mut sorted: Vec<usize> = (0..row.len()).collect();
            sorted.sort_by(|&a, &b| wanted[a].total_cmp(&wanted[b]));
            *row = sorted.into_iter().map(|i| row[i]).collect();
            number(row, &mut place);
        }
    }
}

/// Moves everything as close to its neighbours as the order and the widths allow.
fn place_sideways(rows: &[Vec<usize>], slots: &mut [Slot], sweeps: usize) {
    for row in rows {
        let mut x = 0.;
        for &slot in row {
            slots[slot].x = x + slots[slot].width / 2.;
            x += slots[slot].width + SIDE_GAP;
        }
    }
    for sweep in 0..sweeps {
        let down = sweep % 2 == 0;
        for step in 0..rows.len() {
            let row = &rows[if down { step } else { rows.len() - 1 - step }];
            let wanted: Vec<(f32, f32)> = row
                .iter()
                .map(|&slot| {
                    let slot = &slots[slot];
                    let near = if down { &slot.above } else { &slot.below };
                    // Bends in long arrows are more distracting than blocks that are off center.
                    let weight = if slot.width == 0. { 4. } else { 1. };
                    match (near.len(), slot.beside) {
                        (0, Some(block)) => {
                            let block = &slots[block];
                            (block.x + block.width / 2. + SIDE_GAP, weight)
                        }
                        (0, None) => (slot.x, 0.2),
                        _ => {
                            // Blocks line up with blocks and lanes with lanes. If both pulled,
                            // long functions would lean sideways like a staircase.
                            let same = |n: &&usize| (slots[**n].width == 0.) == (slot.width == 0.);
                            let mean = |of: &mut dyn Iterator<Item = &usize>| {
                                let (sum, count) = of.fold((0., 0.), |(sum, count), &n| {
                                    (sum + slots[n].x, count + 1.)
                                });
                                (count > 0.).then(|| sum / count)
                            };
                            let x = mean(&mut near.iter().filter(same))
                                .or_else(|| mean(&mut near.iter()));
                            (x.unwrap_or(slot.x), weight)
                        }
                    }
                })
                .collect();
            let widths: Vec<f32> = row.iter().map(|&slot| slots[slot].width).collect();
            for (&slot, x) in row.iter().zip(closest(&wanted, &widths)) {
                slots[slot].x = x;
            }
        }
    }
    let left = slots
        .iter()
        .map(|slot| slot.x - slot.width / 2.)
        .fold(f32::INFINITY, f32::min);
    for slot in slots {
        slot.x += SIDE_GAP - left;
    }
}

/// The positions closest to the wanted ones, by squared distance, that keep the order and the gaps.
fn closest(wanted: &[(f32, f32)], widths: &[f32]) -> Vec<f32> {
    // Without the room each one needs, the positions only have to be in order. Neighbours that
    // are not get merged and share their average.
    let mut room = Vec::with_capacity(widths.len());
    let mut total = 0.;
    for (index, width) in widths.iter().enumerate() {
        if index > 0 {
            total += widths[index - 1] / 2. + SIDE_GAP + width / 2.;
        }
        room.push(total);
    }
    let mut groups: Vec<(f32, f32, usize)> = Vec::new();
    for (&(x, weight), room) in wanted.iter().zip(&room) {
        let mut group = (x - room, weight, 1);
        while let Some(&(x, weight, count)) = groups.last() {
            if x <= group.0 {
                break;
            }
            groups.pop();
            let sum = weight + group.1;
            group = ((x * weight + group.0 * group.1) / sum, sum, count + group.2);
        }
        groups.push(group);
    }
    groups
        .iter()
        .flat_map(|&(x, _, count)| std::iter::repeat_n(x, count))
        .zip(room)
        .map(|(x, room)| x + room)
        .collect()
}

/// Where edges and lanes touch a block, spread out so that arrows can be told apart.
fn ports(slots: &[Slot], block: usize, mut touching: Vec<(usize, f32)>, ports: &mut [f32]) {
    touching.sort_by(|a, b| a.1.total_cmp(&b.1));
    let slot = &slots[block];
    let gap = PORT_GAP.min(slot.width * 0.8 / touching.len() as f32);
    let first = slot.x - gap * (touching.len() - 1) as f32 / 2.;
    for (index, (edge, _)) in touching.into_iter().enumerate() {
        ports[edge] = first + gap * index as f32;
    }
}

fn route(
    sizes: &[(f32, f32)],
    edges: &[(usize, usize)],
    rows: &[Vec<usize>],
    slots: &[Slot],
    chains: &[Vec<usize>],
) -> Layout {
    let mut leaving = vec![Vec::new(); sizes.len()];
    let mut entering = vec![Vec::new(); sizes.len()];
    // Edges that arrive in the same lane share a port: that of the first of them.
    let mut first_in = HashMap::new();
    let mut port_of = Vec::with_capacity(edges.len());
    for (edge, (&(from, to), chain)) in edges.iter().zip(chains).enumerate() {
        let after = chain.first().copied().unwrap_or(to);
        leaving[from].push((edge, slots[after].x));
        let first = match chain.last() {
            Some(&lane) => *first_in.entry(lane).or_insert(edge),
            None => edge,
        };
        if first == edge {
            let before = chain.last().copied().unwrap_or(from);
            entering[to].push((edge, slots[before].x));
        }
        port_of.push(first);
    }
    let (mut starts, mut ends) = (vec![0.; edges.len()], vec![0.; edges.len()]);
    for (block, touching) in leaving.into_iter().enumerate() {
        if !touching.is_empty() {
            ports(slots, block, touching, &mut starts);
        }
    }
    for (block, touching) in entering.into_iter().enumerate() {
        if !touching.is_empty() {
            ports(slots, block, touching, &mut ends);
        }
    }

    // The horizontal pieces: who starts there, the gap it is in (gap n is above layer n), and both
    // ends. An edge starts at its block, and after that each lane goes on by itself.
    let starter = |edge: usize, chain: &[usize], step: usize| match step {
        0 => edge,
        _ => edges.len() + chain[step - 1],
    };
    let gap_at = |(from, to): (usize, usize), step: usize| {
        let start = slots[from].layer;
        if start < slots[to].layer {
            start + 1 + step
        } else {
            start + 1 - step
        }
    };
    let mut pieces: Vec<Vec<(usize, f32, f32)>> = vec![Vec::new(); rows.len() + 1];
    let mut seen = vec![false; edges.len() + slots.len()];
    let mut own_steps = Vec::with_capacity(edges.len());
    for (edge, (&ends_at, chain)) in edges.iter().zip(chains).enumerate() {
        let mut x = starts[edge];
        let stops = chain.iter().map(|&slot| slots[slot].x);
        let mut steps = 0;
        for (step, next) in stops.chain([ends[port_of[edge]]]).enumerate() {
            let piece = starter(edge, chain, step);
            if std::mem::replace(&mut seen[piece], true) {
                break;
            }
            pieces[gap_at(ends_at, step)].push((piece, x, next));
            x = next;
            steps += 1;
        }
        own_steps.push(steps);
    }
    let mut tracks = vec![0; edges.len() + slots.len()];
    let mut heights = Vec::with_capacity(pieces.len());
    for pieces in &mut pieces {
        pieces.sort_by(|a, b| a.1.min(a.2).total_cmp(&b.1.min(b.2)));
        let mut ends: Vec<f32> = Vec::new();
        for &(piece, from, to) in pieces.iter() {
            if from == to {
                continue;
            }
            let free = ends.iter().position(|&end| end + 4. < from.min(to));
            let track = free.unwrap_or(ends.len());
            if track == ends.len() {
                ends.push(0.);
            }
            ends[track] = from.max(to);
            tracks[piece] = track;
        }
        heights.push(ends.len().saturating_sub(1) as f32 * TRACK_GAP + 2. * LAYER_GAP);
    }

    let mut y = 0.;
    let mut gap_tops = Vec::with_capacity(heights.len());
    let mut layer_tops = Vec::with_capacity(rows.len());
    for (gap, height) in heights.iter().enumerate() {
        gap_tops.push(y);
        y += height;
        if let Some(row) = rows.get(gap) {
            layer_tops.push(y);
            let tallest = row.iter().filter_map(|&slot| sizes.get(slot));
            y += tallest.map(|size| size.1).fold(0., f32::max);
        }
    }
    let blocks: Vec<Point> = (0..sizes.len())
        .map(|block| {
            let slot = &slots[block];
            (slot.x - slot.width / 2., layer_tops[slot.layer])
        })
        .collect();
    let mut arrows = Vec::with_capacity(edges.len());
    for (edge, (&(from, to), chain)) in edges.iter().zip(chains).enumerate() {
        let mut x = starts[edge];
        let mut corners = vec![(x, blocks[from].1 + sizes[from].1)];
        let stops = chain.iter().map(|&slot| slots[slot].x);
        let stops = stops.chain([ends[port_of[edge]]]);
        for (step, next) in stops.enumerate().take(own_steps[edge]) {
            if next != x {
                let track = tracks[starter(edge, chain, step)] as f32;
                let y = gap_tops[gap_at((from, to), step)] + LAYER_GAP + track * TRACK_GAP;
                corners.extend([(x, y), (next, y)]);
                x = next;
            }
        }
        let joined = chain
            .get(own_steps[edge] - 1)
            .map(|&slot| slots[slot].layer);
        let end = match joined {
            // Down to the lane's layer, or up to it. The lane passes the whole layer.
            Some(layer) if slots[from].layer < layer => layer_tops[layer],
            Some(layer) => gap_tops[layer + 1],
            None => blocks[to].1,
        };
        corners.push((x, end));
        arrows.push(Arrow {
            corners,
            joins: joined.is_some(),
        });
    }
    let right = slots
        .iter()
        .map(|slot| slot.x + slot.width / 2.)
        .fold(0., f32::max);
    Layout {
        blocks,
        arrows,
        size: (right + SIDE_GAP, y),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lays out a graph and checks everything that must hold for any graph.
    fn checked(sizes: &[(f32, f32)], edges: &[(usize, usize)]) -> Layout {
        let layout = layout(sizes, edges);
        let near = |a: f32, b: f32| (a - b).abs() < 0.5;
        let boxes: Vec<_> = layout.blocks.iter().zip(sizes).collect();
        for (index, ((x, y), (w, h))) in boxes.iter().enumerate() {
            assert!(*x >= 0. && x + w <= layout.size.0 + 0.5);
            assert!(*y >= 0. && y + h <= layout.size.1 + 0.5);
            for ((x2, y2), (w2, h2)) in &boxes[index + 1..] {
                let apart = x + w <= *x2 || x2 + w2 <= *x || y + h <= *y2 || y2 + h2 <= *y;
                assert!(apart, "blocks overlap");
            }
        }
        for (index, (&(from, to), arrow)) in edges.iter().zip(&layout.arrows).enumerate() {
            let corners = &arrow.corners;
            let (start, end) = (corners[0], *corners.last().unwrap());
            let ((from_x, from_y), (from_w, from_h)) = boxes[from];
            let ((to_x, to_y), (to_w, _)) = boxes[to];
            assert!(near(start.1, from_y + from_h));
            assert!(start.0 >= *from_x && start.0 <= from_x + from_w);
            if arrow.joins {
                // It has to end on an earlier arrow to the same block.
                let on = |(a, b): (Point, Point)| {
                    near(a.0, end.0)
                        && near(b.0, end.0)
                        && end.1 >= a.1.min(b.1) - 0.5
                        && end.1 <= a.1.max(b.1) + 0.5
                };
                let earlier = edges[..index].iter().zip(&layout.arrows);
                let mut lanes = earlier.filter(|((_, target), _)| *target == to);
                assert!(
                    lanes.any(|(_, other)| other.corners.windows(2).any(|c| on((c[0], c[1])))),
                    "arrow {from}->{to} ends nowhere"
                );
            } else {
                assert!(near(end.1, *to_y));
                assert!(end.0 >= *to_x && end.0 <= to_x + to_w);
            }
            for pair in corners.windows(2) {
                let ((x1, y1), (x2, y2)) = (pair[0], pair[1]);
                assert!(near(x1, x2) || near(y1, y2), "slanted piece");
                for ((x, y), (w, h)) in &boxes {
                    let through = x1.max(x2) > x + 0.5
                        && x1.min(x2) < x + w - 0.5
                        && y1.max(y2) > y + 0.5
                        && y1.min(y2) < y + h - 0.5;
                    assert!(!through, "arrow {from}->{to} runs through a block");
                }
            }
        }
        layout
    }

    #[test]
    fn a_branch_goes_down_and_comes_together() {
        let sizes = [(100., 40.), (80., 60.), (120., 20.), (90., 30.)];
        let l = checked(&sizes, &[(0, 1), (0, 2), (1, 3), (2, 3)]);
        assert_eq!(l.blocks[1].1, l.blocks[2].1);
        assert!(l.blocks[0].1 < l.blocks[1].1 && l.blocks[1].1 < l.blocks[3].1);
    }

    #[test]
    fn a_straight_line_is_straight() {
        let l = checked(&[(100., 40.); 3], &[(0, 1), (1, 2)]);
        assert!(l.arrows.iter().all(|a| a.corners.len() == 2), "{l:?}");
    }

    #[test]
    fn loops_return_around_the_blocks() {
        checked(&[(100., 40.); 3], &[(0, 1), (1, 2), (2, 1)]);
        checked(&[(100., 40.)], &[(0, 0)]);
        checked(&[(100., 40.); 2], &[(0, 1), (1, 0), (1, 1)]);
    }

    #[test]
    fn a_skipped_block_is_passed_on_the_side() {
        checked(&[(300., 40.); 4], &[(0, 1), (1, 2), (2, 3), (0, 3)]);
    }

    #[test]
    fn odd_graphs_are_fine() {
        assert_eq!(layout(&[], &[]), Layout::default());
        checked(&[(50., 20.); 3], &[]);
        checked(&[(50., 20.); 2], &[(0, 1), (0, 1), (0, 1)]);
    }

    #[test]
    fn random_graphs_hold_up() {
        // A small fixed generator keeps failures repeatable.
        let mut seed = 7u32;
        let mut random = move |below: usize| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 8) as usize % below
        };
        for _ in 0..150 {
            let count = 1 + random(40);
            let sizes: Vec<_> = (0..count)
                .map(|_| (30. + random(400) as f32, 20. + random(300) as f32))
                .collect();
            let edges: Vec<_> = (0..random(count * 2 + 1))
                .map(|_| (random(count), random(count)))
                .collect();
            checked(&sizes, &edges);
        }
    }

    #[test]
    fn many_jumps_to_one_exit_stay_narrow() {
        let count = 300usize;
        let edges: Vec<_> = (1..count)
            .flat_map(|n| [(n - 1, n), (n - 1, count - 1)])
            .collect();
        let l = checked(&vec![(200., 100.); count], &edges);
        assert!(l.size.0 < 1_000., "{} wide", l.size.0);
    }

    #[test]
    fn a_huge_function_does_not_take_long() {
        let count = 3_000usize;
        let edges: Vec<_> = (1..count)
            .flat_map(|n| [(n - 1, n), (n - 1, count - 1), (n, n / 100 * 100)])
            .collect();
        let start = std::time::Instant::now();
        layout(&vec![(200., 100.); count], &edges);
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
    }
}
