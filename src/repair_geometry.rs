//! WinDiag 1.28 Repair geometry. Coordinates are integer logical points.
//! The renderer owns DPI conversion, text measurement and actual action dispatch.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl Rect {
    pub const fn new(left: i32, top: i32, right: i32, bottom: i32) -> Self {
        Self {
            left,
            top,
            right,
            bottom,
        }
    }

    pub fn width(self) -> i32 {
        (self.right - self.left).max(0)
    }

    #[cfg(test)]
    #[cfg(test)]
    pub fn contains(self, x: i32, y: i32) -> bool {
        self.left <= x && x < self.right && self.top <= y && y < self.bottom
    }
}

/// Original PNG coordinates. Use the actual client origin when reading a capture.
pub struct Measured {
    pub id: &'static str,
    pub image_rect: Rect,
}

impl Measured {
    pub fn reference_client_rect(&self) -> Rect {
        let r = self.image_rect;
        Rect::new(r.left, r.top - 32, r.right, r.bottom - 32)
    }
}

const fn measured(id: &'static str, left: i32, top: i32, right: i32, bottom: i32) -> Measured {
    Measured {
        id,
        image_rect: Rect::new(left, top, right, bottom),
    }
}

#[rustfmt::skip]
pub static MEASUREMENTS: &[Measured] = &[
    measured("header", 0, 32, 1448, 143),
    measured("header.about", 413, 39, 569, 69),
    measured("header.diagnose", 596, 47, 1073, 89),
    measured("header.a", 596, 97, 755, 132),
    measured("header.b", 765, 97, 930, 132),
    measured("header.c", 941, 97, 1075, 133),
    measured("header.ru", 1090, 60, 1133, 87),
    measured("header.en", 1090, 91, 1133, 117),
    measured("c8", 14, 154, 727, 928),
    measured("c1", 738, 154, 1436, 533),
    measured("c2", 738, 543, 1436, 653),
    measured("c4", 738, 662, 1436, 784),
    measured("c5", 738, 794, 1436, 928),
    measured("c6", 14, 945, 1436, 1030),
    measured("footer", 0, 1046, 1448, 1086),
    measured("c8.choose_root", 386, 166, 543, 201),
    measured("c8.open_root", 557, 165, 715, 201),
    measured("c8.aida64", 31, 256, 365, 310),
    measured("c8.aida64.launch", 31, 256, 323, 310),
    measured("c8.aida64.edit", 323, 256, 365, 310),
    measured("c8.lhm", 379, 256, 714, 310),
    measured("c8.lhm.launch", 379, 256, 672, 310),
    measured("c8.lhm.edit", 672, 256, 714, 310),
    measured("c8.macrorit", 31, 320, 366, 375),
    measured("c8.macrorit.launch", 31, 320, 324, 375),
    measured("c8.macrorit.edit", 324, 320, 366, 375),
    measured("c8.crystaldiskinfo", 32, 430, 367, 485),
    measured("c8.crystaldiskinfo.launch", 32, 430, 325, 485),
    measured("c8.crystaldiskinfo.edit", 325, 430, 367, 485),
    measured("c8.victoria", 380, 430, 715, 485),
    measured("c8.victoria.launch", 380, 430, 673, 485),
    measured("c8.victoria.edit", 673, 430, 715, 485),
    measured("c8.auslogics_defrag", 32, 493, 367, 548),
    measured("c8.auslogics_defrag.launch", 32, 493, 325, 548),
    measured("c8.auslogics_defrag.edit", 325, 493, 367, 548),
    measured("c8.auslogics_ssd", 380, 493, 715, 548),
    measured("c8.auslogics_ssd.launch", 380, 493, 673, 548),
    measured("c8.auslogics_ssd.edit", 673, 493, 715, 548),
    measured("c8.bleachbit", 32, 600, 369, 655),
    measured("c8.bleachbit.launch", 32, 600, 327, 655),
    measured("c8.bleachbit.edit", 327, 600, 369, 655),
    measured("c8.cleanmgrplus", 380, 600, 715, 655),
    measured("c8.cleanmgrplus.launch", 380, 600, 673, 655),
    measured("c8.cleanmgrplus.edit", 673, 600, 715, 655),
    measured("c8.reg_organizer", 33, 663, 369, 718),
    measured("c8.reg_organizer.launch", 33, 663, 327, 718),
    measured("c8.reg_organizer.edit", 327, 663, 369, 718),
    measured("c8.dismpp", 32, 774, 368, 830),
    measured("c8.dismpp.launch", 32, 774, 326, 830),
    measured("c8.dismpp.edit", 326, 774, 368, 830),
    measured("c8.win11debloat", 380, 774, 715, 830),
    measured("c8.win11debloat.launch", 380, 774, 673, 830),
    measured("c8.win11debloat.edit", 673, 774, 715, 830),
    measured("c8.windows_repair_toolbox", 32, 839, 368, 893),
    measured("c8.windows_repair_toolbox.launch", 32, 839, 326, 893),
    measured("c8.windows_repair_toolbox.edit", 326, 839, 368, 893),
    measured("c8.optimizer", 381, 839, 716, 893),
    measured("c8.optimizer.launch", 381, 839, 674, 893),
    measured("c8.optimizer.edit", 674, 839, 716, 893),
    measured("c1.dism", 752, 217, 969, 306),
    measured("c1.sfc", 978, 217, 1195, 306),
    measured("c1.chkdsk", 1205, 216, 1423, 307),
    measured("c1.vol0", 755, 364, 1073, 441),
    measured("c1.vol1", 1082, 363, 1422, 442),
    measured("c1.run", 755, 461, 1421, 515),
    measured("c2.cache", 753, 587, 963, 638),
    measured("c2.deep", 976, 586, 1203, 638),
    measured("c2.repair", 1215, 585, 1425, 637),
    measured("c4.space", 750, 705, 904, 768),
    measured("c4.thumbs", 915, 705, 1069, 768),
    measured("c4.winsxs", 1079, 705, 1233, 767),
    measured("c4.old", 1243, 705, 1426, 767),
    measured("c5.programs", 753, 837, 1422, 891),
    measured("c6.history", 1081, 951, 1218, 999),
    measured("c6.expand", 1222, 951, 1276, 999),
    measured("c6.stop", 1301, 958, 1421, 1000),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    Columns,
    Stacked,
}

#[derive(Clone, Copy, Debug)]
pub struct Page {
    pub flow: Flow,
    pub body: Rect,
    pub dock: Rect,
    pub footer: Rect,
    pub portable_x: (i32, i32),
    pub tools_x: (i32, i32),
}

/// Half-up rounding of a nonnegative cumulative width, before DPI conversion.
fn share(available: i32, weight: i32, total: i32) -> i32 {
    debug_assert!(available >= 0 && weight >= 0 && total > 0);
    ((i64::from(available) * i64::from(weight) + i64::from(total) / 2) / i64::from(total)) as i32
}

#[cfg(test)]
pub const ACTIVE_DOCK_HEIGHT: i32 = 85;
pub const REFERENCE_BODY_TOP: i32 = 122;
#[cfg(test)]
pub const PENCIL_HIT_WIDTH: i32 = 42;
pub const PROGRESS_HEIGHT: i32 = 4;

/// body_top follows the measured shared header. dock_height includes expanded log rows.
pub fn page(width: i32, height: i32, body_top: i32, dock_height: i32) -> Page {
    let width = width.max(0);
    let height = height.max(0);
    let left = width.min(14);
    let right = (width - 12).max(left);
    let footer_top = (height - 40).max(0);
    let dock_bottom = (footer_top - 16).max(0);
    let dock_top = (dock_bottom - dock_height.max(0)).max(0);
    let body_bottom = (dock_top - 17).max(0);
    let body = Rect::new(left, body_top.clamp(0, body_bottom), right, body_bottom);
    let dock = Rect::new(left, dock_top, right, dock_bottom);
    let footer = Rect::new(0, footer_top, width, height);
    let (flow, portable_x, tools_x) = if width >= 900 {
        let tools_right = left + share(right - left - 11, 698, 1411);
        (
            Flow::Columns,
            (tools_right + 11, right),
            (left, tools_right),
        )
    } else {
        (Flow::Stacked, (left, right), (left, right))
    };
    Page {
        flow,
        body,
        dock,
        footer,
        portable_x,
        tools_x,
    }
}

/// Fit an ordered visible row to a new horizontal span. Heights, end padding
/// and gaps are preserved. Supply the real minimum cell widths after measuring
/// their labels. None means the caller must wrap the row before retrying.
pub fn fit_row(
    reference_parent: Rect,
    current_parent: Rect,
    cells: &[Rect],
    minimum_widths: &[i32],
) -> Option<Vec<Rect>> {
    if cells.len() != minimum_widths.len() {
        return None;
    }
    if cells.is_empty() {
        return Some(Vec::new());
    }
    let mut previous_right = reference_parent.left;
    let mut total = 0;
    for cell in cells {
        if cell.left < previous_right || cell.right > reference_parent.right || cell.width() == 0 {
            return None;
        }
        previous_right = cell.right;
        total += cell.width();
    }
    let available = current_parent.width() - (reference_parent.width() - total);
    if available <= 0 {
        return None;
    }
    let delta_y = current_parent.top - reference_parent.top;
    let mut previous_right = reference_parent.left;
    let mut cursor = current_parent.left;
    let mut weight = 0;
    let mut consumed = 0;
    let mut result = Vec::with_capacity(cells.len());
    for (cell, minimum) in cells.iter().zip(minimum_widths) {
        cursor += cell.left - previous_right;
        weight += cell.width();
        let next = share(available, weight, total);
        let width = next - consumed;
        if width < (*minimum).max(1) {
            return None;
        }
        result.push(Rect::new(
            cursor,
            cell.top + delta_y,
            cursor + width,
            cell.bottom + delta_y,
        ));
        cursor += width;
        previous_right = cell.right;
        consumed = next;
    }
    Some(result)
}

/// Apply to the actual rendered tile. Both half-open hit targets are disjoint.
#[cfg(test)]
pub fn split_portable_card(card: Rect) -> (Rect, Rect) {
    let split = (card.right - PENCIL_HIT_WIDTH).max(card.left);
    (
        Rect::new(card.left, card.top, split, card.bottom),
        Rect::new(split, card.top, card.right, card.bottom),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    pub track: Rect,
    pub filled_right: Option<i32>,
    pub label: Option<Rect>,
}

/// track_top is target y=968 in the reference client. Times, phases and
/// percentages come from the operation. None/non-finite is indeterminate.
pub fn progress(
    left: i32,
    right: i32,
    track_top: i32,
    percent: Option<f64>,
    measured_label_width: i32,
    measured_label_height: i32,
) -> Progress {
    let track = Rect::new(
        left,
        track_top,
        right.max(left),
        track_top + PROGRESS_HEIGHT,
    );
    let value = match percent {
        Some(value) if value.is_finite() && track.width() > 0 => value.clamp(0.0, 100.0),
        _ => {
            return Progress {
                track,
                filled_right: None,
                label: None,
            };
        }
    };
    let filled_right = left + (f64::from(track.width()) * value / 100.0 + 0.5).floor() as i32;
    let width = measured_label_width.clamp(0, track.width());
    let x = (filled_right - width / 2).clamp(left, track.right - width);
    let bottom = track.top - 2;
    Progress {
        track,
        filled_right: Some(filled_right),
        label: Some(Rect::new(
            x,
            bottom - measured_label_height.max(0),
            x + width,
            bottom,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metric(id: &str) -> Rect {
        MEASUREMENTS
            .iter()
            .find(|item| item.id == id)
            .unwrap()
            .reference_client_rect()
    }

    #[test]
    fn exact_reference_and_dock() {
        let p = page(1448, 1054, REFERENCE_BODY_TOP, ACTIVE_DOCK_HEIGHT);
        assert_eq!(MEASUREMENTS.len(), 76);
        assert_eq!(p.flow, Flow::Columns);
        assert_eq!(p.tools_x, (14, 712));
        assert_eq!(p.portable_x, (723, 1436));
        assert_eq!(p.body, Rect::new(14, 122, 1436, 896));
        assert_eq!(p.dock, metric("c6"));
        assert_eq!(p.footer, metric("footer"));
        let small = page(800, 740, REFERENCE_BODY_TOP, 185);
        assert_eq!(small.flow, Flow::Stacked);
        assert_eq!(small.dock, Rect::new(14, 499, 788, 684));
        assert_eq!(small.body.bottom + 17, small.dock.top);
        assert_eq!(small.dock.bottom + 16, small.footer.top);
    }

    #[test]
    fn row_matches_measured_selectors_and_wraps_before_clipping() {
        let parent = metric("c1");
        let cells = [metric("c1.dism"), metric("c1.sfc"), metric("c1.chkdsk")];
        assert_eq!(
            fit_row(parent, parent, &cells, &[110, 110, 110])
                .unwrap()
                .as_slice(),
            &cells[..]
        );
        let wider = Rect::new(parent.left, parent.top, parent.right + 101, parent.bottom);
        let result = fit_row(parent, wider, &cells, &[110, 110, 110]).unwrap();
        assert_eq!(result[2].right, cells[2].right + 101);
        assert_eq!(result[1].left - result[0].right, 9);
        assert_eq!(result[2].left - result[1].right, 10);
        assert_eq!(fit_row(parent, parent, &cells, &[300, 300, 300]), None);
    }

    #[test]
    fn pencil_owns_boundary_pixel() {
        let (launch, edit) = split_portable_card(metric("c8.aida64"));
        assert_eq!(launch, metric("c8.aida64.launch"));
        assert_eq!(edit, metric("c8.aida64.edit"));
        assert!(!launch.contains(edit.left, edit.top));
        assert!(edit.contains(edit.left, edit.top));
    }

    #[test]
    fn percent_on_fill_and_clamped_at_ends() {
        let mid = progress(32, 985, 968, Some(42.0), 41, 14);
        assert_eq!(mid.filled_right, Some(432));
        assert_eq!(mid.track, Rect::new(32, 968, 985, 972));
        assert_eq!(mid.label, Some(Rect::new(412, 952, 453, 966)));
        assert_eq!(
            progress(32, 985, 968, Some(0.0), 41, 14)
                .label
                .unwrap()
                .left,
            32
        );
        assert_eq!(
            progress(32, 985, 968, Some(100.0), 41, 14)
                .label
                .unwrap()
                .right,
            985
        );
        assert_eq!(progress(32, 985, 968, None, 0, 0).filled_right, None);
        assert_eq!(progress(32, 985, 968, Some(f64::NAN), 41, 14).label, None);
    }
}
