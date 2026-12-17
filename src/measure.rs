//! Decimal display units for storage. Device-reported inventory remains raw.
pub(crate) fn display(bytes: u64, ru: bool) -> String {
    if bytes < 1000 {
        return format!("{bytes} B");
    }
    let (scale, unit) = [
        (1_000_000_000_000, "TB"),
        (1_000_000_000, "GB"),
        (1_000_000, "MB"),
        (1000, "KB"),
    ]
    .into_iter()
    .find(|(scale, _)| bytes >= *scale)
    .unwrap();
    let result = format!("{:.2} {unit}", bytes as f64 / scale as f64);
    if ru { result.replace('.', ",") } else { result }
}
pub(crate) fn rate(bytes: f64, ru: bool) -> String {
    let (scale, unit) = if bytes >= 1e9 {
        (1e9, "GB/s")
    } else if bytes >= 1e6 {
        (1e6, "MB/s")
    } else {
        (1e3, "KB/s")
    };
    let s = format!("{:.2} {unit}", bytes / scale);
    if ru { s.replace('.', ",") } else { s }
}
#[test]
fn decimal_boundaries() {
    for (n, s) in [
        (999, "999 B"),
        (1000, "1.00 KB"),
        (1048576, "1.05 MB"),
        (1000000000, "1.00 GB"),
        (1000000000000, "1.00 TB"),
    ] {
        assert_eq!(display(n, false), s);
    }
    assert_eq!(rate(1048576., true), "1,05 MB/s");
}
