//! Compiled only with the explicit Windows Sandbox QA feature.
pub(crate) const LABEL: &str = " [DEVELOPMENT ONLY - WD-QA-146]";
#[link(name = "advapi32")]
unsafe extern "system" {
    fn GetUserNameW(buffer: *mut u16, len: *mut u32) -> i32;
}
fn permitted(name: &str, image: &std::path::Path) -> bool {
    name.eq_ignore_ascii_case("WDAGUtilityAccount")
        && image
            .as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(r"C:\WinDiagQA\WinDiag-Development.exe")
}
#[cfg(test)]
pub(crate) fn isolated_test_process() -> bool {
    let mut buf = [0u16; 257];
    let mut n = buf.len() as u32;
    (unsafe {
        GetUserNameW(buf.as_mut_ptr(), &mut n) != 0
            && n > 1
            && n <= 257
            && String::from_utf16_lossy(&buf[..n as usize - 1])
                .eq_ignore_ascii_case("WDAGUtilityAccount")
    }) && std::env::current_exe()
        .is_ok_and(|p| p == std::path::Path::new(r"C:\WinDiagQA\guest-tests.exe"))
}
pub fn require_disposable_guest() {
    let mut buf = [0u16; 257];
    let mut n = buf.len() as u32;
    if unsafe { GetUserNameW(buf.as_mut_ptr(), &mut n) } == 0
        || n < 2
        || n as usize > buf.len()
        || !std::env::current_exe()
            .is_ok_and(|p| permitted(&String::from_utf16_lossy(&buf[..n as usize - 1]), &p))
    {
        std::process::exit(crate::access::DENIED);
    }
}
#[test]
fn isolated_qa_identity() {
    let image = std::path::Path::new(r"C:\WinDiagQA\WinDiag-Development.exe");
    assert!(permitted("WDAGUtilityAccount", image));
    assert!(!permitted("owner", image));
    assert!(!permitted(
        "WDAGUtilityAccount",
        std::path::Path::new(r"C:\AI\WinDiag\Distrib\1.46\WinDiag.exe")
    ));
}
