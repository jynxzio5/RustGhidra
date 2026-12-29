//! Gives the Windows program its icon and the name people see in the task manager.

fn main() {
    println!("cargo::rerun-if-changed=icon/icon.ico");
    println!("cargo::rerun-if-env-changed=RUSTGHIDRA_VERSION");
    #[cfg(windows)]
    windows_resources();
}

#[cfg(windows)]
fn windows_resources() {
    let version =
        std::env::var("RUSTGHIDRA_VERSION").or_else(|_| std::env::var("CARGO_PKG_VERSION"));
    let version = version.unwrap_or_default();
    winresource::WindowsResource::new()
        .set_icon("icon/icon.ico")
        .set("ProductName", "rustGhidra")
        .set("FileDescription", "rustGhidra")
        .set("ProductVersion", &version)
        .set("FileVersion", &version)
        .compile()
        .expect("the Windows SDK compiles the icon");
}
