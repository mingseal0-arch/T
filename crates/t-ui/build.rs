fn main() {
    #[cfg(windows)]
    {
        println!("cargo:rerun-if-changed=../../assets/t.ico");
        let mut res = tauri_winres::WindowsResource::new();
        res.set_icon("../../assets/t.ico");
        res.set("ProductName", "T");
        res.set("FileDescription", "T");
        res.set("LegalCopyright", "Copyright (c) 2026 T Contributors");
        if let Err(err) = res.compile() {
            panic!("failed to embed Windows icon resource: {err}");
        }
    }
}
