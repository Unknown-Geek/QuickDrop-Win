use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=proto");

    let protoc = protoc_bin_vendored::protoc_bin_path()
        .expect("vendored protoc is required to build QuickDrop's wire protocol");
    std::env::set_var("PROTOC", protoc);

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR is set by cargo"));
    let protos = [
        "proto/device_to_device_messages.proto",
        "proto/offline_wire_formats.proto",
        "proto/securegcm.proto",
        "proto/securemessage.proto",
        "proto/sharing_enums.proto",
        "proto/ukey.proto",
        "proto/wire_format.proto",
    ];

    prost_build::Config::new()
        .out_dir(out_dir)
        .compile_protos(&protos, &["proto"])
        .expect("failed to compile QuickDrop protobuf definitions");

    println!("cargo:rerun-if-changed=assets/quickdrop.ico");
    println!("cargo:rerun-if-changed=assets/quickdrop.manifest");
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/quickdrop.ico");
        res.set_manifest(include_str!("assets/quickdrop.manifest"));
        res.set("ProductName", "QuickDrop for Windows");
        res.set(
            "FileDescription",
            "QuickDrop for Windows — Quick Share, Clipboard & Notification Sync",
        );
        res.compile()
            .expect("failed to embed Windows icon, manifest, and version metadata");
    }
}
