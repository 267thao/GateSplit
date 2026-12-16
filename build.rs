fn main() {
    println!("cargo:rerun-if-changed=assets/gatesplit.rc");
    println!("cargo:rerun-if-changed=assets/logo.ico");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_resource::compile_for_everything("assets/gatesplit.rc", embed_resource::NONE)
            .manifest_required()
            .expect("embed the GateSplit application icon");
    }
}
