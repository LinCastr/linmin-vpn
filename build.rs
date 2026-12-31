#[cfg(feature = "desktop")]
fn main() {
    let config = slint_build::CompilerConfiguration::new()
        .with_bundled_translations("lang")
        .with_default_translation_context(slint_build::DefaultTranslationContext::None);
    slint_build::compile_with_config("ui/app.slint", config).expect("ui/app.slint");
    println!("cargo:rerun-if-changed=lang");
}

#[cfg(not(feature = "desktop"))]
fn main() {}
