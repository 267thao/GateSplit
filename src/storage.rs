use std::path::{Path, PathBuf};

pub(crate) fn settings_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    if dir.join("portable.txt").is_file() {
        return Some(dir.join("Data").join("settings.txt"));
    }
    std::env::var_os("LOCALAPPDATA")
        .map(|base| PathBuf::from(base).join("GateSplit").join("settings.txt"))
}

pub(crate) fn persist(profile: &str, settings: &Path) -> String {
    let path = Path::new(profile);
    if path.parent() == settings.parent()
        && settings.parent().and_then(Path::file_name) == Some("Data".as_ref())
        && let Some(file) = path.file_name()
    {
        return file.to_string_lossy().into_owned();
    }
    profile.to_owned()
}

pub(crate) fn restore(profile: &str, settings: Option<&Path>) -> String {
    let path = Path::new(profile);
    if path.is_absolute() || profile.is_empty() {
        return profile.to_owned();
    }
    if path.file_name() == Some(path.as_os_str())
        && let Some(dir) = settings.and_then(Path::parent)
    {
        return dir.join(path).to_string_lossy().into_owned();
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn portable_relay_moves_with_folder() {
        let saved = persist(
            r"E:\app\Data\relay.ovpn",
            Path::new(r"E:\app\Data\settings.txt"),
        );
        assert_eq!(saved, "relay.ovpn");
        let moved = Path::new(r"F:\moved\Data\settings.txt");
        assert_eq!(restore(&saved, Some(moved)), r"F:\moved\Data\relay.ovpn");
        assert_eq!(restore(r"..\private.ovpn", Some(moved)), "");
        assert_eq!(persist(r"C:\external.ovpn", moved), r"C:\external.ovpn");
    }
}
