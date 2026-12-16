use std::path::Path;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProcessName(String);

impl ProcessName {
    pub fn parse(input: &str) -> Result<Self, String> {
        let name = input.trim();
        if name.encode_utf16().count() > 255
            || name
                .chars()
                .any(|c| c.is_control() || "<>:\"/\\|?*".contains(c))
            || name.len() <= 4
            || Path::new(name)
                .extension()
                .is_none_or(|ext| !ext.eq_ignore_ascii_case("exe"))
        {
            return Err("Enter an executable name such as chrome.exe.".into());
        }
        Ok(Self(name.to_lowercase()))
    }

    pub fn from_path(path: &Path) -> Result<Self, String> {
        path.file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| "The executable name could not be read.".to_owned())
            .and_then(Self::parse)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Allow,
    Bypass,
}

#[derive(Default)]
pub struct Settings {
    pub profile_path: String,
    pub mode: Mode,
    pub applications: Vec<ProcessName>,
}

impl Settings {
    pub fn parse(text: &str) -> Self {
        let mut lines = text.lines().peekable();
        let mut settings = Self {
            profile_path: lines.next().unwrap_or_default().into(),
            ..Self::default()
        };
        if let Some("mode=bypass" | "mode=allow") = lines.peek().copied() {
            settings.mode = if lines.next() == Some("mode=bypass") {
                Mode::Bypass
            } else {
                Mode::Allow
            };
        }
        for line in lines {
            if let Ok(name) = ProcessName::from_path(Path::new(line))
                && !settings.applications.contains(&name)
            {
                settings.applications.push(name);
            }
        }
        settings
    }

    pub fn encode(&self) -> String {
        use std::fmt::Write;
        let mut text = format!(
            "{}\nmode={}\n",
            self.profile_path,
            if self.mode == Mode::Allow {
                "allow"
            } else {
                "bypass"
            }
        );
        for name in &self.applications {
            let _ = writeln!(text, "{}", name.as_str());
        }
        text
    }
}

pub struct Profile {
    pub profile_path: String,
    pub mode: Mode,
    pub applications: Vec<ProcessName>,
}

impl Profile {
    pub fn new(settings: &Settings) -> Result<Self, String> {
        if settings.applications.is_empty() {
            return Err("Add at least one process before connecting.".into());
        }
        let profile_path = settings.profile_path.trim();
        if !Path::new(profile_path).is_file() {
            return Err("Choose an existing relay profile file.".into());
        }
        Ok(Self {
            profile_path: profile_path.to_owned(),
            mode: settings.mode,
            applications: settings.applications.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_names_and_reads_old_paths() {
        let settings = Settings::parse("relay.example\nC:/Program Files/Chrome.exe\nchrome.exe\n");
        assert_eq!(
            settings.applications,
            [ProcessName::parse(" CHROME.EXE ").unwrap()]
        );
        assert_eq!(settings.encode(), "relay.example\nmode=allow\nchrome.exe\n");
        assert_eq!(
            Settings::parse("relay.example\nmode=bypass\nchrome.exe\n").mode,
            Mode::Bypass
        );
        for bad in [
            "",
            ".exe",
            "chrome",
            r"C:\chrome.exe",
            "path/chrome.exe",
            "*.exe",
            "a.exe\nb.exe",
        ] {
            assert!(ProcessName::parse(bad).is_err(), "{bad:?}");
        }
        assert!(Profile::new(&settings).is_err());
    }
}
