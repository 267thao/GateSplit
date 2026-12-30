use std::path::Path;

const PROFILE_SECTION: &str = "process-profiles-v1";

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
        for line in lines.take_while(|line| *line != PROFILE_SECTION) {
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

#[derive(Clone)]
pub struct ProcessProfile {
    pub name: String,
    pub applications: Vec<ProcessName>,
}

#[derive(Clone)]
pub struct ProcessProfiles {
    pub entries: Vec<ProcessProfile>,
    pub selected: usize,
}

impl Default for ProcessProfiles {
    fn default() -> Self {
        let mut entries: Vec<_> = (1..=4)
            .map(|index| ProcessProfile {
                name: format!("Profile {index}"),
                applications: Vec::new(),
            })
            .collect();
        entries[0]
            .applications
            .push(ProcessName("chrome.exe".into()));
        Self {
            entries,
            selected: 0,
        }
    }
}

impl ProcessProfiles {
    pub fn read(text: Option<&str>) -> (Settings, Self) {
        let Some(text) = text.filter(|text| !text.is_empty()) else {
            return (Settings::default(), Self::default());
        };
        let mut sections = text.lines();
        let legacy = sections
            .by_ref()
            .take_while(|line| *line != PROFILE_SECTION)
            .collect::<Vec<_>>()
            .join("\n");
        let settings = Settings::parse(&legacy);
        let Some(selection) = sections.next() else {
            let mut profiles = Self::default();
            if settings.applications != profiles.entries[0].applications {
                profiles.selected = profiles.entries.len();
                profiles.entries.push(ProcessProfile {
                    name: "Previous rules".into(),
                    applications: settings.applications.clone(),
                });
            }
            return (settings, profiles);
        };
        let mut profiles = Self {
            entries: Vec::new(),
            selected: 0,
        };
        for line in sections {
            if let Some(name) = line.strip_prefix("name=") {
                if profiles.validate_name(name, None).is_err() {
                    break;
                }
                profiles.entries.push(ProcessProfile {
                    name: name.into(),
                    applications: Vec::new(),
                });
            } else if let Some(profile) = profiles.entries.last_mut()
                && let Some(process) = line.strip_prefix("exe=")
                && let Ok(name) = ProcessName::parse(process)
                && !profile.applications.contains(&name)
            {
                profile.applications.push(name);
            }
        }
        profiles.selected = selection
            .parse::<usize>()
            .unwrap_or(0)
            .min(profiles.entries.len().saturating_sub(1));
        (settings, profiles)
    }

    pub fn encode(&self, settings: &Settings) -> String {
        use std::fmt::Write;
        let mut text = settings.encode();
        let _ = writeln!(text, "{PROFILE_SECTION}\n{}", self.selected);
        for profile in &self.entries {
            let _ = writeln!(text, "name={}", profile.name);
            for process in &profile.applications {
                let _ = writeln!(text, "exe={}", process.as_str());
            }
        }
        text
    }

    pub fn applications(&self) -> &[ProcessName] {
        self.entries
            .get(self.selected)
            .map_or(&[], |profile| &profile.applications)
    }

    pub fn validate_name<'a>(
        &self,
        name: &'a str,
        editing: Option<usize>,
    ) -> Result<&'a str, String> {
        let name = name.trim();
        if name.is_empty() || name.encode_utf16().count() > 60 || name.chars().any(char::is_control)
        {
            return Err("Enter a profile name from 1 to 60 characters.".into());
        }
        let folded = name.to_lowercase();
        if self
            .entries
            .iter()
            .enumerate()
            .any(|(index, profile)| editing != Some(index) && profile.name.to_lowercase() == folded)
        {
            return Err("A process profile already uses that name.".into());
        }
        Ok(name)
    }
}

#[derive(Clone)]
pub struct Profile {
    pub mode: Mode,
    pub applications: Vec<ProcessName>,
}

impl Profile {
    pub fn new(settings: &Settings) -> Result<Self, String> {
        if settings.applications.is_empty() {
            return Err("Add at least one process before connecting.".into());
        }
        Ok(Self {
            mode: settings.mode,
            applications: settings.applications.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeds_defaults_and_preserves_previous_rules() {
        let (_, fresh) = ProcessProfiles::read(None);
        assert_eq!(
            fresh
                .entries
                .iter()
                .map(|profile| profile.name.as_str())
                .collect::<Vec<_>>(),
            ["Profile 1", "Profile 2", "Profile 3", "Profile 4"]
        );
        assert_eq!(fresh.applications()[0].as_str(), "chrome.exe");
        assert!(
            fresh.entries[1..]
                .iter()
                .all(|profile| profile.applications.is_empty())
        );

        let legacy = "manual.ovpn\nmode=bypass\nSampleApp.exe\n";
        let (settings, mut profiles) = ProcessProfiles::read(Some(legacy));
        assert_eq!(settings.profile_path, "manual.ovpn");
        assert_eq!(settings.mode, Mode::Bypass);
        assert_eq!(profiles.entries[profiles.selected].name, "Previous rules");
        assert_eq!(profiles.applications()[0].as_str(), "sampleapp.exe");
        assert!(profiles.validate_name(" profile 1 ", None).is_err());
        profiles.entries[profiles.selected].name = "Games".into();
        profiles.entries[profiles.selected]
            .applications
            .push(ProcessName::parse("name=launcher.exe").unwrap());
        let (_, reloaded) = ProcessProfiles::read(Some(&profiles.encode(&settings)));
        assert_eq!(reloaded.entries[reloaded.selected].name, "Games");
        assert_eq!(reloaded.applications(), profiles.applications());

        profiles.entries.clear();
        profiles.selected = 0;
        let (_, reloaded) = ProcessProfiles::read(Some(&profiles.encode(&settings)));
        assert!(reloaded.entries.is_empty());
    }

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
        assert!(Profile::new(&settings).is_ok());
        assert!(Profile::new(&Settings::default()).is_err());
    }
}
