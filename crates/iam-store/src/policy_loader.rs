use iam_core::error::{IamError, Result};
use iam_core::model::{Policy, PolicyBundle};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyFormat {
    Yaml,
    Toml,
}

pub fn detect_format(path: &Path) -> Result<PolicyFormat> {
    match path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
    {
        Some(ext) if ext == "yaml" || ext == "yml" => Ok(PolicyFormat::Yaml),
        Some(ext) if ext == "toml" => Ok(PolicyFormat::Toml),
        _ => Err(IamError::Validation(format!(
            "unsupported policy format for '{}': expected .yaml/.yml/.toml",
            path.display()
        ))),
    }
}

pub fn load_policy_file(path: &Path) -> Result<PolicyBundle> {
    let content = std::fs::read_to_string(path)
        .map_err(|e| IamError::Io(format!("failed to read {}: {e}", path.display())))?;
    let format = detect_format(path)?;
    let policy: Policy = match format {
        PolicyFormat::Yaml => serde_yaml::from_str(&content)?,
        PolicyFormat::Toml => toml::from_str(&content)?,
    };
    Ok(PolicyBundle {
        policy,
        source_path: Some(path.display().to_string()),
    })
}

pub fn save_policy_file(path: &Path, policy: &Policy) -> Result<()> {
    let format = detect_format(path)?;
    let content = match format {
        PolicyFormat::Yaml => serde_yaml::to_string(policy)?,
        PolicyFormat::Toml => {
            toml::to_string_pretty(policy).map_err(|e| IamError::Serialization(e.to_string()))?
        }
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| IamError::Io(format!("failed to create {}: {e}", parent.display())))?;
    }
    std::fs::write(path, content)
        .map_err(|e| IamError::Io(format!("failed to write {}: {e}", path.display())))?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use iam_core::model::{Policy, PolicyMeta};

    fn minimal() -> Policy {
        Policy {
            meta: PolicyMeta {
                name: "demo".into(),
                version: "1".into(),
                description: None,
            },
            break_glass_users: vec![],
            users: vec![],
            groups: vec![],
            roles: vec![],
            hosts: vec![],
            assignments: Default::default(),
            acls: Vec::new(),
        }
    }

    #[test]
    fn round_trip_yaml() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("p.yaml");
        save_policy_file(&p, &minimal()).unwrap();
        let loaded = load_policy_file(&p).unwrap();
        assert_eq!(loaded.policy.meta.name, "demo");
    }

    #[test]
    fn round_trip_toml() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("p.toml");
        save_policy_file(&p, &minimal()).unwrap();
        let loaded = load_policy_file(&p).unwrap();
        assert_eq!(loaded.policy.meta.name, "demo");
    }
}
