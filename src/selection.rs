//! Optional, ordered include/exclude selection with efficient prefix lookup.

use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct Selection {
    base_paths: BTreeSet<String>,
    default_include: bool,
    rules: Vec<SelectionRule>,
    pub source_root: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Include,
    Exclude,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelectionRule {
    pub action: RuleAction,
    pub pattern: String,
}

#[derive(Debug, Clone, Default)]
pub struct RuleSet {
    pub source_root: Option<PathBuf>,
    pub default_include: Option<bool>,
    pub rules: Vec<SelectionRule>,
}

#[derive(Debug, Serialize, Deserialize)]
struct JsonRules {
    #[serde(default = "json_version")]
    version: u32,
    #[serde(default)]
    root: Option<PathBuf>,
    #[serde(default)]
    default_include: Option<bool>,
    rules: Vec<SelectionRule>,
}

fn json_version() -> u32 {
    1
}

impl Default for Selection {
    fn default() -> Self {
        Self {
            base_paths: BTreeSet::new(),
            default_include: true,
            rules: Vec::new(),
            source_root: None,
        }
    }
}

impl Selection {
    #[must_use]
    pub fn from_decider(decider: &crate::decider::DeciderSelection) -> Self {
        Self {
            base_paths: decider
                .include
                .iter()
                .map(|entry| normalize_prefix(&entry.path.to_string_lossy()))
                .collect(),
            default_include: false,
            rules: Vec::new(),
            source_root: Some(decider.source_root.clone()),
        }
    }

    pub fn apply(&mut self, rules: RuleSet) -> Result<()> {
        if rules.source_root.is_some() {
            if self.source_root.is_some() && self.source_root != rules.source_root {
                return Err(Error::UnsafeOperation(
                    "selection sources declare different roots".into(),
                ));
            }
            self.source_root = rules.source_root;
        }
        if let Some(default) = rules.default_include {
            self.default_include = default;
        } else if self.source_root.is_none()
            && self.base_paths.is_empty()
            && rules
                .rules
                .iter()
                .any(|rule| rule.action == RuleAction::Include)
        {
            self.default_include = false;
        }
        for rule in rules.rules {
            validate_pattern(&rule.pattern)?;
            self.rules.push(rule);
        }
        Ok(())
    }

    #[must_use]
    pub fn includes(&self, logical_path: &str) -> bool {
        let base = if self.base_paths.is_empty() {
            self.default_include
        } else {
            prefix_set_contains(&self.base_paths, logical_path)
        };
        for rule in self.rules.iter().rev() {
            if rule_matches(rule, logical_path) {
                return rule.action == RuleAction::Include;
            }
        }
        base
    }

    pub fn validate_root(&self, source: &Path) -> Result<()> {
        let Some(expected) = &self.source_root else {
            return Ok(());
        };
        let actual = source.canonicalize().map_err(|e| Error::io(source, e))?;
        let expected = expected
            .canonicalize()
            .map_err(|e| Error::io(expected, e))?;
        if actual != expected {
            return Err(Error::UnsafeOperation(format!(
                "selection root {} does not match source {}",
                expected.display(),
                actual.display()
            )));
        }
        Ok(())
    }
}

impl RuleSet {
    pub fn from_path(path: &Path, action: RuleAction) -> Result<Self> {
        match path.extension().and_then(|extension| extension.to_str()) {
            Some("json") => Self::from_json(path),
            Some("csv") => Self::from_csv(path, action),
            _ => Self::from_text(path, action),
        }
    }

    pub fn from_text(path: &Path, action: RuleAction) -> Result<Self> {
        let text = fs::read_to_string(path).map_err(|e| Error::io(path, e))?;
        let mut rules = Vec::new();
        for (line_number, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (action_override, pattern) = parse_line(line, action)?;
            validate_pattern(&pattern).map_err(|error| {
                Error::Configuration(format!("{}:{}: {error}", path.display(), line_number + 1))
            })?;
            rules.push(SelectionRule {
                action: action_override,
                pattern,
            });
        }
        Ok(Self {
            rules,
            ..Self::default()
        })
    }

    fn from_csv(path: &Path, action: RuleAction) -> Result<Self> {
        let text = fs::read_to_string(path).map_err(|e| Error::io(path, e))?;
        let mut rules = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split(',').map(str::trim).collect();
            if fields.len() != 2 {
                return Err(Error::Configuration(format!(
                    "{}:{}: expected action,pattern",
                    path.display(),
                    index + 1
                )));
            }
            if index == 0 && fields[0].eq_ignore_ascii_case("action") {
                continue;
            }
            let action = match fields[0].to_ascii_lowercase().as_str() {
                "include" | "+" | "include-list" => RuleAction::Include,
                "exclude" | "-" | "exclude-list" => RuleAction::Exclude,
                "" => action,
                other => {
                    return Err(Error::Configuration(format!(
                        "unknown selection action {other:?}"
                    )));
                }
            };
            rules.push(SelectionRule {
                action,
                pattern: fields[1].to_string(),
            });
        }
        Self::from_rules(rules)
    }

    fn from_json(path: &Path) -> Result<Self> {
        let bytes = fs::read(path).map_err(|e| Error::io(path, e))?;
        let value: serde_json::Value = serde_json::from_slice(&bytes)?;
        if let Some(entries) = value.as_array() {
            let rules = entries
                .iter()
                .map(|entry| {
                    entry.as_str().map(|pattern| SelectionRule {
                        action: RuleAction::Include,
                        pattern: pattern.to_string(),
                    })
                })
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| {
                    Error::Configuration("JSON include-list must contain strings".into())
                })?;
            return Self::from_rules(rules);
        }
        let parsed: JsonRules = serde_json::from_value(value)?;
        if parsed.version != 1 {
            return Err(Error::Unsupported(format!(
                "selection JSON version {}",
                parsed.version
            )));
        }
        Ok(Self {
            source_root: parsed.root,
            default_include: parsed.default_include,
            rules: parsed.rules,
        })
    }

    fn from_rules(rules: Vec<SelectionRule>) -> Result<Self> {
        for rule in &rules {
            validate_pattern(&rule.pattern)?;
        }
        Ok(Self {
            rules,
            ..Self::default()
        })
    }
}

pub fn inline_rule(action: RuleAction, pattern: &str) -> Result<SelectionRule> {
    validate_pattern(pattern)?;
    Ok(SelectionRule {
        action,
        pattern: pattern.to_string(),
    })
}

fn parse_line(line: &str, default: RuleAction) -> Result<(RuleAction, String)> {
    let (action, rest) = match line.as_bytes().first() {
        Some(b'+') => (RuleAction::Include, &line[1..]),
        Some(b'-') | Some(b'!') => (RuleAction::Exclude, &line[1..]),
        Some(b'\\') => (default, line),
        _ => (default, line),
    };
    let pattern = if let Some(stripped) = rest.strip_prefix('\\') {
        stripped
    } else {
        rest
    };
    Ok((action, pattern.trim().to_string()))
}

fn validate_pattern(pattern: &str) -> Result<()> {
    if pattern.is_empty()
        || pattern.len() > crate::catalog::MAX_PATH_BYTES
        || pattern.contains('\0')
    {
        return Err(Error::InvalidPath(PathBuf::from(pattern)));
    }
    if pattern == "." || pattern == "**" || pattern == "**/*" {
        return Ok(());
    }
    let plain = pattern.replace(['*', '?'], "x");
    crate::catalog::validate_logical_path(&plain)
        .map(|_| ())
        .map_err(|_| Error::InvalidPath(PathBuf::from(pattern)))
}

fn normalize_prefix(value: &str) -> String {
    let value = value.replace('\\', "/");
    if value == "." {
        value
    } else {
        value.trim_matches('/').to_string()
    }
}

pub fn prefix_set_contains(paths: &BTreeSet<String>, logical_path: &str) -> bool {
    if paths.contains(".") {
        return true;
    }
    paths
        .range(..=logical_path.to_string())
        .next_back()
        .is_some_and(|prefix| {
            logical_path == prefix
                || logical_path
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
}

fn rule_matches(rule: &SelectionRule, logical_path: &str) -> bool {
    let pattern = normalize_prefix(&rule.pattern);
    if !pattern.contains(['*', '?']) {
        return logical_path == pattern
            || logical_path
                .strip_prefix(&pattern)
                .is_some_and(|rest| rest.starts_with('/'));
    }
    wildcard_match(&pattern, logical_path)
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    fn inner(
        pattern: &[u8],
        text: &[u8],
        p: usize,
        t: usize,
        memo: &mut BTreeMap<(usize, usize), bool>,
    ) -> bool {
        if let Some(result) = memo.get(&(p, t)) {
            return *result;
        }
        let result = if p == pattern.len() {
            t == text.len()
        } else {
            match pattern[p] {
                b'*' if p + 1 < pattern.len() && pattern[p + 1] == b'*' => {
                    let next = p + 2;
                    inner(pattern, text, next, t, memo)
                        || (t < text.len()
                            && (text[t] == b'/' && inner(pattern, text, next, t + 1, memo)
                                || inner(pattern, text, p, t + 1, memo)))
                }
                b'*' => {
                    inner(pattern, text, p + 1, t, memo)
                        || (t < text.len()
                            && text[t] != b'/'
                            && inner(pattern, text, p, t + 1, memo))
                }
                b'?' => {
                    t < text.len() && text[t] != b'/' && inner(pattern, text, p + 1, t + 1, memo)
                }
                byte => {
                    t < text.len() && text[t] == byte && inner(pattern, text, p + 1, t + 1, memo)
                }
            }
        };
        memo.insert((p, t), result);
        result
    }
    inner(
        pattern.as_bytes(),
        text.as_bytes(),
        0,
        0,
        &mut BTreeMap::new(),
    )
}
