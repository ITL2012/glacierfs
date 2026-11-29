use crate::{Error, Result};
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

const LOGICAL_ESCAPE: &str = "~gpk-path-v1~";
const PATH_BYTES_PREFIX: &str = "\0gpk-path-v1:";

#[cfg(unix)]
fn os_bytes(value: &OsStr) -> Result<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    Ok(value.as_bytes().to_vec())
}

#[cfg(not(unix))]
fn os_bytes(value: &OsStr) -> Result<Vec<u8>> {
    value
        .to_str()
        .map(|text| text.as_bytes().to_vec())
        .ok_or_else(|| {
            Error::Unsupported("non-Unicode paths require the Unix byte-path policy".into())
        })
}

#[cfg(unix)]
fn os_from_bytes(bytes: Vec<u8>) -> Result<OsString> {
    use std::os::unix::ffi::OsStringExt;
    Ok(OsString::from_vec(bytes))
}

#[cfg(not(unix))]
fn os_from_bytes(bytes: Vec<u8>) -> Result<OsString> {
    String::from_utf8(bytes).map(OsString::from).map_err(|_| {
        Error::Unsupported("non-Unicode paths require the Unix byte-path policy".into())
    })
}

fn encode_component(value: &OsStr) -> Result<String> {
    let bytes = os_bytes(value)?;
    let text = value.to_str();
    if text.is_some_and(|text| !text.starts_with(LOGICAL_ESCAPE))
        && !bytes.contains(&0)
        && !bytes.contains(&b'/')
    {
        return Ok(text.expect("checked UTF-8").to_string());
    }
    Ok(format!("{LOGICAL_ESCAPE}{}", hex::encode(bytes)))
}

fn decode_component(value: &str) -> Result<OsString> {
    let Some(encoded) = value.strip_prefix(LOGICAL_ESCAPE) else {
        return Ok(OsString::from(value));
    };
    let bytes = hex::decode(encoded).map_err(|_| Error::InvalidPath(PathBuf::from(value)))?;
    if encode_component(&os_from_bytes(bytes.clone())?)? != value {
        return Err(Error::InvalidPath(PathBuf::from(value)));
    }
    os_from_bytes(bytes)
}

pub fn encode_logical_path(relative: &Path) -> Result<String> {
    let mut components = Vec::new();
    for component in relative.components() {
        let Component::Normal(value) = component else {
            return Err(Error::InvalidPath(relative.to_path_buf()));
        };
        components.push(encode_component(value)?);
    }
    let encoded = components.join("/");
    crate::catalog::validate_logical_path(&encoded)?;
    Ok(encoded)
}

pub fn decode_logical_path(logical: &str) -> Result<PathBuf> {
    let components = crate::catalog::validate_logical_path(logical)?;
    let mut decoded = PathBuf::new();
    for component in components {
        decoded.push(decode_component(&component)?);
    }
    if encode_logical_path(&decoded)? != logical {
        return Err(Error::InvalidPath(PathBuf::from(logical)));
    }
    Ok(decoded)
}

fn encode_path(path: &Path) -> Result<String> {
    if let Some(text) = path.as_os_str().to_str() {
        return Ok(text.to_string());
    }
    Ok(format!(
        "{PATH_BYTES_PREFIX}{}",
        hex::encode(os_bytes(path.as_os_str())?)
    ))
}

fn decode_path(value: &str) -> Result<PathBuf> {
    let Some(encoded) = value.strip_prefix(PATH_BYTES_PREFIX) else {
        return Ok(PathBuf::from(value));
    };
    let bytes = hex::decode(encoded).map_err(|_| Error::InvalidPath(PathBuf::from(value)))?;
    if bytes.is_empty() || String::from_utf8(bytes.clone()).is_ok() {
        return Err(Error::Integrity(
            "non-canonical encoded filesystem path".into(),
        ));
    }
    #[cfg(not(unix))]
    return Err(Error::Unsupported(
        "non-Unicode paths cannot be restored on this platform".into(),
    ));
    #[cfg(unix)]
    Ok(PathBuf::from(os_from_bytes(bytes)?))
}

pub mod pathbuf_serde {
    use serde::Deserialize as _;
    pub fn serialize<S>(path: &std::path::Path, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&super::encode_path(path).map_err(serde::ser::Error::custom)?)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<std::path::PathBuf, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        super::decode_path(&value).map_err(serde::de::Error::custom)
    }
}

pub mod pathbuf_option_serde {
    use serde::Deserialize as _;
    pub fn serialize<S>(path: &Option<std::path::PathBuf>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match path {
            Some(path) => serializer
                .serialize_some(&super::encode_path(path).map_err(serde::ser::Error::custom)?),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<std::path::PathBuf>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = Option::<String>::deserialize(deserializer)?;
        value
            .as_deref()
            .map(super::decode_path)
            .transpose()
            .map_err(serde::de::Error::custom)
    }
}

pub mod pathbuf_vec_serde {
    use serde::Deserialize as _;
    pub fn serialize<S>(paths: &[std::path::PathBuf], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let encoded = paths
            .iter()
            .map(|path| super::encode_path(path))
            .collect::<super::Result<Vec<_>>>()
            .map_err(serde::ser::Error::custom)?;
        serializer.collect_seq(encoded)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<std::path::PathBuf>, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let values = Vec::<String>::deserialize(deserializer)?;
        values
            .iter()
            .map(|value| super::decode_path(value))
            .collect::<super::Result<Vec<_>>>()
            .map_err(serde::de::Error::custom)
    }
}
