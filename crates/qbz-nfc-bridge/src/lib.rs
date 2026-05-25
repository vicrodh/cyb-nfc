use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResolvedQobuzLink {
    Album(String),
    Track(u64),
    Artist(u64),
    Playlist(u64),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum QbzNfcEvent {
    QobuzUrl {
        url: String,
        resolved: ResolvedQobuzLink,
    },
    RawUid(String),
    RawText(String),
    Unsupported {
        payload: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ResolveError {
    #[error("empty URL")]
    Empty,
    #[error("unsupported scheme or host")]
    UnsupportedScheme,
    #[error("malformed Qobuz URL")]
    Malformed,
    #[error("unknown Qobuz entity type: {0}")]
    UnknownEntity(String),
    #[error("invalid Qobuz ID: {0}")]
    InvalidId(String),
}

pub fn normalize_nfc_url(url: &str) -> Result<QbzNfcEvent, ResolveError> {
    let trimmed = url.trim();
    let resolved = resolve_qobuz_link(trimmed)?;
    Ok(QbzNfcEvent::QobuzUrl {
        url: trimmed.to_string(),
        resolved,
    })
}

pub fn resolve_qobuz_link(url: &str) -> Result<ResolvedQobuzLink, ResolveError> {
    let url = url.trim();
    if url.is_empty() {
        return Err(ResolveError::Empty);
    }

    let path = if let Some(rest) = url.strip_prefix("qobuzapp://") {
        rest
    } else if let Some(rest) = url.strip_prefix("qbz://") {
        rest
    } else if let Some(rest) = strip_web_prefix(url) {
        rest
    } else {
        return Err(ResolveError::UnsupportedScheme);
    };

    let (kind, id) = parse_kind_and_id(path)?;
    match kind.as_str() {
        "album" => Ok(ResolvedQobuzLink::Album(id)),
        "track" => id
            .parse::<u64>()
            .map(ResolvedQobuzLink::Track)
            .map_err(|_| ResolveError::InvalidId(id)),
        "artist" | "interpreter" => id
            .parse::<u64>()
            .map(ResolvedQobuzLink::Artist)
            .map_err(|_| ResolveError::InvalidId(id)),
        "playlist" => id
            .parse::<u64>()
            .map(ResolvedQobuzLink::Playlist)
            .map_err(|_| ResolveError::InvalidId(id)),
        other => Err(ResolveError::UnknownEntity(other.to_string())),
    }
}

pub fn resolved_label(resolved: &ResolvedQobuzLink) -> (&'static str, String) {
    match resolved {
        ResolvedQobuzLink::Album(id) => ("album", id.clone()),
        ResolvedQobuzLink::Track(id) => ("track", id.to_string()),
        ResolvedQobuzLink::Artist(id) => ("artist", id.to_string()),
        ResolvedQobuzLink::Playlist(id) => ("playlist", id.to_string()),
    }
}

fn strip_web_prefix(url: &str) -> Option<&str> {
    let lowered = url.to_ascii_lowercase();
    for prefix in [
        "https://open.qobuz.com/",
        "http://open.qobuz.com/",
        "https://play.qobuz.com/",
        "http://play.qobuz.com/",
    ] {
        if lowered.starts_with(prefix) {
            return Some(&url[prefix.len()..]);
        }
    }
    None
}

fn parse_kind_and_id(path: &str) -> Result<(String, String), ResolveError> {
    let path = path
        .split('?')
        .next()
        .unwrap_or(path)
        .split('#')
        .next()
        .unwrap_or(path)
        .trim_end_matches('/');
    let mut parts = path.splitn(2, '/');
    let kind = parts.next().unwrap_or("").to_ascii_lowercase();
    let id = parts.next().unwrap_or("").to_string();
    if kind.is_empty() || id.is_empty() {
        return Err(ResolveError::Malformed);
    }
    Ok((kind, id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_public_album_urls() {
        assert_eq!(
            resolve_qobuz_link("https://open.qobuz.com/album/syuo0ki3wrd2b").unwrap(),
            ResolvedQobuzLink::Album("syuo0ki3wrd2b".into())
        );
    }

    #[test]
    fn resolves_app_urls() {
        assert_eq!(
            resolve_qobuz_link("qobuzapp://playlist/12345").unwrap(),
            ResolvedQobuzLink::Playlist(12345)
        );
    }

    #[test]
    fn keeps_tags_phone_friendly_by_accepting_web_urls() {
        assert!(normalize_nfc_url("https://play.qobuz.com/track/987").is_ok());
    }
}
