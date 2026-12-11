//! The `iv` prefix, which says which key sealed a row.
//!
//! Upstream packs a key layer into the `iv` column (app.js:3947-3953) so a row
//! can be routed to the right key before any decryption is attempted:
//!
//! | `iv`                        | layer                                        |
//! |-----------------------------|----------------------------------------------|
//! | `plaintext`                 | not encrypted at all (legacy/unencrypted channel) |
//! | `<base64>`                  | server key, epoch 0                          |
//! | `e<n>:<base64>`             | server key, epoch `n` (rotated after a kick) |
//! | `x:<base64>`                | key-exchange key `kx` (seals key events)     |
//! | `c<v>:<base64>`             | private channel key, version `v`             |
//! | `c<v>.<kid>:<base64>`       | private channel key, version `v`, key id `kid` |
//!
//! Decoding this is not optional: reading `iv` as plain base64 works for the
//! common case and then breaks the moment a server rotates a key or a channel
//! has its own.

/// Which key sealed a row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Layer {
    /// Legacy rows written before channels could be encrypted: `iv = "plaintext"`,
    /// `ct` = plain JSON. No key involved.
    Plaintext,
    /// Server key at `epoch`. `0` is the common case and carries no prefix.
    Epoch { epoch: u32, iv: String },
    /// The key-exchange key `kx`, used for key-rotation events (`x:`).
    KeyExchange { iv: String },
    /// A private channel's own key (`c<v>:` / `c<v>.<kid>:`).
    Channel {
        version: u32,
        key_id: Option<String>,
        iv: String,
    },
}

impl Layer {
    /// The bare nonce, with any prefix removed.
    pub fn iv(&self) -> Option<&str> {
        match self {
            Layer::Plaintext => None,
            Layer::Epoch { iv, .. } | Layer::KeyExchange { iv } | Layer::Channel { iv, .. } => {
                Some(iv)
            }
        }
    }

    /// True when the row needs no key at all.
    pub fn is_plaintext(&self) -> bool {
        matches!(self, Layer::Plaintext)
    }

    /// True when this is the un-prefixed, epoch-0 server key.
    pub fn is_base_epoch(&self) -> bool {
        matches!(self, Layer::Epoch { epoch: 0, .. })
    }
}

/// Port of upstream's `layerOf`. Junk is read as epoch 0, because that is what
/// the browser does and a stricter parser would start rejecting rows it accepts.
pub fn parse(iv: &str) -> Layer {
    if iv == "plaintext" {
        return Layer::Plaintext;
    }

    if let Some(rest) = iv.strip_prefix("x:") {
        return Layer::KeyExchange {
            iv: rest.to_string(),
        };
    }

    if let Some(rest) = iv.strip_prefix('c') {
        // c<version>[:.<kid>]:<iv>
        if let Some((head, body)) = rest.split_once(':') {
            let (ver, kid) = match head.split_once('.') {
                Some((v, k)) => (v, Some(k)),
                None => (head, None),
            };
            if let Ok(version) = ver.parse::<u32>() {
                let valid_kid = kid
                    .map(|k| {
                        (4..=40).contains(&k.len())
                            && k.chars()
                                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                    })
                    .unwrap_or(true);
                if valid_kid {
                    return Layer::Channel {
                        version,
                        key_id: kid.map(str::to_string),
                        iv: body.to_string(),
                    };
                }
            }
        }
    }

    if let Some(rest) = iv.strip_prefix('e') {
        if let Some((num, body)) = rest.split_once(':') {
            if let Ok(epoch) = num.parse::<u32>() {
                return Layer::Epoch {
                    epoch,
                    iv: body.to_string(),
                };
            }
        }
    }

    Layer::Epoch {
        epoch: 0,
        iv: iv.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_rows_have_no_prefix() {
        let l = parse("AbCdEf-_123");
        assert_eq!(
            l,
            Layer::Epoch {
                epoch: 0,
                iv: "AbCdEf-_123".into()
            }
        );
        assert!(l.is_base_epoch());
        assert_eq!(l.iv(), Some("AbCdEf-_123"));
    }

    #[test]
    fn plaintext_is_recognised() {
        assert!(parse("plaintext").is_plaintext());
        assert_eq!(parse("plaintext").iv(), None);
    }

    #[test]
    fn epoch_prefix_is_stripped() {
        let l = parse("e7:noncehere");
        assert_eq!(
            l,
            Layer::Epoch {
                epoch: 7,
                iv: "noncehere".into()
            }
        );
        assert!(!l.is_base_epoch());
    }

    #[test]
    fn key_exchange_is_recognised() {
        let l = parse("x:nonce");
        assert_eq!(
            l,
            Layer::KeyExchange {
                iv: "nonce".into()
            }
        );
    }

    #[test]
    fn channel_layer_parses_with_and_without_key_id() {
        assert_eq!(
            parse("c2:nonce"),
            Layer::Channel {
                version: 2,
                key_id: None,
                iv: "nonce".into()
            }
        );
        assert_eq!(
            parse("c12.abcd1234:nonce"),
            Layer::Channel {
                version: 12,
                key_id: Some("abcd1234".into()),
                iv: "nonce".into()
            }
        );
    }

    #[test]
    fn junk_falls_back_to_epoch_zero_like_the_browser() {
        // Not `c1:` because "c" with no digits is not a channel layer.
        assert_eq!(
            parse("cX:nonce"),
            Layer::Epoch {
                epoch: 0,
                iv: "cX:nonce".into()
            }
        );
        // An out-of-range key id is rejected the same way.
        assert_eq!(
            parse("c1.ab:nonce"),
            Layer::Epoch {
                epoch: 0,
                iv: "c1.ab:nonce".into()
            }
        );
    }
}
