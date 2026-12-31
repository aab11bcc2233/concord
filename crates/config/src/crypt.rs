use std::borrow::Cow;
use std::io::BufReader;
use std::sync::RwLock;

use age::armor::ArmoredReader;
use age::{Decryptor, Identity, IdentityFile};
use concord_common::budget::{BudgetExceeded, read_to_vec_bounded};

use crate::error::{ConfigError, Result};

pub const ARMOR_HEADER: &str = "-----BEGIN AGE ENCRYPTED FILE-----";

pub fn is_armored(data: &[u8]) -> bool {
    data.starts_with(ARMOR_HEADER.as_bytes())
}

fn identities(secret_keys: &[&str]) -> Result<Vec<Box<dyn Identity + Send + Sync>>> {
    let mut out = Vec::new();
    for key in secret_keys {
        let file = IdentityFile::from_buffer(BufReader::new(key.as_bytes()))
            .map_err(|err| ConfigError::new(err.to_string()))?;
        let parsed = file
            .into_identities()
            .map_err(|err| ConfigError::new(err.to_string()))?;
        out.extend(parsed);
    }
    Ok(out)
}

/// Generates a fresh age key pair (fork patch, for the host UI's key
/// generation page): `post_quantum` picks ML-KEM768-X25519
/// (`AGE-SECRET-KEY-PQ-1…` / `age1pq1…`), otherwise X25519
/// (`AGE-SECRET-KEY-1…` / `age1…`). Returns (secret, public).
#[allow(deprecated, reason = "X25519 key generation is a supported feature")]
pub fn generate_key_pair(post_quantum: bool) -> (String, String) {
    use age::secrecy::ExposeSecret;
    if post_quantum {
        let identity = age::pq::Identity::generate();
        (
            identity.to_string().expose_secret().to_owned(),
            identity.to_public().to_string(),
        )
    } else {
        let identity = age::x25519::Identity::generate();
        (
            identity.to_string().expose_secret().to_owned(),
            identity.to_public().to_string(),
        )
    }
}

/// The public key for a secret key, either kind (fork patch).
#[allow(deprecated, reason = "X25519 keys are a supported feature")]
pub fn public_key(secret_key: &str) -> Result<String> {
    use std::str::FromStr;
    let key = secret_key.trim();
    if key.starts_with("AGE-SECRET-KEY-PQ-") {
        age::pq::Identity::from_str(key)
            .map(|identity| identity.to_public().to_string())
            .map_err(|err| ConfigError::new(err.to_string()))
    } else {
        age::x25519::Identity::from_str(key)
            .map(|identity| identity.to_public().to_string())
            .map_err(|err| ConfigError::new(err.to_string()))
    }
}

/// Whether a public key parses, either kind (fork patch).
#[allow(deprecated, reason = "X25519 recipients are a supported feature")]
pub fn verify_public_key(public_key: &str) -> Result<()> {
    use std::str::FromStr;
    let key = public_key.trim();
    if key.starts_with("age1pq1") {
        age::pq::Recipient::from_str(key)
            .map(|_| ())
            .map_err(|err| ConfigError::new(err.to_string()))
    } else {
        age::x25519::Recipient::from_str(key)
            .map(|_| ())
            .map_err(|err| ConfigError::new(err.to_string()))
    }
}

pub fn verify_secret_key(secret_key: &str) -> Result<()> {
    identities(&[secret_key]).map(|_| ())
}

/// The host-supplied global age secret key (fork patch, matching mihomo's
/// `SetGlobalSecretKeys`): decrypts an armored profile and any provider
/// whose own `age-secret-key` is unset, so the key lives in the host app
/// instead of the profile file. Memory only, never persisted.
static GLOBAL_AGE_SECRET_KEY: RwLock<Option<String>> = RwLock::new(None);

fn key_kind(key: &str) -> &'static str {
    if key.contains("AGE-SECRET-KEY-PQ-") {
        "post-quantum"
    } else {
        "x25519"
    }
}

/// Sets or clears (`None`, or an empty string) the global key. A malformed
/// key is refused and the previous one stays in force.
pub fn set_global_age_secret_key(key: Option<&str>) -> Result<()> {
    let key = key.filter(|key| !key.trim().is_empty());
    if let Some(key) = key {
        verify_secret_key(key)?;
    }
    let mut slot = concord_common::sync::write(&GLOBAL_AGE_SECRET_KEY);
    *slot = key.map(str::to_owned);
    match key {
        Some(key) => tracing::info!(
            "[Age] global secret key set ({}), profile and provider decryption fall back to it",
            key_kind(key)
        ),
        None => tracing::info!("[Age] global secret key cleared"),
    }
    Ok(())
}

fn global_age_secret_key() -> Option<String> {
    concord_common::sync::read(&GLOBAL_AGE_SECRET_KEY).clone()
}

pub fn decrypt_bytes_bounded<'a>(
    data: &'a [u8],
    secret_keys: &[&str],
    limit: u64,
) -> Result<Cow<'a, [u8]>> {
    if !is_armored(data) {
        let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if len > limit {
            let exceeded = BudgetExceeded {
                limit,
                attempted: len,
            };
            return Err(ConfigError::from_source(exceeded));
        }
        return Ok(Cow::Borrowed(data));
    }
    // No key of its own: fall back to the host's global key, if any.
    let global = if secret_keys.is_empty() {
        global_age_secret_key()
    } else {
        None
    };
    let global_slice;
    let secret_keys: &[&str] = match &global {
        Some(key) => {
            tracing::info!(
                "[Age] decrypting with the global secret key ({})",
                key_kind(key)
            );
            global_slice = [key.as_str()];
            &global_slice
        }
        None => secret_keys,
    };
    // A host may append plaintext sections after the armor end marker
    // (fork patch: the CMFA adapter appends its mitm: module section to
    // the profile file). Split them off, decrypt the armor, and append
    // the trailing text to the plaintext so the merged YAML parses.
    const ARMOR_END: &[u8] = b"-----END AGE ENCRYPTED FILE-----";
    let (armored, trailing) = match data
        .windows(ARMOR_END.len())
        .position(|window| window == ARMOR_END)
    {
        Some(end) => {
            let split = end + ARMOR_END.len();
            let rest = data.get(split..).unwrap_or(&[]);
            let rest = rest
                .strip_prefix(b"\r\n")
                .or_else(|| rest.strip_prefix(b"\n"))
                .unwrap_or(rest);
            if rest.iter().all(|byte| byte.is_ascii_whitespace()) {
                (data, &[][..])
            } else {
                (data.get(..split).unwrap_or(data), rest)
            }
        }
        None => (data, &[][..]),
    };
    let identities = identities(secret_keys)?;
    let decryptor = Decryptor::new_buffered(ArmoredReader::new(armored))
        .map_err(|err| ConfigError::new(err.to_string()))?;
    let reader = decryptor
        .decrypt(
            identities
                .iter()
                .map(|identity| identity.as_ref() as &dyn Identity),
        )
        .map_err(|err| ConfigError::new(err.to_string()))?;
    let mut plain = read_to_vec_bounded(reader, limit).map_err(|err| {
        if let Some(exceeded) = BudgetExceeded::from_io(&err) {
            ConfigError::from_source(exceeded)
        } else {
            ConfigError::from_source(err)
        }
    })?;
    if !trailing.is_empty() {
        tracing::info!(
            "[Age] appended {} bytes of plaintext after the armor end marker",
            trailing.len()
        );
        if !plain.ends_with(b"\n") {
            plain.push(b'\n');
        }
        plain.extend_from_slice(trailing);
    }
    Ok(Cow::Owned(plain))
}

/// For a profile, the user's own file, which has no size limit; a downloaded resource takes
/// [`decrypt_config_bounded`].
pub fn decrypt_config<'a>(data: &'a [u8], secret_keys: &[&str]) -> Result<Cow<'a, [u8]>> {
    decrypt_config_bounded(data, secret_keys, u64::MAX)
}

pub fn decrypt_config_bounded<'a>(
    data: &'a [u8],
    secret_keys: &[&str],
    limit: u64,
) -> Result<Cow<'a, [u8]>> {
    decrypt_bytes_bounded(data, secret_keys, limit)
        .map_err(|err| err.prefixed("decrypt config error: "))
}

#[cfg(test)]
#[allow(
    deprecated,
    reason = "the tests encrypt to X25519, which age deprecates"
)]
mod tests {
    use super::*;
    use age::secrecy::ExposeSecret;
    use age::x25519;

    #[test]
    fn a_post_quantum_key_round_trips() {
        let identity = age::pq::Identity::generate();
        let secret = identity.to_string();
        assert!(secret.expose_secret().starts_with("AGE-SECRET-KEY-PQ-1"));
        verify_secret_key(secret.expose_secret()).unwrap();
        let armored = age::encrypt_and_armor(&identity.to_public(), b"proxies: []\n").unwrap();
        let plain = decrypt_config(armored.as_bytes(), &[secret.expose_secret()]).unwrap();
        assert_eq!(&*plain, b"proxies: []\n");
    }

    #[test]
    fn the_global_key_decrypts_when_no_key_is_given() {
        let identity = age::pq::Identity::generate();
        let secret = identity.to_string();
        let armored = age::encrypt_and_armor(&identity.to_public(), b"proxies: []\n").unwrap();
        set_global_age_secret_key(Some(secret.expose_secret())).unwrap();
        let plain = decrypt_config(armored.as_bytes(), &[]).unwrap();
        assert_eq!(&*plain, b"proxies: []\n");
        // A malformed key is refused and the previous one stays.
        assert!(set_global_age_secret_key(Some("not a key")).is_err());
        assert!(decrypt_config(armored.as_bytes(), &[]).is_ok());
        set_global_age_secret_key(None).unwrap();
        assert!(decrypt_config(armored.as_bytes(), &[]).is_err());
    }

    #[test]
    fn a_lowercased_secret_key_is_rejected() {
        let secret = x25519::Identity::generate().to_string();
        verify_secret_key(secret.expose_secret()).unwrap();
        assert!(verify_secret_key(&secret.expose_secret().to_ascii_lowercase()).is_err());
    }

    #[test]
    fn armored_input_round_trips_and_plain_input_passes_through() {
        let identity = x25519::Identity::generate();
        let secret = identity.to_string();
        let armored = age::encrypt_and_armor(&identity.to_public(), b"proxies: []\n").unwrap();
        assert!(is_armored(armored.as_bytes()));
        let plain = decrypt_config(armored.as_bytes(), &[secret.expose_secret()]).unwrap();
        assert_eq!(&*plain, b"proxies: []\n");
        let untouched = decrypt_config(b"mode: rule\n", &[]).unwrap();
        assert!(matches!(untouched, Cow::Borrowed(_)));
        assert!(decrypt_config(armored.as_bytes(), &[]).is_err());
        assert!(verify_secret_key("not a key").is_err());
    }

    #[test]
    fn a_profile_has_no_size_limit() {
        let profile = vec![b'#'; concord_common::budget::DEFAULT_RESOURCE_LIMIT as usize + 1];
        assert_eq!(decrypt_config(&profile, &[]).unwrap().len(), profile.len());
    }

    #[test]
    fn plaintext_appended_after_the_armor_end_marker_is_kept() {
        let identity = age::pq::Identity::generate();
        let secret = identity.to_string();
        let armored = age::encrypt_and_armor(&identity.to_public(), b"mode: rule\n").unwrap();
        let merged = format!("{armored}mitm:\n  enable: true\n");
        let plain = decrypt_config(merged.as_bytes(), &[secret.expose_secret()]).unwrap();
        assert_eq!(&*plain, b"mode: rule\nmitm:\n  enable: true\n");
    }

    #[test]
    fn generated_key_pairs_round_trip_both_kinds() {
        for post_quantum in [false, true] {
            let (secret, public) = generate_key_pair(post_quantum);
            verify_secret_key(&secret).unwrap();
            verify_public_key(&public).unwrap();
            assert_eq!(public_key(&secret).unwrap(), public);
            use std::str::FromStr;
            let armored = if post_quantum {
                age::encrypt_and_armor(
                    &age::pq::Recipient::from_str(&public).unwrap(),
                    b"proxies: []\n",
                )
            } else {
                age::encrypt_and_armor(
                    &age::x25519::Recipient::from_str(&public).unwrap(),
                    b"proxies: []\n",
                )
            }
            .unwrap();
            let plain = decrypt_config(armored.as_bytes(), &[&secret]).unwrap();
            assert_eq!(&*plain, b"proxies: []\n");
        }
        assert!(public_key("AGE-SECRET-KEY-1invalid").is_err());
        assert!(verify_public_key("age1invalid").is_err());
    }

    #[test]
    fn decrypt_bytes_bounded_enforces_plaintext_limit() {
        let identity = x25519::Identity::generate();
        let secret = identity.to_string();
        let payload = vec![b'a'; 4096];
        let armored = age::encrypt_and_armor(&identity.to_public(), &payload).unwrap();
        let ok =
            decrypt_bytes_bounded(armored.as_bytes(), &[secret.expose_secret()], 4096).unwrap();
        assert_eq!(ok.len(), 4096);
        let err = decrypt_config_bounded(armored.as_bytes(), &[secret.expose_secret()], 1024)
            .unwrap_err();
        assert!(err.message().contains("length limit exceeded"), "{err:?}");
        assert!(err.message().contains("1024"), "{err:?}");
        assert_eq!(
            std::error::Error::source(&err)
                .and_then(|s| s.downcast_ref::<BudgetExceeded>())
                .map(|b| b.limit),
            Some(1024)
        );

        let plain_err = decrypt_config_bounded(&payload, &[], 1024).unwrap_err();
        assert!(plain_err.message().contains("1024"), "{plain_err:?}");
        assert_eq!(
            std::error::Error::source(&plain_err)
                .and_then(|s| s.downcast_ref::<BudgetExceeded>())
                .map(|b| b.limit),
            Some(1024)
        );
    }
}
