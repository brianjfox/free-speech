//! The server's keys and standing values, kept in a state directory.
//!
//! Everything here is created on first start and reused afterward, so
//! that the contact record a customer has stored keeps working across
//! restarts. Files that hold secrets are created readable by their owner
//! only.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use fsp_link::direct::Certificate;

/// What the state directory holds.
pub struct State {
    /// The continuity secret key (Ed25519).
    pub continuity_secret: [u8; 32],
    /// The standing DTLS certificate.
    pub certificate: Certificate,
    /// The knock value published in the contact record.
    pub knock: [u8; 16],
    dir: PathBuf,
}

fn write_secret(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

pub(crate) fn load_or_create<const N: usize>(path: &Path) -> io::Result<[u8; N]> {
    match fs::read(path) {
        Ok(bytes) => bytes.try_into().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} has the wrong length", path.display()),
            )
        }),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut bytes = [0u8; N];
            getrandom::fill(&mut bytes).map_err(io::Error::other)?;
            write_secret(path, &bytes)?;
            Ok(bytes)
        }
        Err(e) => Err(e),
    }
}

impl State {
    /// Opens a state directory, creating it and anything missing from it.
    pub fn open(dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        let continuity_secret = load_or_create(&dir.join("continuity.key"))?;
        let knock = load_or_create(&dir.join("knock"))?;
        let (cert_path, key_path) = (dir.join("dtls-cert.der"), dir.join("dtls-key.der"));
        let certificate = match (fs::read(&cert_path), fs::read(&key_path)) {
            (Ok(cert), Ok(key)) => Certificate::from_der(cert, key),
            (Err(a), Err(b))
                if a.kind() == io::ErrorKind::NotFound && b.kind() == io::ErrorKind::NotFound =>
            {
                let certificate = Certificate::generate().map_err(io::Error::other)?;
                write_secret(&key_path, certificate.private_key_der())?;
                write_secret(&cert_path, certificate.certificate_der())?;
                certificate
            }
            // One file without the other, or a file that cannot be read.
            // Making a new certificate would silently strand every
            // customer that holds the old contact record.
            (a, b) => {
                return Err(a.err().or(b.err()).unwrap_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "certificate files are incomplete",
                    )
                }));
            }
        };
        Ok(Self {
            continuity_secret,
            certificate,
            knock,
            dir: dir.to_owned(),
        })
    }

    /// The directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).unwrap();
        std::env::temp_dir().join(format!(
            "peddlerd-test-{name}-{}",
            u64::from_le_bytes(nonce)
        ))
    }

    #[test]
    fn state_is_created_once_and_reused() {
        let dir = temp_dir("reuse");
        let first = State::open(&dir).unwrap();
        let second = State::open(&dir).unwrap();
        assert_eq!(first.continuity_secret, second.continuity_secret);
        assert_eq!(first.knock, second.knock);
        assert_eq!(
            first.certificate.fingerprint(),
            second.certificate.fingerprint()
        );
        assert_ne!(first.continuity_secret, [0; 32]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for name in ["continuity.key", "knock", "dtls-key.der", "dtls-cert.der"] {
                let mode = fs::metadata(dir.join(name)).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600, "{name}");
            }
            let mode = fs::metadata(&dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_damaged_state_directory_is_an_error_not_a_fresh_start() {
        let dir = temp_dir("damaged");
        State::open(&dir).unwrap();
        fs::remove_file(dir.join("dtls-key.der")).unwrap();
        assert!(State::open(&dir).is_err());
        fs::write(dir.join("continuity.key"), b"short").unwrap();
        assert!(State::open(&dir).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
