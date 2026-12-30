use std::{
    fs::{DirBuilder, File},
    io::{Read, Write},
    os::unix::fs::DirBuilderExt,
    path::Path,
};

use base64::prelude::*;
use rustix::fs::{AtFlags, Mode, OFlags, open, openat, statat};
use serde_json::{Value, json};
use varlink::{Connection, MethodCall};
use zeroize::Zeroizing;

use crate::Error;

mod legacy;

pub(super) const NAME: &str = "root-secret.cred";
pub(super) const SYSTEMD: SystemdStorage = SystemdStorage {
    socket: "/run/systemd/io.systemd.Credentials",
};

pub(super) struct SystemdStorage<'a> {
    pub(super) socket: &'a str,
}

impl SystemdStorage<'_> {
    pub(super) fn save(&self, path: &Path, seed: &[u8; 32]) -> Result<(), Error> {
        DirBuilder::new().recursive(true).mode(0o700).create(path)?;
        let directory = File::from(open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        match statat(&directory, NAME, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => return Err("root-secret.cred already exists".into()),
            Err(rustix::io::Errno::NOENT) => (),
            Err(error) => return Err(error.into()),
        }
        let encrypted = self.encrypt(seed)?;
        rustix::fs::fchmod(&directory, Mode::from_raw_mode(0o700))?;
        let mut file = File::from(openat(
            &directory,
            NAME,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?);
        let result = (|| {
            file.write_all(encrypted.as_bytes())?;
            file.sync_all()?;
            directory.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            rustix::fs::unlinkat(&directory, NAME, AtFlags::empty())
                .map_err(|_| "initialization failed and the partial file could not be removed")?;
            directory.sync_all()?;
        }
        result
    }

    fn encrypt(&self, seed: &[u8; 32]) -> Result<String, Error> {
        if cfg!(target_os = "linux") && !Path::new(self.socket).try_exists()? {
            return legacy::encrypt(seed);
        }
        self.call(
            "io.systemd.Credentials.Encrypt",
            json!({"name": NAME, "scope": "user", "data": BASE64_STANDARD.encode(seed)}),
            "blob",
        )
    }

    pub(super) fn decrypt(&self, file: File, seed: &mut [u8; 32]) -> Result<(), Error> {
        let mut blob = String::new();
        file.take(1024 * 1024 + 1).read_to_string(&mut blob)?;
        if blob.len() > 1024 * 1024 {
            return Err("systemd credential is too large".into());
        }
        blob.retain(|c| !c.is_ascii_whitespace());
        if cfg!(target_os = "linux") && !Path::new(self.socket).try_exists()? {
            return legacy::decrypt(&blob, seed);
        }
        let data = Zeroizing::new(self.call(
            "io.systemd.Credentials.Decrypt",
            json!({"name": NAME, "scope": "user", "blob": blob}),
            "data",
        )?);
        if BASE64_STANDARD.decode_slice(data.as_bytes(), seed) != Ok(seed.len()) {
            return Err("systemd returned an invalid mission root secret".into());
        }
        Ok(())
    }

    fn call(&self, method: &'static str, params: Value, output: &str) -> Result<String, Error> {
        let connection = Connection::with_address(&format!("unix:{}", self.socket))
            .map_err(|_| "systemd credentials Varlink service unavailable")?;
        let mut reply = MethodCall::<_, Value, varlink::Error>::new(connection, method, params)
            .call()
            .map_err(|_| format!("{method} failed"))?;
        match reply.get_mut(output).map(Value::take) {
            Some(Value::String(value)) if !value.is_empty() => Ok(value),
            _ => Err(format!("{method} returned an invalid response").into()),
        }
    }
}
