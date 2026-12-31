use serde_json::json;

use super::*;

impl Ledger {
    fn current(&self, label: &str) -> Result<(Id, Uuid, Status, Vec<u8>), Error> {
        let read = self.db.begin_read()?;
        let id = read
            .open_table(LABELS)?
            .get(label)?
            .ok_or(Error::UnknownNode)?
            .value()
            .0;
        let operations = read.open_table(OPERATIONS)?;
        let row = operations
            .get(id)?
            .ok_or(Error::InvalidLedger("missing operation"))?;
        let (serial, hash, bytes, status) = row.value();
        if self.digest(bytes) != hash
            || request::decode(bytes)?.node() != label
            || read.open_table(SERIALS)?.get(serial)?.map(|v| v.value()) != Some(id)
        {
            return Err(Error::InvalidLedger("request or serial mismatch"));
        }
        Ok((
            id,
            Uuid::from_bytes(serial),
            Status::decode(status)?,
            bytes.to_vec(),
        ))
    }

    pub(in crate::mission) fn describe(&self, label: &str, json: bool) -> Result<String, Error> {
        let (_, serial, status, bytes) = self.current(label)?;
        let request = request::decode(&bytes)?;
        let grants = request::format_grants(&request);
        let recovery = self.has_recovery(serial)?
            && match Pending::open(&self.directory)? {
                Some(dir) => dir.file(serial)?.is_some(),
                None => false,
            };
        let identity = match status {
            Status::Abandoned(Some((node, _)))
            | Status::Staging { node, .. }
            | Status::Issued { node, .. }
            | Status::Exported { node, .. } => {
                Some(node.iter().map(|b| format!("{b:02x}")).collect::<String>())
            }
            _ => None,
        };
        let action = match status {
            Status::Reserved => "Retry mission issue.",
            Status::Generating => "Investigate the interruption before mission abandon.",
            Status::Staging { .. } if !recovery => {
                "Restore the recovery copy or review before mission abandon."
            }
            Status::Staging { .. } => "Retry mission issue with systemd.",
            Status::Issued { .. } | Status::Exported { .. } if recovery => {
                "Retry mission issue to verify or recover the original export."
            }
            Status::Issued { .. } | Status::Exported { .. } => {
                "Verify the original export with mission issue. Restore a missing export from backup."
            }
            Status::Abandoned(_) => "Use a fresh output path for a new authorized request.",
        };
        let control = request.control_authority();
        if json {
            return Ok(format!(
                "{}\n",
                json!({
                    "node": label,
                    "serial": serial.to_string(),
                    "status": status.to_string(),
                    "identity": identity,
                    "grants": grants,
                    "control_authority": control,
                    "recovery_copy_present": recovery,
                    "action": action,
                })
            ));
        }
        Ok(format!(
            "{label} (serial {serial}): {status}\nIdentity: {}\nGrants: {}\nControl authority: {control}\nRecovery copy present: {recovery}\n{action}\n",
            identity.as_deref().unwrap_or("unknown"),
            grants.join(" ")
        ))
    }

    pub(in crate::mission) fn abandon(&self, label: &str, serial: Uuid) -> Result<(), Error> {
        let (id, current, ..) = self.current(label)?;
        if serial != current {
            return Err(Error::WrongSerial);
        }
        self.update(id, Event::Abandon)?;
        tracing::info!(%serial, "issuance abandoned");
        Ok(())
    }

    pub(in crate::mission) fn cleanup(&self) -> Result<(usize, usize), Error> {
        let Some(dir) = Pending::open(&self.directory)? else {
            return Ok((0, 0));
        };
        let write = self.write()?;
        let operations = write.open_table(OPERATIONS)?;
        let mut copies = write.open_table(RECOVERY)?;
        let mut removed = 0;
        let mut unfinished = 0;
        while let Some((key, id)) = copies.pop_first()? {
            let serial = key.value();
            let row = operations
                .get(id.value())?
                .ok_or(Error::InvalidLedger("missing recovery operation"))?;
            let (stored, hash, bytes, status) = row.value();
            if stored != serial || self.digest(bytes) != hash {
                return Err(Error::InvalidLedger("inconsistent recovery index"));
            }
            let status = Status::decode(status)?;
            let serial = Uuid::from_bytes(serial);
            if dir.remove(serial)? {
                removed += 1;
                if matches!(status, Status::Staging { .. } | Status::Issued { .. }) {
                    unfinished += 1;
                    tracing::warn!(%serial, "removed recovery copy before confirmed export");
                }
                tracing::info!(%serial, "removed recovery copy");
            }
        }
        drop(operations);
        drop(copies);
        write.commit()?;
        Ok((removed, unfinished))
    }
}
