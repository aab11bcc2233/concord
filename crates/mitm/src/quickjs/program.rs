//! A compiled script, in memory or in a file of its own that is read at each run.

use std::borrow::Cow;
use std::fs::File;
use std::io::{self, Write as _};

use concord_platform::HomeDir;
use sha2::{Digest, Sha256};

use super::bytecode::compile_script;
use crate::rules::ScriptSource;
use crate::script::ScriptError;

pub(super) struct Compiled {
    bytecode: Bytecode,
    pub(super) quantumult: bool,
}

enum Bytecode {
    Memory(Vec<u8>),
    /// Nothing else names the file, which goes with its handle.
    File {
        file: File,
        len: usize,
        digest: [u8; 32],
    },
}

impl Compiled {
    pub(super) fn new(bytecode: Vec<u8>, quantumult: bool) -> Compiled {
        Compiled {
            bytecode: Bytecode::Memory(bytecode),
            quantumult,
        }
    }

    /// Moves the bytecode into a file under `home`, or leaves it in memory if none takes it.
    pub(super) fn spilled(mut self, home: &HomeDir) -> Compiled {
        if let Bytecode::Memory(bytes) = &self.bytecode {
            match spill(home, bytes) {
                Ok(stored) => self.bytecode = stored,
                Err(err) => tracing::warn!("[MITM] a compiled script stays in memory: {err}"),
            }
        }
        self
    }

    pub(super) fn bytecode(
        &self,
        source: Option<ScriptSource>,
        memory_limit: usize,
    ) -> Result<Cow<'_, [u8]>, ScriptError> {
        let (file, len, digest) = match &self.bytecode {
            Bytecode::Memory(bytes) => return Ok(bytes.into()),
            Bytecode::File { file, len, digest } => (file, *len, digest),
        };
        let lost = match read(file, len) {
            Ok(bytes) if Sha256::digest(&bytes)[..] == digest[..] => return Ok(bytes.into()),
            Ok(_) => "its content changed".to_string(),
            Err(err) => err.to_string(),
        };
        tracing::warn!("[MITM] a script is compiled again, its compiled form is lost: {lost}");
        let source = source.ok_or(ScriptError(lost))?;
        let source = source.read().map_err(|err| ScriptError(err.to_string()))?;
        let source = std::str::from_utf8(&source).map_err(|err| ScriptError(err.to_string()))?;
        let again = compile_script(source, memory_limit).map_err(|err| ScriptError(err.into()))?;
        Ok(again.into())
    }
}

fn spill(home: &HomeDir, bytes: &[u8]) -> io::Result<Bytecode> {
    let mut file = home.create_temp_file(home.root())?;
    file.write_all(bytes)?;
    Ok(Bytecode::File {
        file,
        len: bytes.len(),
        digest: Sha256::digest(bytes).into(),
    })
}

/// Reads at offsets of its own, as several runs may read one file at once.
fn read(file: &File, len: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; len];
    #[cfg(unix)]
    std::os::unix::fs::FileExt::read_exact_at(file, &mut bytes, 0)?;
    #[cfg(windows)]
    {
        let mut at = 0;
        while at < len {
            match std::os::windows::fs::FileExt::seek_read(file, &mut bytes[at..], at as u64)? {
                0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                read => at += read,
            }
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::io::{Seek as _, SeekFrom};

    use serde_json::json;

    use super::*;
    use crate::testing::{echo, rig_reclaiming, start_server};

    #[tokio::test]
    async fn a_damaged_bytecode_file_is_compiled_again_from_the_applied_source() {
        const SOURCE: &str = "console.log('ran'); $done();";
        let server = start_server(false, &["http/1.1"], echo()).await;
        let rig = rig_reclaiming(&server, None);
        std::fs::create_dir_all(rig.resources()).unwrap();
        let script_file = rig.resources().join("s.js");
        std::fs::write(&script_file, SOURCE).unwrap();
        let lines = ["s = type=generic,script-path=s.js"];
        let errors = rig.config(json!({"enable": true, "script": lines})).await;
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(rig.mitm.run_script("s").await.unwrap().logs, ["ran"]);

        let core = rig.mitm.engine().unwrap().core.clone();
        let source = || core.config.rules.source_of(&core.config.scripts.all()[0]);
        let compiled = compile_script(SOURCE, 0).unwrap();
        let home = tempfile::tempdir().unwrap();
        let home = HomeDir::new(home.path());
        let stored = Compiled::new(compiled.clone(), false).spilled(&home);
        let Bytecode::File { file, .. } = &stored.bytecode else {
            panic!("the bytecode is not in a file");
        };
        assert_eq!(stored.bytecode(None, 0).unwrap().into_owned(), compiled);

        let mut writer: &File = file;
        writer.seek(SeekFrom::Start(0)).unwrap();
        writer.write_all(&vec![0xff; compiled.len()]).unwrap();
        assert_eq!(stored.bytecode(source(), 0).unwrap().into_owned(), compiled);
        assert!(stored.bytecode(None, 0).is_err());

        std::fs::write(&script_file, "console.log('not applied')").unwrap();
        assert!(stored.bytecode(source(), 0).is_err());
    }

    #[test]
    fn bytecode_that_no_file_takes_stays_in_memory() {
        let dir = tempfile::tempdir().unwrap();
        let taken = dir.path().join("taken");
        std::fs::write(&taken, "a file where the home directory should be").unwrap();
        let kept = Compiled::new(vec![1, 2, 3], false).spilled(&HomeDir::new(&taken));
        assert!(matches!(kept.bytecode, Bytecode::Memory(_)));
        assert_eq!(kept.bytecode(None, 0).unwrap().into_owned(), [1, 2, 3]);
    }
}
