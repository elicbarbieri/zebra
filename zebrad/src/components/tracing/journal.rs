//! Stdout as a systemd-journald stream (`$JOURNAL_STREAM`, see systemd.exec(5))
//!
//! - text lines only: no timestamp (journald stamps every line)
//! - `<N>` syslog priority prefix per line (journald `SyslogLevelPrefix=`, sd-daemon(3))

use tracing::Level;

/// Syslog priority of `level` (sd-daemon(3) `SD_ERR`..`SD_DEBUG`)
pub(super) fn syslog_priority(level: &Level) -> u8 {
    match *level {
        Level::ERROR => 3,
        Level::WARN => 4,
        Level::INFO => 6,
        Level::DEBUG | Level::TRACE => 7,
    }
}

/// `$JOURNAL_STREAM` = `<dev>:<ino>` of stdout (unset or stale when stdout redirected elsewhere)
#[cfg(unix)]
pub(super) fn stdout_is_journal() -> bool {
    use std::{fs::File, io, os::fd::AsFd, os::unix::fs::MetadataExt};

    let Some(journal_stream) = std::env::var_os("JOURNAL_STREAM") else {
        return false;
    };
    let Ok(stdout) = io::stdout()
        .as_fd()
        .try_clone_to_owned()
        .map(File::from)
        .and_then(|stdout| stdout.metadata())
    else {
        return false;
    };

    journal_stream.to_str() == Some(format!("{}:{}", stdout.dev(), stdout.ino()).as_str())
}

#[cfg(not(unix))]
pub(super) fn stdout_is_journal() -> bool {
    false
}
