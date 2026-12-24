//! Linux denial log writer. All capacity work stays off the notification thread.
use super::{
    denials::{Stats, MAX_LINE_BYTES},
    storage::AUDIT_OPEN_FLAGS,
    *,
};
use std::{
    collections::VecDeque,
    ffi::CString,
    fs::{self, Metadata, OpenOptions},
    io::{BufRead, BufReader, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::PathBuf,
    sync::atomic::Ordering::Relaxed,
    time::{Duration, Instant},
};

const VOLUME: u64 = 32 * 1024 * 1024;
const HISTORY_VOLUMES: usize = 2;
const VOLUME_COUNT: u64 = HISTORY_VOLUMES as u64 + 1;

pub(super) struct DenialWriter<'a> {
    target: &'a Destination,
    stats: &'a Stats,
    current: Option<File>,
    first: u64,
    last: u64,
    bytes: u64,
    allowance: u64,
    drain_lock: Option<File>,
    volume: u64,
    closed: VecDeque<Segment>,
    pub damaged: bool,
}

impl<'a> DenialWriter<'a> {
    pub fn new(target: &'a Destination, stats: &'a Stats) -> Self {
        Self {
            target,
            stats,
            current: None,
            first: 0,
            last: 0,
            bytes: 0,
            allowance: 0,
            drain_lock: None,
            volume: VOLUME,
            closed: VecDeque::new(),
            damaged: false,
        }
    }

    pub fn write_line(&mut self, sequence: u64, line: &[u8]) -> io::Result<()> {
        if line.len() > MAX_LINE_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let after = self.bytes + line.len() as u64;
        if after <= self.allowance {
            return self.append(sequence, line);
        }
        self.reset_allowance();
        self.target.check_parent()?;
        let path = &self.target.path;
        let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        // Serialize only changes of allowance. Other writers infer the
        // reserved amount from the file length after the first line.
        let root = if self.target.managed {
            let root = dir.parent().ok_or(io::ErrorKind::InvalidInput)?;
            Some((root, lock_root(root)?))
        } else {
            None
        };
        if let Some(file) = &self.current {
            let meta = file.metadata()?;
            storage::check_file(path, &meta, self.bytes, true)?;
            if after > self.volume {
                let name =
                    path.with_file_name(format!("diagnostics.{}-{}.jsonl", self.first, self.last));
                rename_closed(path, &name)?;
                if root.is_none() {
                    self.closed.push_back(Segment { path: name, meta });
                }
                self.current = None;
                self.bytes = 0;
                self.stats.rotations.fetch_add(1, Relaxed);
            }
        }
        let next = self.bytes + line.len() as u64;
        let budget = self.volume * VOLUME_COUNT;
        let limit = if let Some((directory, _)) = root.as_ref() {
            let wanted = allowance(next);
            let (used, mut closed) = usage(directory, path, self.stats)?;
            if used.saturating_add(wanted) > budget {
                closed.sort_by_key(|v| (v.meta.mtime(), v.meta.mtime_nsec()));
                let mut need = used.saturating_add(wanted) - budget;
                for segment in closed {
                    if need == 0 {
                        break;
                    }
                    check_scan_time(self.stats)?;
                    need = need.saturating_sub(segment.remove(self.stats)?);
                }
                if need != 0 {
                    return Err(io::Error::other("diagnostic budget in use"));
                }
                wanted
            } else if self.stats.scan_deadline.get().is_some() {
                (budget - used).min(self.volume)
            } else {
                wanted
            }
        } else {
            while self.closed.len() > HISTORY_VOLUMES {
                match self.closed[0].remove(self.stats) {
                    Ok(0) => return Err(io::Error::other("cannot verify retired diagnostics")),
                    Ok(_) => {}
                    // An external collector may have moved the closed volume.
                    Err(e)
                        if e.kind() == io::ErrorKind::NotFound && self.target.check_parent()? => {}
                    Err(e) => return Err(e),
                }
                self.closed.pop_front();
            }
            self.volume
        };
        let mut space = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        let directory = path_string(if dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir
        })?;
        // SAFETY: the NUL-terminated path and output buffer live for this call.
        if unsafe { libc::statvfs(directory.as_ptr(), space.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let space = unsafe { space.assume_init() };
        let free = available_bytes(space.f_blocks, space.f_bavail, space.f_frsize);
        let allowed = writable_limit(limit, self.bytes, free, next)?;
        if self.current.is_none() {
            let file = storage::create_private_file(path)?;
            if self.target.managed {
                lock(&file)?;
            }
            self.current = Some(file);
        }
        self.append(sequence, line)?;
        self.allowance = allowed;
        // Only a successful drain can reserve more than other runs infer
        // from the file length. All failures drop the local guard.
        if self.target.managed && allowed > allowance(next) {
            self.drain_lock = root.map(|(_, guard)| guard);
        }
        Ok(())
    }

    fn reset_allowance(&mut self) {
        self.allowance = 0;
        self.drain_lock = None;
    }

    fn append(&mut self, sequence: u64, line: &[u8]) -> io::Result<()> {
        let file = self.current.as_mut().expect("an allowance has a live file");
        if let Err(e) = file.write_all(line) {
            self.damaged = file.metadata().map_or(true, |m| m.len() != self.bytes);
            self.reset_allowance();
            return Err(e);
        }
        if self.bytes == 0 {
            self.first = sequence;
        }
        self.bytes += line.len() as u64;
        self.last = sequence;
        Ok(())
    }
}

fn available_bytes(blocks: u64, available: u64, block_size: u64) -> u64 {
    // tmpfs with size=0 reports no block limit. Let writes detect ENOSPC.
    if blocks == 0 {
        u64::MAX
    } else {
        available.saturating_mul(block_size)
    }
}

// A volume is a ceiling, not a reservation of disk space. Recheck when
// the next record no longer fits in the cached allowance.
fn writable_limit(limit: u64, written: u64, free: u64, next: u64) -> io::Result<u64> {
    let allowed = limit.min(written.saturating_add(free));
    if allowed < next {
        return Err(io::Error::from_raw_os_error(libc::ENOSPC));
    }
    Ok(allowed)
}

fn path_string(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_encoded_bytes()).map_err(Into::into)
}

fn rename_closed(path: &Path, name: &Path) -> io::Result<()> {
    let from = path_string(path)?;
    let to = path_string(name)?;
    // SAFETY: both paths remain valid. A plain rename would clobber a sibling.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn lock(file: &File) -> io::Result<()> {
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn lock_root(root: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(AUDIT_OPEN_FLAGS | libc::O_DIRECTORY)
        .open(root)?;
    let start = Instant::now();
    loop {
        match lock(&file) {
            Ok(()) => return Ok(file),
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    && start.elapsed() < Duration::from_millis(15) =>
            {
                std::thread::sleep(Duration::from_millis(1))
            }
            Err(e) => return Err(e),
        }
    }
}

fn allowance(bytes: u64) -> u64 {
    bytes
        .max(4096)
        .checked_next_power_of_two()
        .unwrap_or(u64::MAX)
}

struct Segment {
    path: PathBuf,
    meta: Metadata,
}

impl Segment {
    fn remove(&self, stats: &Stats) -> io::Result<u64> {
        // A changed historical file is not a permanent failure of the live log.
        match self.try_remove(stats) {
            Err(e) if storage::invalid_target(&e) => Ok(0),
            result => result,
        }
    }

    fn try_remove(&self, stats: &Stats) -> io::Result<u64> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(AUDIT_OPEN_FLAGS)
            .open(&self.path)?;
        lock(&file)?;
        let verify = |meta: &Metadata| storage::check_file(&self.path, meta, self.meta.len(), true);
        verify(&self.meta)?;
        verify(&file.metadata()?)?;
        // Check the producer before retiring a previous run's tail. Never
        // treat an arbitrary file with the same name as a disposable log.
        let mut first = Vec::new();
        BufReader::new((&file).take(MAX_LINE_BYTES as u64)).read_until(b'\n', &mut first)?;
        if !first.ends_with(b"\n")
            || !serde_json::from_slice::<Value>(&first).is_ok_and(|v| {
                v["schema"] == 1 && v["source"] == "syscall-denials" && v["event"] == "decision"
            })
        {
            return Ok(0);
        }
        verify(&self.meta)?;
        fs::remove_file(&self.path)?;
        stats.pruned_bytes.fetch_add(self.meta.len(), Relaxed);
        Ok(self.meta.len())
    }
}

fn managed_name(name: &str, prefix: &str, delimiter: char) -> bool {
    name.strip_prefix(prefix)
        .and_then(|s| s.split_once(delimiter))
        .is_some_and(|(a, b)| a.parse::<u64>().is_ok() && b.parse::<u128>().is_ok())
}

fn check_scan_time(stats: &Stats) -> io::Result<()> {
    if stats
        .scan_deadline
        .get()
        .is_some_and(|d| Instant::now() >= *d)
    {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}

fn usage(root: &Path, current: &Path, stats: &Stats) -> io::Result<(u64, Vec<Segment>)> {
    let mut used = 0u64;
    let mut closed = Vec::new();
    for dir in fs::read_dir(root)? {
        check_scan_time(stats)?;
        let dir = dir?;
        if !managed_name(&dir.file_name().to_string_lossy(), "run-", '-') {
            continue;
        }
        let info = dir.metadata()?;
        if !info.is_dir() {
            continue;
        }
        if info.uid() != unsafe { libc::geteuid() } || info.mode() & 0o077 != 0 {
            return Err(io::Error::other("untrusted audit run directory"));
        }
        for item in fs::read_dir(dir.path())? {
            check_scan_time(stats)?;
            let item = item?;
            let path = item.path();
            let name = item.file_name();
            let tail = name == "diagnostics.jsonl";
            if path == current
                || (!tail
                    && !name
                        .to_string_lossy()
                        .strip_suffix(".jsonl")
                        .is_some_and(|s| managed_name(s, "diagnostics.", '-')))
            {
                continue;
            }
            let mut meta = item.metadata()?;
            if !meta.is_file() {
                continue;
            }
            if !storage::has_private_access(&meta, info.uid()) {
                used = used.saturating_add(if tail {
                    allowance(meta.len())
                } else {
                    meta.len()
                });
                continue;
            }
            if tail {
                let file = OpenOptions::new()
                    .read(true)
                    .custom_flags(AUDIT_OPEN_FLAGS)
                    .open(&path)?;
                match lock(&file) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        used = used.saturating_add(allowance(meta.len()));
                        continue;
                    }
                    Err(e) => return Err(e),
                    Ok(()) => meta = file.metadata()?,
                }
            }
            used = used.saturating_add(meta.len());
            if meta.len() > 0 {
                closed.push(Segment { path, meta });
            }
        }
    }
    Ok((used, closed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "hs-roll-{}-{}",
                std::process::id(),
                std::thread::current().name().unwrap()
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
        fn target(&self, n: u32, managed: bool) -> Destination {
            let dir = self.0.join(format!("run-1-{n}"));
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            let mut dest = Destination::explicit(&dir.join("diagnostics.jsonl"));
            dest.managed = managed;
            dest
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn line(i: u64) -> Vec<u8> {
        let mut bytes=format!(r#"{{"schema":1,"source":"syscall-denials","event":"decision","sequence":{i},"data":{{"count":1}}}}"#).into_bytes();
        bytes.resize(MAX_LINE_BYTES - 1, b' ');
        bytes.push(b'\n');
        bytes
    }

    #[test]
    fn zero_total_blocks_differ_from_zero_free_blocks() {
        let unknown = available_bytes(0, 0, 4096);
        let full = available_bytes(256, 0, 4096);
        assert_eq!(writable_limit(8192, 4096, unknown, 4596).unwrap(), 8192);
        for (free, next) in [(unknown, 8193), (full, 4097)] {
            assert_eq!(
                writable_limit(8192, 4096, free, next)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ENOSPC)
            );
        }
    }

    #[test]
    fn small_filesystems_only_need_space_for_the_next_record() {
        let free = available_bytes(8192, 4096, 4096);
        assert_eq!(free, 16 * 1024 * 1024);
        assert_eq!(writable_limit(VOLUME, 0, free, 500).unwrap(), free);
        assert_eq!(writable_limit(8192, 4096, 500, 4596).unwrap(), 4596);
        assert_eq!(writable_limit(8192, 4096, free, 4596).unwrap(), 8192);
        for (limit, free) in [(8192, 499), (4595, 500)] {
            assert_eq!(
                writable_limit(limit, 4096, free, 4596)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::ENOSPC)
            );
        }
    }

    #[test]
    fn line_limit_includes_the_newline() {
        let temp = Temp::new();
        let dest = temp.target(0, false);
        let stats = Stats::default();
        let mut writer = DenialWriter::new(&dest, &stats);
        writer.write_line(1, &line(1)).unwrap();
        let mut oversized = line(2);
        oversized.insert(0, b' ');
        let error = writer.write_line(2, &oversized).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read(&dest.path).unwrap(), line(1));
    }

    #[test]
    fn roll_before_crossing_limit() {
        assert_eq!(VOLUME, 32 * 1024 * 1024);
        assert_eq!(VOLUME * VOLUME_COUNT, 96 * 1024 * 1024);
        let temp = Temp::new();
        let dest = temp.target(0, false);
        let stats = Stats::default();
        let mut writer = DenialWriter::new(&dest, &stats);
        writer.volume = 8192;
        for n in 1..=7 {
            writer.write_line(n, &line(n)).unwrap();
        }
        let dir = dest.path.parent().unwrap();
        assert!(!dir.join("diagnostics.1-2.jsonl").exists());
        assert_eq!(
            fs::read(dir.join("diagnostics.3-4.jsonl")).unwrap(),
            [line(3), line(4)].concat()
        );
        assert_eq!(fs::read(&dest.path).unwrap(), line(7));
    }

    #[test]
    fn evict_only_closed_owned_segments() {
        let temp = Temp::new();
        let dest = temp.target(0, false);
        let stats = Stats::default();
        let mut writer = DenialWriter::new(&dest, &stats);
        writer.volume = 4096;
        writer.write_line(1, &line(1)).unwrap();
        let sibling = dest.path.with_file_name("diagnostics.1-1.jsonl");
        fs::write(&sibling, b"existing").unwrap();
        assert!(writer.write_line(2, &line(2)).is_err());
        assert_eq!(fs::read(sibling).unwrap(), b"existing");
        assert_eq!(fs::read(&dest.path).unwrap(), line(1));
    }

    #[test]
    fn concurrent_runs_share_budget() {
        let temp = Temp::new();
        let targets = (0..4).map(|n| temp.target(n, true)).collect::<Vec<_>>();
        let stats = Stats::default();
        let mut writers = targets
            .iter()
            .map(|d| {
                let mut w = DenialWriter::new(d, &stats);
                w.volume = 4096;
                w
            })
            .collect::<Vec<_>>();
        for w in &mut writers[..3] {
            w.write_line(1, &line(1)).unwrap();
        }
        assert!(writers[3].write_line(1, &line(1)).is_err());
        drop(writers.remove(0));
        writers[2].write_line(2, &line(2)).unwrap();
        assert!(!targets[0].path.exists());
        for t in &targets[1..] {
            assert_eq!(fs::metadata(&t.path).unwrap().len(), 4096);
        }
    }

    #[test]
    fn private_file_checks_apply_to_rotation_and_managed_recovery() {
        use std::os::unix::fs::PermissionsExt;

        let temp = Temp::new();
        let dest = temp.target(1, true);
        let file = storage::create_private_file(&dest.path).unwrap();
        let original = file.metadata().unwrap();
        assert!(!storage::has_private_access(&original, original.uid() ^ 1));
        let check = |valid| {
            assert_eq!(
                storage::check_file(&dest.path, &original, original.len(), true).is_ok(),
                valid
            );
            assert_eq!(storage::check_retry(&file, &dest, 0).is_ok(), valid);
        };
        check(true);
        file.set_permissions(fs::Permissions::from_mode(0o640))
            .unwrap();
        check(false);
        storage::check_retry(&file, &Destination::explicit(&dest.path), 0).unwrap();
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .unwrap();
        check(true);
        fs::hard_link(&dest.path, temp.0.join("link")).unwrap();
        check(false);
    }

    #[test]
    fn retry_checks_the_run_directory_and_file_identity() {
        let temp = Temp::new();
        let target = temp.target(1, true);
        let stats = Stats::default();
        let mut writer = DenialWriter::new(&target, &stats);
        writer.write_line(1, &line(1)).unwrap();
        let dir = target.path.parent().unwrap();
        fs::rename(dir, temp.0.join("saved")).unwrap();
        let other = temp.target(1, true);
        assert!(writer.write_line(2, &line(2)).is_err());
        assert!(!other.path.exists());
        let original = temp.0.join("saved/diagnostics.jsonl");
        assert_eq!(fs::read(&original).unwrap(), line(1));
        let file = File::open(&original).unwrap();
        let destination = Destination::explicit(&original);
        storage::check_retry(&file, &destination, 4096).unwrap();
        assert!(storage::check_retry(&file, &destination, 4095).is_err());
        fs::rename(&original, temp.0.join("old")).unwrap();
        fs::write(&original, line(2)).unwrap();
        assert!(storage::check_retry(&file, &destination, 4096).is_err());
    }

    fn full_history<'a>(dest: &'a Destination, stats: &'a Stats) -> DenialWriter<'a> {
        let mut writer = DenialWriter::new(dest, stats);
        writer.volume = 4096;
        for i in 1..=3 {
            writer.write_line(i, &line(i)).unwrap();
        }
        writer
    }

    #[test]
    fn archived_history_does_not_block_later_rotations() {
        let temp = Temp::new();
        let dest = temp.target(1, false);
        let stats = Stats::default();
        let mut writer = full_history(&dest, &stats);
        let dir = dest.path.parent().unwrap();
        let archive = temp.0.join("archived");
        fs::rename(dir.join("diagnostics.1-1.jsonl"), &archive).unwrap();
        writer.write_line(4, &line(4)).unwrap();
        assert_eq!(fs::read(&dest.path).unwrap(), line(4));
        assert_eq!(stats.pruned_bytes.load(Relaxed), 0);

        writer.write_line(5, &line(5)).unwrap();
        assert_eq!(fs::read(archive).unwrap(), line(1));
        assert!(!dir.join("diagnostics.2-2.jsonl").exists());
        assert_eq!(stats.pruned_bytes.load(Relaxed), 4096);
        assert_eq!(fs::read(&dest.path).unwrap(), line(5));
    }

    #[test]
    fn missing_history_requires_a_known_parent() {
        let temp = Temp::new();
        let dir = temp.0.join("late");
        let dest = Destination::explicit(&dir.join("diagnostics.jsonl"));
        fs::create_dir(&dir).unwrap();
        let stats = Stats::default();
        let mut writer = full_history(&dest, &stats);
        fs::remove_file(dir.join("diagnostics.1-1.jsonl")).unwrap();
        let err = writer.write_line(4, &line(4)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert_eq!(stats.pruned_bytes.load(Relaxed), 0);
    }

    #[test]
    fn refuse_to_reclaim_a_replaced_segment() {
        let temp = Temp::new();
        let target = temp.target(1, false);
        let stats = Stats::default();
        let mut writer = full_history(&target, &stats);
        let oldest = target.path.with_file_name("diagnostics.1-1.jsonl");
        fs::write(&oldest, vec![b'x'; 4096]).unwrap();
        let err = writer.write_line(4, &line(4)).unwrap_err();
        assert!(!storage::invalid_target(&err));
        assert_eq!(fs::read(oldest).unwrap(), vec![b'x'; 4096]);
        assert_eq!(stats.pruned_bytes.load(Relaxed), 0);
        assert!(!target.path.exists());
    }

    #[test]
    fn failed_drain_releases_the_budget_for_other_runs() {
        for fail_first in [true, false] {
            let temp = Temp::new();
            let a = temp.target(1, true);
            let b = temp.target(2, true);
            let stats = Stats::default();
            stats
                .scan_deadline
                .set(Instant::now() + Duration::from_secs(1))
                .unwrap();
            let mut writer = DenialWriter::new(&a, &stats);
            if fail_first {
                storage::create_private_file(&a.path).unwrap();
            } else {
                writer.write_line(1, &line(1)).unwrap();
                assert!(writer.drain_lock.is_some());
                // Force the cached append to fail without filling the disk.
                writer.current = Some(File::open(&a.path).unwrap());
            }
            let err = writer.write_line(2, &line(2)).unwrap_err();
            assert_eq!(
                err.raw_os_error(),
                Some(if fail_first {
                    libc::EEXIST
                } else {
                    libc::EBADF
                })
            );
            DenialWriter::new(&b, &Stats::default())
                .write_line(1, &line(1))
                .unwrap();
            assert_eq!(writer.allowance, 0);
        }
    }

    #[test]
    fn replaced_current_file_stops_retries_and_invalidates_cached_space() {
        let temp = Temp::new();
        let dest = temp.target(1, true);
        let stats = Stats::default();
        let mut writer = DenialWriter::new(&dest, &stats);
        let short = b"{}\n";
        writer.write_line(1, short).unwrap();
        let original = temp.0.join("original");
        fs::rename(&dest.path, &original).unwrap();
        storage::create_private_file(&dest.path)
            .unwrap()
            .write_all(short)
            .unwrap();
        let err = writer.write_line(2, &line(2)).unwrap_err();
        assert!(storage::invalid_target(&err));
        assert_eq!(writer.allowance, 0);
        assert!(writer.write_line(3, short).is_err());
        assert_eq!(fs::read(original).unwrap(), short);
        assert_eq!(fs::read(&dest.path).unwrap(), short);
    }

    #[test]
    fn shutdown_reuses_free_space_and_stops_slow_scans() {
        let temp = Temp::new();
        let target = temp.target(1, true);
        let stats = Stats::default();
        stats
            .scan_deadline
            .set(Instant::now() + Duration::from_secs(1))
            .unwrap();
        let mut writer = DenialWriter::new(&target, &stats);
        writer.write_line(1, &line(1)).unwrap();
        writer.write_line(2, &line(2)).unwrap();
        assert_eq!(writer.bytes, 8192);
        assert!(writer.allowance > writer.bytes);
        drop(writer);
        let other = temp.target(2, true);
        let late = Stats::default();
        late.scan_deadline.set(Instant::now()).unwrap();
        let mut writer = DenialWriter::new(&other, &late);
        assert_eq!(
            writer.write_line(1, &line(1)).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(!other.path.exists());
        assert_eq!(fs::metadata(target.path).unwrap().len(), 8192);
    }

    #[test]
    fn quota_lock_contention_is_retryable() {
        let temp = Temp::new();
        let target = temp.target(1, true);
        let stats = Stats::default();
        let mut writer = DenialWriter::new(&target, &stats);
        let guard = lock_root(&temp.0).unwrap();
        assert_eq!(
            writer.write_line(1, &line(1)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(guard);
        writer.write_line(2, &line(2)).unwrap();
        assert_eq!(writer.first, 2);
        assert_eq!(fs::read(&target.path).unwrap(), line(2));
    }

    #[test]
    fn parallel_volume_changes_keep_newest_records() {
        let temp = Temp::new();
        let barrier = std::sync::Barrier::new(2);
        let stats = Stats::default();
        std::thread::scope(|scope| {
            for run in 1..=2 {
                let dest = temp.target(run, true);
                let (gate, counters) = (&barrier, &stats);
                scope.spawn(move || {
                    let mut writer = DenialWriter::new(&dest, counters);
                    writer.volume = 16384;
                    gate.wait();
                    for n in 1..=17 {
                        writer.write_line(n, &line(n)).unwrap();
                    }
                    assert_eq!(fs::read(&dest.path).unwrap(), line(17));
                });
            }
        });
        let (used, _) = usage(&temp.0, Path::new(""), &stats).unwrap();
        assert!(used <= VOLUME_COUNT * 16384);
        assert_eq!(used + stats.pruned_bytes.load(Relaxed), 34 * 4096);
    }

    #[test]
    #[ignore = "writes over 256 MiB of synthetic audit data"]
    fn real_capacity() {
        let temp = Temp::new();
        for managed in [true, false] {
            let dest = temp.target(managed as u32, managed);
            let stats = Stats::default();
            let mut writer = DenialWriter::new(&dest, &stats);
            let per = VOLUME / 4096;
            let dir = dest.path.parent().unwrap();
            let main = dir.join("audit.jsonl");
            fs::write(&main, b"main").unwrap();
            for n in 1..=4 * per + 1 {
                writer.write_line(n, &line(n)).unwrap();
                if n % per <= 1 {
                    let used = fs::read_dir(dir)
                        .unwrap()
                        .map(|e| e.unwrap().metadata().unwrap().len())
                        .sum::<u64>()
                        - 4;
                    assert!(used <= VOLUME_COUNT * VOLUME);
                    if n == VOLUME_COUNT * per {
                        assert_eq!(used, VOLUME_COUNT * VOLUME);
                    }
                    eprintln!("managed={managed} sequence={n} bytes={used}");
                }
            }
            assert_eq!(fs::read(main).unwrap(), b"main");
            assert_eq!(fs::read(&dest.path).unwrap(), line(4 * per + 1));
            assert!(!dir.join(format!("diagnostics.1-{per}.jsonl")).exists());
            assert_eq!(
                stats.rotations.load(std::sync::atomic::Ordering::Relaxed),
                4
            );
            assert_eq!(
                stats
                    .pruned_bytes
                    .load(std::sync::atomic::Ordering::Relaxed),
                2 * VOLUME
            );
        }
    }
}
