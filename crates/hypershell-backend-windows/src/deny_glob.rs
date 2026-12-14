use std::{
    ffi::OsStr,
    fs, io,
    os::windows::{ffi::OsStrExt, fs::MetadataExt},
    path::{Component, Path, PathBuf, Prefix},
};
use windows_sys::Win32::{
    Globalization::{CompareStringOrdinal, CSTR_EQUAL},
    Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT},
};

const STAR: u16 = b'*' as u16;
const QUESTION: u16 = b'?' as u16;
const MAX_SCANS: usize = 1_000_000;
const MAX_MATCHES: usize = 16_384;

/// All patterns in a task share these counters, including overlapping matches.
#[derive(Default)]
pub(crate) struct Budget {
    scans: usize,
    matches: usize,
}

fn charge(used: &mut usize, limit: usize, resource: &str) -> io::Result<()> {
    if *used >= limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("per-task glob {resource} limit of {limit} exceeded"),
        ));
    }
    *used += 1;
    Ok(())
}

fn ordinal_eq(left: &[u16], right: &[u16]) -> bool {
    // SAFETY: Both buffers remain live for the call and Windows path lengths fit in i32.
    unsafe {
        CompareStringOrdinal(
            left.as_ptr(),
            left.len() as i32,
            right.as_ptr(),
            right.len() as i32,
            1,
        ) == CSTR_EQUAL
    }
}

pub(crate) fn contains(root: &Path, path: &Path) -> bool {
    let components = |left: &OsStr, right: &OsStr| {
        ordinal_eq(
            &left.encode_wide().collect::<Vec<_>>(),
            &right.encode_wide().collect::<Vec<_>>(),
        )
    };
    let disk = |prefix| match prefix {
        Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => Some(drive.to_ascii_uppercase()),
        _ => None,
    };
    let mut path = path.components();
    root.components().all(|part| match (part, path.next()) {
        (Component::Prefix(left), Some(Component::Prefix(right))) => {
            disk(left.kind()).is_some_and(|drive| Some(drive) == disk(right.kind()))
        }
        (Component::Normal(left), Some(Component::Normal(right))) => components(left, right),
        (left, Some(right)) => left == right,
        (_, None) => false,
    })
}

pub(crate) fn expand(pattern: &Path, budget: &mut Budget) -> io::Result<Vec<PathBuf>> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected an absolute disk glob",
        )
    };
    let mut parts = pattern.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return Err(invalid());
    };
    if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
        || parts.next() != Some(Component::RootDir)
    {
        return Err(invalid());
    }
    let mut anchor = PathBuf::from(prefix.as_os_str());
    anchor.push(r"\");
    let mut suffix = Vec::new();
    for component in parts {
        let Component::Normal(name) = component else {
            return Err(invalid());
        };
        let units: Vec<_> = name.encode_wide().collect();
        if suffix.is_empty() && !units.iter().any(|unit| matches!(*unit, STAR | QUESTION)) {
            charge(&mut budget.scans, MAX_SCANS, "scan")?;
            anchor.push(name);
            match fs::symlink_metadata(&anchor) {
                Ok(metadata) if directory(&metadata) => check_reparse(&anchor, &metadata)?,
                Ok(_) => return Ok(Vec::new()),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) =>
                {
                    return Ok(Vec::new());
                }
                Err(error) => return Err(path_error(&anchor, error)),
            }
        } else {
            suffix.push(units);
        }
    }
    if suffix.is_empty() {
        return Err(invalid());
    }

    let initial = active_states(&suffix, std::iter::once(0));
    let mut matches = Vec::new();
    let mut record = |path: &Path| -> io::Result<()> {
        charge(&mut budget.matches, MAX_MATCHES, "match")?;
        matches.push(path.to_owned());
        Ok(())
    };
    if initial.last() == Some(&suffix.len()) {
        if anchor.parent().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "deny glob matches a volume root",
            ));
        }
        record(&anchor)?;
    }
    let mut pending = vec![(anchor, initial)];
    while let Some((path, states)) = pending.pop() {
        let metadata = fs::symlink_metadata(&path).map_err(|error| path_error(&path, error))?;
        check_reparse(&path, &metadata)?;
        let entries = fs::read_dir(&path).map_err(|error| path_error(&path, error))?;
        // A file must match the final component directly. Only directories can
        // reach the end of the pattern by skipping trailing globstars.
        let can_match_file = states.contains(&(suffix.len() - 1));
        for entry in entries {
            charge(&mut budget.scans, MAX_SCANS, "scan")?;
            let entry = entry.map_err(|error| path_error(&path, error))?;
            let name: Vec<_> = entry.file_name().encode_wide().collect();
            let next = active_states(
                &suffix,
                states.iter().filter_map(|&state| {
                    let part = suffix.get(state)?;
                    if part.as_slice() == [STAR, STAR] {
                        Some(state)
                    } else {
                        match_component(part, &name).then_some(state + 1)
                    }
                }),
            );
            let matched = next.last() == Some(&suffix.len());
            let descend = next.first().is_some_and(|&state| state < suffix.len());
            if !matched && !descend {
                continue;
            }
            let entry_path = entry.path();
            let metadata = entry
                .metadata()
                .map_err(|error| path_error(&entry_path, error))?;
            let is_dir = directory(&metadata);
            if matched && (is_dir || can_match_file) {
                check_reparse(&entry_path, &metadata)?;
                record(&entry_path)?;
            }
            if descend && is_dir {
                pending.push((entry_path, next));
            }
        }
    }
    Ok(matches)
}

// A globstar may consume no components. Close over the sorted positions while
// visiting each directory once, even when multiple globstars match the same path.
fn active_states(parts: &[Vec<u16>], states: impl Iterator<Item = usize>) -> Vec<usize> {
    let mut active = Vec::new();
    for mut state in states {
        if active.last().is_some_and(|&last| last >= state) {
            continue;
        }
        active.push(state);
        while parts
            .get(state)
            .is_some_and(|part| part.as_slice() == [STAR, STAR])
        {
            state += 1;
            active.push(state);
        }
    }
    active
}

fn directory(metadata: &fs::Metadata) -> bool {
    metadata.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0
}

fn check_reparse(path: &Path, metadata: &fs::Metadata) -> io::Result<()> {
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "deny glob cannot match or traverse reparse point {}",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn path_error(path: &Path, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{}: {error}", path.display()))
}

fn char_width(units: &[u16]) -> usize {
    if matches!(units, [0xd800..=0xdbff, 0xdc00..=0xdfff, ..]) {
        2
    } else {
        1
    }
}

fn match_component(mut pattern: &[u16], mut name: &[u16]) -> bool {
    let mut retry = None;
    while !name.is_empty() {
        if let [STAR, rest @ ..] = pattern {
            retry = Some((rest, name));
            pattern = rest;
            continue;
        }
        let width = char_width(name);
        let pattern_width = char_width(pattern);
        if !pattern.is_empty()
            && (pattern[0] == QUESTION || ordinal_eq(&pattern[..pattern_width], &name[..width]))
        {
            pattern = &pattern[pattern_width..];
            name = &name[width..];
        } else if let Some((rest, suffix)) = retry.filter(|(_, suffix)| !suffix.is_empty()) {
            pattern = rest;
            name = &suffix[char_width(suffix)..];
            retry = Some((rest, name));
        } else {
            return false;
        }
    }
    pattern.iter().all(|unit| *unit == STAR)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!(
                "hypershell-glob-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            Self(root)
        }

        fn matches(&self, pattern: &str) -> Vec<PathBuf> {
            expand(&self.0.join(pattern), &mut Budget::default()).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn globstars_match_zero_or_more_levels_without_revisiting_directories() {
        let tree = Fixture::new();
        fs::create_dir_all(tree.0.join("Tree/nested")).unwrap();
        let files = ["a.pem", "Tree/B.PEM", "Tree/nested/c.pem"].map(|p| tree.0.join(p));
        for path in &files {
            fs::write(path, b"").unwrap();
        }
        let mut budget = Budget::default();
        let mut actual = expand(&tree.0.join("**/**/*.pem"), &mut budget).unwrap();
        let mut expected = files.to_vec();
        actual.sort_unstable();
        expected.sort_unstable();
        assert_eq!(actual, expected);
        // Two directories and three files, plus each normal component of the anchor.
        assert_eq!(budget.scans, tree.0.components().count() - 2 + 5);
        assert_eq!(budget.matches, 3);
        assert_eq!(tree.matches("*/?.pem"), [files[1].clone()]);
        assert_eq!(tree.matches("tR*/*/C.PeM"), [files[2].clone()]);
        assert!(tree.matches("Tree/**").contains(&tree.0.join("Tree")));
    }

    #[test]
    fn missing_and_non_directory_anchors_match_nothing() {
        let tree = Fixture::new();
        fs::write(tree.0.join("file"), b"").unwrap();
        assert!(tree.matches("missing/*").is_empty());
        assert!(tree.matches("file/**").is_empty());
    }

    const CACHE_SUBTREE_PATTERNS: [&str; 5] = [
        "cache/**",
        "**/cache/**",
        "cach?/**",
        "*/**",
        "**/cache/**/**",
    ];

    #[test]
    fn trailing_globstars_cannot_skip_past_a_file() {
        let tree = Fixture::new();
        let file = tree.0.join("cache");
        fs::write(&file, b"").unwrap();
        for pattern in CACHE_SUBTREE_PATTERNS {
            let mut budget = Budget::default();
            let matches = expand(&tree.0.join(pattern), &mut budget).unwrap();
            assert!(matches.is_empty(), "{pattern}: {matches:?}");
            assert_eq!(budget.matches, 0, "{pattern}");
        }
        assert_eq!(tree.matches("**/cache"), std::slice::from_ref(&file));
        assert_eq!(tree.matches("**/**"), [tree.0.clone(), file]);
    }

    #[test]
    fn trailing_globstars_match_directories_and_their_descendants() {
        let tree = Fixture::new();
        let cache = tree.0.join("cache");
        fs::create_dir(&cache).unwrap();
        for pattern in CACHE_SUBTREE_PATTERNS {
            assert_eq!(
                tree.matches(pattern),
                std::slice::from_ref(&cache),
                "{pattern}"
            );
        }
        let nested = cache.join("nested");
        fs::create_dir(&nested).unwrap();
        let file = nested.join("cache");
        fs::write(&file, b"").unwrap();
        let expected = [cache, nested, file];
        for pattern in CACHE_SUBTREE_PATTERNS {
            let mut budget = Budget::default();
            let matches = expand(&tree.0.join(pattern), &mut budget).unwrap();
            assert_eq!(matches, expected, "{pattern}");
            assert_eq!(budget.matches, expected.len(), "{pattern}");
        }
    }

    #[test]
    fn rejects_volume_root_before_enumeration() {
        let mut budget = Budget::default();
        let error = expand(Path::new(r"C:\**"), &mut budget).unwrap_err();
        assert!(error.to_string().contains("volume root"));
        assert_eq!(budget.scans, 0);
    }

    #[test]
    fn junctions_are_rejected_at_anchor_during_traversal_and_at_match() {
        let tree = Fixture::new();
        fs::create_dir(tree.0.join("target")).unwrap();
        let created = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/j", "link", "target"])
            .current_dir(&tree.0)
            .output()
            .unwrap();
        assert!(created.status.success(), "{created:?}");
        for pattern in ["link/*", "l*/child", "l*", "l*/**"] {
            let error = expand(&tree.0.join(pattern), &mut Budget::default()).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{pattern}");
            assert!(error.to_string().contains("reparse point"));
            assert!(error.to_string().contains("link"));
        }
        fs::remove_dir(tree.0.join("link")).unwrap();
    }

    #[test]
    fn scan_budget_includes_unmatched_entries_across_patterns() {
        let tree = Fixture::new();
        fs::write(tree.0.join("file.txt"), b"").unwrap();
        let mut budget = Budget {
            scans: MAX_SCANS - (tree.0.components().count() - 2) - 1,
            ..Budget::default()
        };
        assert!(expand(&tree.0.join("*.pem"), &mut budget)
            .unwrap()
            .is_empty());
        assert_eq!(budget.scans, MAX_SCANS);
        let error = expand(&tree.0.join("*.key"), &mut budget).unwrap_err();
        assert!(error.to_string().contains("scan limit"));
        assert_eq!(budget.matches, 0);
    }

    #[test]
    fn match_budget_counts_anchors_and_overlaps_and_never_truncates() {
        let tree = Fixture::new();
        let mut budget = Budget {
            matches: MAX_MATCHES - 2,
            ..Budget::default()
        };
        assert_eq!(
            expand(&tree.0.join("**"), &mut budget).unwrap(),
            std::slice::from_ref(&tree.0)
        );
        fs::write(tree.0.join("a.txt"), b"").unwrap();
        assert_eq!(expand(&tree.0.join("*.txt"), &mut budget).unwrap().len(), 1);
        let error = expand(&tree.0.join("a.*"), &mut budget).unwrap_err();
        assert!(error.to_string().contains("match limit"));
        fs::write(tree.0.join("b.txt"), b"").unwrap();
        budget.matches = MAX_MATCHES - 1;
        assert!(expand(&tree.0.join("*.txt"), &mut budget).is_err());
    }

    #[test]
    fn component_wildcards_use_ordinal_case_insensitive_matching() {
        let matches = |pattern: &str, name: &str| {
            match_component(
                &pattern.encode_utf16().collect::<Vec<_>>(),
                &name.encode_utf16().collect::<Vec<_>>(),
            )
        };
        assert!(matches("*.PEM", ".pem"));
        assert!(matches("t?st-*.pem", "TÉST-a.PEM"));
        assert!(matches("?ä", "😀Ä"));
        assert!(matches("*.pem", "a.pem.pem"));
        assert!(!matches("?.pem", "abc.pem"));
        assert!(!matches("*.pem", "a.pem.txt"));
    }

    #[test]
    fn containment_compares_whole_components() {
        let root = Path::new(r"C:\work\PrivÄte");
        assert!(contains(root, Path::new(r"\\?\c:\WORK\priväte\file.txt")));
        assert!(!contains(root, Path::new(r"C:\work\private")));
        assert!(!contains(root, Path::new(r"C:\work\PrivÄte-backup")));
        assert!(!contains(root, Path::new(r"D:\work\PrivÄte")));
    }
}
