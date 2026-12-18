//! Match a single wildcard against protocol strings without filesystem normalization.

pub(crate) fn glob_match(pattern: &str, text: &str, case_insensitive: bool) -> bool {
    let equal = |a: &[u8], b: &[u8]| {
        if case_insensitive {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    };
    let text = text.as_bytes();
    let Some((prefix, suffix)) = pattern.split_once('*') else {
        return equal(pattern.as_bytes(), text);
    };
    !suffix.contains('*')
        && text.len() >= prefix.len() + suffix.len()
        && equal(prefix.as_bytes(), &text[..prefix.len()])
        && equal(suffix.as_bytes(), &text[text.len() - suffix.len()..])
}

#[cfg(test)]
mod tests {
    use super::*;

    // 通配范围：任意序列（跨 /、含空串、跨多段）。
    #[test]
    fn star_matches_any_sequence() {
        assert!(glob_match("a*b", "a-x-b", false));
        assert!(glob_match("a*b", "ab", false)); // 空串
        assert!(glob_match("a*b", "a/b", false)); // 跨 /
        assert!(glob_match("/one/box/*/v1", "/one/box/a/v1", false));
        assert!(glob_match("/one/box/*/v1", "/one/box/a/b/v1", false)); // 跨段
        assert!(glob_match("/one/box/*/v1", "/one/box//v1", false)); // 空串
        assert!(!glob_match("/one/box/*/v1", "/one/box/v1", false));
        assert!(!glob_match("/one/box/*/v1", "/one/box/a/v2", false));
    }

    // 字面性：? / [ ] / { } / \ 不作 glob 语法（转义后字面匹配）。
    #[test]
    fn special_chars_are_literal() {
        // ? 字面（非单字符通配）。
        assert!(glob_match("cat?", "cat?", false));
        assert!(!glob_match("cat?", "cats", false));
        assert!(glob_match("/box/*/v[1]", "/box/x/v[1]", false));
        assert!(!glob_match("/box/*/v[1]", "/box/x/v1", false)); // 非字符类
                                                                 // { } 字面（非交替）。
        assert!(glob_match("{a,b}", "{a,b}", false));
        assert!(!glob_match("{a,b}", "a", false));
        // \ 字面（转义后）。
        assert!(glob_match("a\\b", "a\\b", false));
        assert!(!glob_match("a\\b", "ab", false));
    }

    // 大小写标志：domain 语境 ci / uri·method 语境 cs。
    #[test]
    fn case_sensitivity_flag() {
        assert!(glob_match("*.example.com", "A.Example.COM", true));
        assert!(!glob_match("*.example.com", "A.Example.COM", false));
        // cs：首字符小写不命中；星区字符不影响大小写边界。
        assert!(!glob_match("G*T", "geT", false));
        assert!(glob_match("G*T", "GET", false));
        assert!(glob_match("G*T", "GeT", false));
        assert!(glob_match("g*t", "GeT", true));
    }

    // 纯 glob 边界：空标签/双点主机命中通配；裸域/串扰/尾点仍不命中
    //（glob 天然边界）。
    #[test]
    fn pure_glob_domain_boundaries() {
        assert!(glob_match("*.example.com", "..example.com", true));
        assert!(glob_match("*.example.com", "a..example.com", true));
        assert!(!glob_match("*.example.com", "example.com", true));
        assert!(!glob_match("*.example.com", "aexample.com", true));
        assert!(!glob_match("*.example.com", "a.example.com.", true));
        // 无点星：命中裸域与任意前缀（标准 glob）。
        assert!(glob_match("*example.com", "example.com", true));
        assert!(glob_match("*example.com", "aexample.com", true));
    }

    #[test]
    fn separators_are_distinct_and_literals_cannot_overlap() {
        assert!(!glob_match(r"a\b", "a/b", false));
        assert!(!glob_match("a/b", r"a\b", false));
        assert!(glob_match(r"a\*b", r"a\x/b", false));
        assert!(!glob_match("ab*bc", "abc", false));
        assert!(!glob_match("a*b", "中", false));
    }
}
