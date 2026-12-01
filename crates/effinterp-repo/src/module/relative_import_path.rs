/// Join a relative import path lexically, stopping parent segments at the repository root.
pub(super) fn join_relative_import_path(base_dir: &str, spec: &str) -> String {
    let mut parts: Vec<&str> = if base_dir.is_empty() {
        Vec::new()
    } else {
        base_dir.split('/').collect()
    };
    for seg in spec.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_relative_import_path_normalizes() {
        assert_eq!(
            join_relative_import_path("app/sub", "./util"),
            "app/sub/util"
        );
        assert_eq!(join_relative_import_path("app/sub", "../util"), "app/util");
        assert_eq!(join_relative_import_path("", "./util"), "util");
    }
}
