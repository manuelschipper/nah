use super::ModuleRegistry;

impl ModuleRegistry {
    /// Resolve a Java class import such as `com.example.util.Helper` to
    /// `com/example/util/Helper.java`. Try the repository root before suffix
    /// matches under other source roots. Standard-library and external types
    /// with no matching file stay unresolved.
    pub(super) fn resolve_java_import(&self, fqn: &str) -> Option<String> {
        let rel = format!("{}.java", fqn.replace('.', "/"));
        if self.files.contains_key(&rel) {
            return Some(rel);
        }
        let suffix = format!("/{rel}");
        self.files.keys().find(|p| p.ends_with(&suffix)).cloned()
    }
}
