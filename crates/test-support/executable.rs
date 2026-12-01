use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, Stdio};

/// Create a test executable outside the parallel test process. A sibling
/// test's fork can inherit an open write descriptor, even one that the parent
/// closes before renaming the file. Linux refuses to execute that inode
/// (ETXTBSY) until every such descriptor closes.
pub(crate) fn write_test_executable(path: &Path, mut contents: impl Read, mode: u32) {
    let mut child = Command::new("/bin/sh")
        .args(["-c", "/bin/cat > \"$1\" && /bin/chmod \"$2\" \"$1\"", "sh"])
        .arg(path)
        .arg(format!("{mode:o}"))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    io::copy(&mut contents, &mut child.stdin.take().unwrap()).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "create test executable: {output:?}"
    );
}
