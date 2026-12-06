//! Dispatch of modeled Python standard-library and HTTP client APIs.
//!
//! Receiver models run before canonical callee dispatch. A handled call can
//! skip the ordinary walk of nested calls.

mod archive_calls;
mod ctypes_libc;
mod dynamic_code;
mod environment_calls;
mod external_methods;
mod filesystem_calls;
mod logging_calls;
mod modeled_values;
mod network_calls;
mod pathlib_methods;
mod process_resources;
mod safe_calls;
mod temporary_paths;

use rustpython_parser::ast::{self, Expr};
use rustpython_parser::text_size::TextRange;

use super::PythonWalker;
use super::call_resolution::python_call_argument;
use super::decoders::is_python_stream_decoder;
use super::literal_values::int_literal;
use super::resolve::str_literal;
use dynamic_code::literal_compile_source;
use filesystem_calls::chmod_grants;

pub use external_methods::python_external_method_effects;
pub(super) use external_methods::python_external_type;
pub(super) use logging_calls::{LoggingFunction, LoggingTrace};
pub(super) use modeled_values::PythonModeledValue;
pub(super) use network_calls::{PythonNetworkReceiver, PythonNetworkReceiverKind};
pub(super) use pathlib_methods::pathlib_object_resource;
pub(super) use safe_calls::PythonExactValue;

const MAX_EXACT_VALUE_DEPTH: usize = 32;
const MAX_WHICH_SEARCH_PATHS: usize = 64;

/// Check a Python call signature's shape. Import identity and operand evidence
/// are checked separately.
pub(super) fn python_call_signature_matches(
    call: &ast::ExprCall,
    min: usize,
    max: usize,
    keywords: &[&str],
) -> bool {
    let mut seen = std::collections::HashSet::new();
    (min..=max).contains(&call.args.len())
        && !call.args.iter().any(|arg| matches!(arg, Expr::Starred(_)))
        && call.keywords.iter().all(|kw| {
            kw.arg
                .as_ref()
                .is_some_and(|name| keywords.contains(&name.as_str()) && seen.insert(name.as_str()))
        })
}

impl PythonWalker<'_, '_> {
    /// Model one known Python effect API call. Returns false when the call
    /// belongs to local or unmodeled code and the execution walker must handle it.
    pub(super) fn model_call(&mut self, call: &ast::ExprCall, span: TextRange) -> bool {
        if self.known_logging_threshold_change(call) {
            return true;
        }
        if self.memory_tar_call(call) {
            return true;
        }
        if self.model_file_tar_extraction(call, span) {
            return true;
        }
        if self.model_file_tar_add(call, span) {
            return true;
        }
        if self.model_ctypes_libc(call, span) {
            return true;
        }
        if self.model_chained_file_write(call, span) {
            return true;
        }
        self.update_write_handles(call);
        self.close_socket_receiver(call);
        if self.model_pathlib_method(call, span) {
            return true;
        }
        if self.model_network_method(call, span) {
            return true;
        }
        let Some(name) = self.imports.resolve_callee(&call.func) else {
            return false;
        };
        if self.logging_level_call(&name, call) {
            return true;
        }
        if name == "json.dump"
            && let Some(Expr::Call(open)) = call.args.get(1)
            && self.json_dump_to_open(call, open, span)
        {
            return true;
        }
        if self.stdlib_resource_call(call, &name, span) {
            return true;
        }
        let printed_environ = self.printed_environ(&name, call);
        self.given_environ_printed(&name, call);
        match name.as_str() {
            "logging.basicConfig" | "logging.FileHandler" => {
                return self.model_logging_call(&name, call);
            }
            "open" | "io.open" | "io.FileIO" => self.builtin_open(call, span),
            "os.open" => self.os_open(call, span),
            "eval" | "exec" => self.model_eval_or_exec(&name, call, span),
            "runpy.run_path" => self.model_run_path(&name, call, span),
            // A literal module name is an ordinary import, not dynamic code.
            "__import__" | "builtins.__import__" | "importlib.import_module"
                if call.keywords.is_empty()
                    && call.args.len() == 1
                    && call.args.first().and_then(str_literal).is_some() =>
            {
                let module = str_literal(&call.args[0]).expect("literal import name");
                if !module.starts_with('.') {
                    self.import_python_module(&module, &[], span);
                }
            }
            // Compiling literal source runs nothing; running the code object
            // is the `exec`/`eval` that receives it.
            "compile" if literal_compile_source(call).is_some() => {}
            "__import__" | "compile" | "os.exec" => self.opaque_call(&name, span),
            // `os.removedirs` also prunes parents that become empty; only the
            // named leaf is certain to go.
            "os.remove" | "os.unlink" | "os.rmdir" | "os.removedirs" => {
                self.fs_op(call, 0, "filesystem.delete", &[], span);
            }
            "os.mkdir" => {
                self.fs_op(call, 0, "filesystem.create", &[], span);
            }
            "os.makedirs" => {
                self.fs_op(call, 0, "filesystem.create", &[("parents", true)], span);
            }
            "os.rename" | "os.replace" => self.model_os_rename(call, span),
            "os.chmod" => {
                let grants = chmod_grants(python_call_argument(call, 1, "mode"));
                let effect = self.fs_op(call, 0, "filesystem.metadata", &grants, span);
                self.set_effect_action(effect, "chmod");
            }
            "os.chown" => {
                let effect = self.fs_op(call, 0, "filesystem.metadata", &[], span);
                self.set_effect_action(effect, "chown");
            }
            // `lchown` is `chown` on a symlink itself rather than its target.
            "os.lchown" => {
                let effect = self.fs_op(call, 0, "filesystem.metadata", &[], span);
                self.set_effect_action(effect, "chown");
            }
            "os.chdir" => self.os_chdir(call, span),
            "os.execl" | "os.execle" | "os.execlp" | "os.execlpe" | "os.execv" | "os.execve"
            | "os.execvp" | "os.execvpe" | "os.spawnl" | "os.spawnle" | "os.spawnlp"
            | "os.spawnlpe" | "os.spawnv" | "os.spawnve" | "os.spawnvp" | "os.spawnvpe"
            | "os.posix_spawn" | "os.posix_spawnp" => self.os_exec(&name, call, span),
            "os.link" | "os.symlink" => self.model_os_link(&name, call, span),
            // Stat probes are metadata reads, not metadata mutations.
            "os.stat" | "os.lstat" => {
                self.fs_op(call, 0, "filesystem.read", &[("metadata", true)], span);
            }
            "os.listdir" | "os.scandir" => {
                self.fs_op(call, 0, "filesystem.read", &[], span);
            }
            "os.truncate" => {
                self.fs_op(call, 0, "filesystem.write", &[], span);
            }
            "shutil.rmtree" => {
                self.fs_op(call, 0, "filesystem.delete", &[("recursive", true)], span);
            }
            "tarfile.open" => return self.model_file_tar_open(call, span),
            "shutil.unpack_archive" => return self.model_unpack_archive(call, span),
            "shutil.copy" | "shutil.copy2" | "shutil.copyfile" | "shutil.copytree" => {
                self.model_shutil_copy(call, span)
            }
            "shutil.move" => self.model_shutil_move(call, span),
            "os.getenv"
            | "os.environ.get"
            | "os.putenv"
            | "os.unsetenv"
            | "os.setenv"
            | "os.environ.pop"
            | "os.environ.setdefault"
            | "os.environ.clear" => self.model_environment_call(&name, call, span),
            "os.environ.update" => self.model_environment_update(call, span),
            _ if printed_environ.is_some() => {
                self.environ_printed(printed_environ.unwrap_or_default(), span)
            }
            _ if is_python_stream_decoder(&name) => self.stream_decode(span, &name),
            "os.system" | "os.popen" => self.os_system(call, span),
            "socket.create_connection" => self.model_socket_create_connection(call, span),
            "os.dup2" if self.capture.is_none() && self.socket_onto_stdin(call) => {
                self.connect_socket_stdin(call, span);
            }
            // Any other `os.dup2` onto descriptor 0 replaces that input.
            "os.dup2" if python_call_argument(call, 1, "fd2").and_then(int_literal) == Some(0) => {
                self.stdin_connection = None;
                return false;
            }
            // `pty.spawn(argv)` runs the program on a new terminal and copies
            // this process's standard input to it. The argv is modeled even
            // without a connection; terminal setup and callbacks retain the
            // call's boundary.
            "pty.spawn" => {
                self.subprocess(call, python_call_argument(call, 0, "argv"), false, span);
                return false;
            }
            "subprocess.run"
            | "subprocess.call"
            | "subprocess.check_call"
            | "subprocess.check_output"
            | "subprocess.Popen" => {
                self.model_subprocess_with_stdin(call, span);
            }
            // Both always run `cmd` through the shell.
            "subprocess.getoutput" | "subprocess.getstatusoutput" => {
                self.subprocess(call, python_call_argument(call, 0, "cmd"), true, span)
            }
            "asyncio.create_subprocess_exec"
            | "asyncio.subprocess.create_subprocess_exec"
            | "asyncio.create_subprocess_shell"
            | "asyncio.subprocess.create_subprocess_shell" => {
                self.asyncio_subprocess(&name, call, span)
            }
            "requests.get"
            | "requests.post"
            | "requests.put"
            | "requests.delete"
            | "requests.patch"
            | "requests.head"
            | "requests.options"
            | "requests.request"
            | "httpx.get"
            | "httpx.post"
            | "httpx.put"
            | "httpx.delete"
            | "httpx.patch"
            | "httpx.head"
            | "httpx.options"
            | "httpx.request"
            | "httpx.stream"
            | "urllib.request.urlopen" => self.model_python_http_call(&name, call, span),
            "urllib.request.urlretrieve" => self.urlretrieve(call, span),
            "asyncio.run"
            | "asyncio.gather"
            | "asyncio.wait"
            | "asyncio.wait_for"
            | "asyncio.as_completed"
            | "asyncio.create_task"
            | "asyncio.ensure_future"
            | "asyncio.run_coroutine_threadsafe" => {}
            "pathlib.Path"
            | "pathlib.PurePath"
            | "pathlib.PosixPath"
            | "pathlib.PurePosixPath"
            | "pathlib.Path.home"
            | "pathlib.PosixPath.home"
            | "pathlib.Path.cwd"
            | "pathlib.PosixPath.cwd" => {}
            _ => return false,
        }
        true
    }

    fn stdlib_resource_call(&mut self, call: &ast::ExprCall, name: &str, span: TextRange) -> bool {
        // Even an unhandled call reserves this span before the next dispatch.
        let node = self.span_node(span);
        match name {
            "os.path.expanduser" | "os.path.expandvars" => {
                self.model_environment_path_expansion(call, node)
            }
            "os.path.exists" | "os.path.isfile" | "os.path.isdir" | "os.path.getsize"
            | "os.path.realpath" | "os.path.getmtime" => self.model_path_metadata_probe(call, span),
            "glob.glob" | "glob.iglob" | "os.walk" => {
                self.model_directory_traversal(name, call, span, node)
            }
            "tempfile.mkdtemp"
            | "tempfile.mkstemp"
            | "tempfile.TemporaryDirectory"
            | "tempfile.NamedTemporaryFile" => self.model_tempfile_create(name, call, node),
            "zipfile.ZipFile" => self.model_zipfile_open(call, span),
            "shutil.which" => self.model_shutil_which(name, call, span, node),
            "os.kill" | "os.killpg" => self.model_os_signal(call, node),
            "urllib.request.Request" => self.modeled_value(&Expr::Call(call.clone())).is_some(),
            _ => false,
        }
    }
}
