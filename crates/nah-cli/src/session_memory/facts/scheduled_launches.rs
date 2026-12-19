use nah_proto::effinterp_proto::{ExecutionNode, Plan};

use super::super::base_name;
use super::program_execution::ProgramContent;
use super::{CallFacts, World, argv_literal, concrete_path};

impl CallFacts {
    /// `crontab FILE` and `launchctl load|bootstrap ... PLIST` install entries
    /// that run their programs later, outside any hooked call. The engine
    /// reads neither file's command lines, so their absolute paths are read
    /// here, from what the source holds when the scheduler reads it: this
    /// call's last earlier write, else the file on disk.
    pub(super) fn add_scheduled_launches(
        &mut self,
        plan: &Plan,
        node: &ExecutionNode,
        writes_start: usize,
        effect_offset: usize,
        world: &dyn World,
    ) {
        let argv: Vec<&str> = node.argv.iter().filter_map(argv_literal).collect();
        let Some(program) = argv.first().map(|program| base_name(program)) else {
            return;
        };
        let file = match program {
            "crontab" => argv[1..]
                .iter()
                .find(|arg| !arg.starts_with('-'))
                .copied()
                .filter(|_| !argv.iter().any(|arg| matches!(*arg, "-l" | "-r" | "-e"))),
            "launchctl"
                if argv
                    .get(1)
                    .is_some_and(|verb| matches!(*verb, "load" | "bootstrap")) =>
            {
                argv.last().copied().filter(|arg| arg.ends_with(".plist"))
            }
            _ => None,
        };
        let Some(file) = file else {
            return;
        };
        let cwd = node.cwd.as_ref().and_then(concrete_path).unwrap_or("/");
        let file = world.canonical(&if file.starts_with('/') {
            file.to_owned()
        } else {
            format!("{cwd}/{file}")
        });
        let node_index = plan
            .execution_graph
            .nodes
            .iter()
            .position(|candidate| std::ptr::eq(candidate, node))
            .unwrap_or(usize::MAX);
        let installed_at = plan
            .effects
            .iter()
            .position(|effect| effect.execution.0 as usize == node_index)
            .map_or(usize::MAX, |local| effect_offset + local);
        let content = self.writes[writes_start..]
            .iter()
            .rev()
            .find(|write| write.path == file && write.at < installed_at)
            .map(|write| write.content.clone())
            .or_else(|| world.text(&file).ok());
        let Some(content) = content else {
            return;
        };
        // The entry runs whatever the file holds when it fires, so every
        // path it names is pending, present or not.
        for path in scheduled_paths(&content, program == "crontab") {
            let path = world.canonical(&path);
            let launch = (path.clone(), program.to_owned(), true);
            if !self.launches.contains(&launch) {
                self.launches.push(launch);
            }
            let entry = ProgramContent {
                digest: world.digest(&path),
                path: Some(path),
                argv: Vec::new(),
                followed: false,
            };
            if !self.programs.contains(&entry) {
                self.programs.push(entry);
            }
            self.runs_code = true;
        }
    }
}

/// Absolute paths in a crontab's command fields or a plist's strings.
fn scheduled_paths(content: &str, crontab: bool) -> Vec<String> {
    let words: Vec<&str> = if crontab {
        content
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .filter(|line| {
                let first = line.split_whitespace().next().unwrap_or_default();
                !first.contains('=')
            })
            .flat_map(|line| {
                let skip = if line.starts_with('@') { 1 } else { 5 };
                line.split_whitespace().skip(skip)
            })
            .collect()
    } else {
        content
            .split("<string>")
            .skip(1)
            .filter_map(|rest| rest.split("</string>").next())
            .collect()
    };
    words
        .into_iter()
        .map(|word| word.trim_matches(['"', '\'', ';']))
        .filter(|word| word.starts_with('/') && word.len() > 1)
        .map(str::to_owned)
        .collect()
}
