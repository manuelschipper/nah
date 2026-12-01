use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain, OsDialect,
    ProvenanceRef,
};

use crate::builder::PlanBuilder;
use crate::models::args::{
    FlagSpec, canonical_long_option, scan_with_prefix_table, scan_with_value_indices,
};
use crate::models::common::{Attrs, arg_effect, operand_effect, program_input_attrs};
use crate::models::{InvocationCtx, PrintedShape};
use crate::word::Word;

use super::{CLOCK_SET, has_system_flag, host_system};

const GNU_DATE_LONG_OPTIONS: &[&str] = &[
    "--date",
    "--debug",
    "--file",
    "--help",
    "--iso-8601",
    "--reference",
    "--resolution",
    "--rfc-2822",
    "--rfc-3339",
    "--rfc-822",
    "--rfc-email",
    "--set",
    "--uct",
    "--universal",
    "--utc",
    "--version",
];

/// `date [-u] +FORMAT` prints one path segment when FORMAT holds at least
/// one conversion, every conversion prints a number (`%Y`, `%m`, `%d`,
/// `%F`, `%H`, `%M`, `%S`, `%T`, `%s`, ...), and the rest is letters, digits
/// and `-_.:,+@=`, not starting with `.`. `%D` prints `/`, `%e`, `%k` and
/// `%l` pad with a space, names (`%a`, `%b`) follow the locale, and
/// modifiers (`%-d`, `%Od`) differ between GNU and BSD `date`; macOS's
/// `date` rejects `--utc`.
pub(super) fn date_printed_shape(argv: &[Word]) -> Option<PrintedShape> {
    let words = argv[1..]
        .iter()
        .map(Word::as_literal)
        .collect::<Option<Vec<_>>>()?;
    let (format, options) = words.split_last()?;
    let format = format.strip_prefix('+')?;
    if !options.iter().all(|option| *option == "-u") || format.starts_with('.') {
        return None;
    }
    let mut conversions = 0;
    let mut characters = format.chars();
    while let Some(character) = characters.next() {
        if character == '%' {
            match characters.next()? {
                'C' | 'd' | 'F' | 'G' | 'g' | 'H' | 'I' | 'j' | 'm' | 'M' | 'R' | 's' | 'S'
                | 'T' | 'u' | 'U' | 'V' | 'w' | 'W' | 'y' | 'Y' | 'z' => conversions += 1,
                _ => return None,
            }
        } else if !(character.is_ascii_alphanumeric() || "-_.:,+@=".contains(character)) {
            return None;
        }
    }
    (conversions > 0).then_some(PrintedShape::Segment)
}

/// Model display inputs and clock changes named by date.
pub(super) fn model_date(builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
    let macos = ctx.utility_dialect(builder) == OsDialect::Macos;
    let attributes = Attrs::new();
    let mut set = false;
    let mut bad = false;
    let mut terminal = false;
    let mut has_date = false;
    let mut has_file = false;
    let mut option_format = false;
    let mut positional_format_count = 0;
    let mut unknown = Vec::new();
    let mut i = 1;
    while i < ctx.argv.len() {
        let raw = ctx.argv[i].as_literal();
        let option = raw
            .filter(|_| !macos)
            .map(|word| canonical_long_option(word, GNU_DATE_LONG_OPTIONS));
        match option.as_deref().or(raw) {
            Some("-s" | "--set") => {
                set = true;
                if i + 1 < ctx.argv.len() {
                    i += 1;
                } else {
                    bad = true;
                }
            }
            Some(s) if s.starts_with("--set=") => set = true,
            Some("-d" | "--date") => {
                has_date = true;
                if i + 1 < ctx.argv.len() {
                    i += 1;
                } else {
                    bad = true;
                }
            }
            Some("-j") if macos => {}
            Some("-f") if macos => {
                if i + 2 < ctx.argv.len() {
                    i += 2;
                } else {
                    bad = true;
                }
            }
            Some("-f" | "--file") => {
                has_file = true;
                if i + 1 < ctx.argv.len() {
                    i += 1;
                } else {
                    bad = true;
                }
            }
            Some("--rfc-3339") => {
                option_format = true;
                if i + 1 < ctx.argv.len() {
                    if !matches!(
                        ctx.argv[i + 1].as_literal(),
                        Some("date" | "seconds" | "ns")
                    ) {
                        bad = true;
                    }
                    i += 1;
                } else {
                    bad = true;
                }
            }
            Some("-R" | "--rfc-email") => option_format = true,
            Some("-u" | "--utc" | "--universal") => {}
            Some(s) if s.starts_with("--file=") => {
                has_file = true;
                if s == "--file=" {
                    bad = true;
                }
            }
            Some(s) if s.starts_with("--date=") => {
                has_date = true;
            }
            Some(s) if s.starts_with('+') => {
                positional_format_count += 1;
                if positional_format_count > 1 {
                    bad = true;
                }
            }
            Some(s) if s.starts_with("-I") => {
                option_format = true;
                let precision = &s[2..];
                if !precision.is_empty()
                    && !matches!(precision, "date" | "hours" | "minutes" | "seconds" | "ns")
                {
                    bad = true;
                }
            }
            Some(s) if s.starts_with("--rfc-3339=") => {
                option_format = true;
                if !matches!(&s["--rfc-3339=".len()..], "date" | "seconds" | "ns") {
                    bad = true;
                }
            }
            Some("--help" | "--version") => terminal = true,
            Some("--debug") => {}
            _ => {
                bad = true;
                if let Some(word) = raw.filter(|word| word.starts_with("--")) {
                    unknown.push(word);
                }
            }
        }
        i += 1;
    }
    // --help and --version print their text and exit before date
    // interprets an operand or touches the clock.
    if terminal {
        return;
    }
    if has_date && has_file || set && (has_date || has_file) {
        bad = true;
    }
    if option_format && positional_format_count != 0 {
        bad = true;
    }

    const SPEC: FlagSpec<'static> = FlagSpec {
        allow_abbreviation: false,
        value_flags: &["-s", "--set", "-d", "--date", "-f", "--file", "--rfc-3339"],
        known_flags: &[],
    };
    let value_indices = ctx.tracks_host_context_environment();
    let scanned = if macos {
        scan_with_value_indices(ctx.argv, &SPEC, value_indices)
    } else {
        scan_with_prefix_table(ctx.argv, &SPEC, value_indices, GNU_DATE_LONG_OPTIONS)
    };
    // BSD date uses -f for the format of its date operand. GNU's long
    // spelling still identifies a file in the reading that accepts it.
    let file_options: &[&str] = if macos {
        &["--file"]
    } else {
        &["-f", "--file"]
    };
    if let Some((index, file)) = scanned.values_of(file_options).into_iter().last()
        && !matches!(file.as_literal(), Some("" | "-"))
    {
        operand_effect(
            builder,
            ctx,
            node,
            index,
            file,
            "filesystem.read",
            program_input_attrs(),
        );
    }
    if set {
        arg_effect(builder, ctx, node, 0, CLOCK_SET, host_system(), attributes);
    }
    if bad {
        builder.argument_rejection(node, "date may reject these arguments");
        builder.boundary(Boundary {
            reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
            class: BoundaryClass::Unsupported,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: vec![
                Domain::new("filesystem"),
                Domain::new("process"),
                Domain::new("system"),
            ],
            provenance: vec![node],
            limit: None,
            detail: (!unknown.is_empty())
                .then(|| format!("unknown date options: {}", unknown.join(", "))),
        });
        for domain in ["filesystem", "process", "system"] {
            builder.declare_coverage(Domain::new(domain), CoverageLevel::Partial);
        }
    }
}

/// Model timedatectl clock changes. Setting the timezone or NTP counts as a clock change.
pub(super) fn model_timedatectl(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
) {
    let attributes = Attrs::new();
    if matches!(
        ctx.argv.get(1).and_then(Word::as_literal),
        Some("set-time" | "set-timezone" | "set-ntp")
    ) {
        arg_effect(builder, ctx, node, 1, CLOCK_SET, host_system(), attributes);
    }
}

/// Model hwclock. Copying either clock to the other or setting the hardware clock emits a clock change.
pub(super) fn model_hwclock(builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
    let attributes = Attrs::new();
    if ["--systohc", "-w", "--hctosys", "-s", "--set"]
        .iter()
        .any(|f| has_system_flag(ctx, f))
    {
        arg_effect(builder, ctx, node, 0, CLOCK_SET, host_system(), attributes);
    }
}
