//! SQL COPY file effects pair a table write with a file read on import
//! and a table read with a file write on export.

use effinterp_proto::{CoverageLevel, Domain, ResourceExpr, ResourceIdentity};

use crate::builder::PlanBuilder;
use crate::value::unresolved_resource;

use super::SqlCtx;
use super::lex::{Lexeme, SqlTok};
use super::object_names::read_name;
use super::statement_effects::{SqlEmission, text_attr_value};
use super::tokens::keyword;

impl SqlCtx<'_> {
    /// COPY table FROM|TO 'file': a table read/write plus a filesystem effect
    /// on the file. `COPY table TO 'f'` exports (reads table, writes file);
    /// `COPY table FROM 'f'` imports (writes table, reads file).
    pub(super) fn copy_sql_file(
        &self,
        builder: &mut PlanBuilder,
        toks: &[Lexeme],
        e: &SqlEmission,
    ) {
        let Some((name, next)) = read_name(self.dialect, toks, 1) else {
            self.unsupported_sql(builder, e.span, "copy without a resolvable table");
            return;
        };
        let table = self.sql_table_resource(&name, e);
        // Direction keyword after the (optional) column list.
        let dir = (next..toks.len()).find_map(|i| match keyword(toks, i).as_deref() {
            Some("FROM") => Some("from"),
            Some("TO") => Some("to"),
            _ => None,
        });
        let file = toks.iter().find_map(|t| match &t.tok {
            SqlTok::Str(s) => Some(s.clone()),
            _ => None,
        });
        match dir {
            Some("from") => {
                self.emit_sql_effect(
                    builder,
                    e,
                    "database.write",
                    table,
                    vec![("action", text_attr_value("insert"))],
                );
                self.file_effect(builder, e, "filesystem.read", file);
            }
            Some("to") => {
                self.emit_sql_effect(builder, e, "database.read", table, Vec::new());
                self.file_effect(builder, e, "filesystem.write", file);
            }
            _ => self.unsupported_sql(builder, e.span, "copy without FROM/TO direction"),
        }
    }

    fn file_effect(
        &self,
        builder: &mut PlanBuilder,
        e: &SqlEmission,
        operation: &str,
        file: Option<String>,
    ) {
        builder.declare_coverage(Domain::new("filesystem"), CoverageLevel::Full);
        let resource = match file {
            Some(path) => ResourceExpr::Concrete {
                identity: ResourceIdentity::FsPath { path },
            },
            None => unresolved_resource("filesystem"),
        };
        self.emit_sql_effect(builder, e, operation, resource, Vec::new());
    }
}
