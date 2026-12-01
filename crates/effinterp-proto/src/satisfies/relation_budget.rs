use super::{MatchReason, RELATION_BYTE_LIMIT, RELATION_DEPTH_LIMIT, RELATION_WORK_LIMIT};
use crate::{ResourceExpr, ResourceIdentity, ResourcePattern};
use serde::Serialize;

/// The relation budget charges visits and inspected bytes against the same
/// work allowance. Strings and patterns reserve scratch before parsing or
/// cloning, and recursion stops before traversing a child at depth 64.
#[derive(Default)]
pub(super) struct RelationBudget {
    pub(super) work: usize,
    pub(super) bytes: usize,
}
impl RelationBudget {
    pub(super) fn charge(&mut self, work: usize, bytes: usize) -> Result<(), MatchReason> {
        self.work = self.work.saturating_add(work);
        self.bytes = self.bytes.saturating_add(bytes);
        if self.work > RELATION_WORK_LIMIT || self.bytes > RELATION_BYTE_LIMIT {
            Err(MatchReason::Limit)
        } else {
            Ok(())
        }
    }
    pub(super) fn expr(&mut self, expr: &ResourceExpr, depth: usize) -> Result<(), MatchReason> {
        if depth >= RELATION_DEPTH_LIMIT {
            return Err(MatchReason::Limit);
        }
        self.charge(1, 256)?;
        match expr {
            ResourceExpr::Concrete { identity } => self.identity(identity, depth + 1),
            ResourceExpr::Literal { value }
            | ResourceExpr::Parameter { name: value }
            | ResourceExpr::Environment { name: value } => self.charge(value.len(), value.len()),
            ResourceExpr::Unresolved { family } => self.charge(family.0.len(), family.0.len()),
            ResourceExpr::Property { base, name } => {
                self.charge(name.len(), name.len())?;
                self.expr(base, depth + 1)
            }
            ResourceExpr::Join { parts }
            | ResourceExpr::Union {
                alternatives: parts,
            } => {
                if parts.is_empty() {
                    return Err(MatchReason::InvalidInput);
                }
                for part in parts {
                    self.expr(part, depth + 1)?;
                }
                Ok(())
            }
            ResourceExpr::Pattern { pattern } => self.pattern(pattern, depth + 1),
        }
    }
    pub(super) fn identity(
        &mut self,
        identity: &ResourceIdentity,
        depth: usize,
    ) -> Result<(), MatchReason> {
        if depth >= RELATION_DEPTH_LIMIT {
            return Err(MatchReason::Limit);
        }
        if let Some(scope) = identity.scope() {
            for value in scope.values() {
                self.expr(value, depth + 1)?;
            }
        }
        for value in identity.infrastructure_values() {
            self.expr(value, depth + 1)?;
        }
        match identity {
            ResourceIdentity::Artifact {
                endpoint,
                name,
                reference,
                ..
            } => {
                for value in [endpoint.as_ref(), name.as_ref()]
                    .into_iter()
                    .chain(reference.value())
                {
                    self.expr(value, depth + 1)?;
                }
            }
            ResourceIdentity::Process { argv, cwd, .. } => {
                if argv.len() > crate::resource::MAX_PROCESS_ARGV {
                    return Err(MatchReason::InvalidInput);
                }
                for arg in argv {
                    self.expr(arg, depth + 1)?;
                }
                if let Some(cwd) = cwd {
                    self.expr(cwd, depth + 1)?;
                }
            }
            ResourceIdentity::GitRepository {
                worktree,
                git_dir,
                pathspec,
            } => {
                for expr in worktree.iter().chain(git_dir).chain(pathspec) {
                    self.expr(expr, depth + 1)?;
                }
            }
            ResourceIdentity::Container { storage, .. } => {
                for item in storage {
                    match item {
                        crate::ContainerStorage::BindMount {
                            host_path,
                            container_path,
                            ..
                        } => {
                            self.expr(host_path, depth + 1)?;
                            self.expr(container_path, depth + 1)?;
                        }
                        crate::ContainerStorage::Volume { container_path, .. } => {
                            self.expr(container_path, depth + 1)?
                        }
                    }
                }
            }
            _ => (),
        }
        self.serialized(identity)?;
        if crate::validate::selector_identity_is_valid(identity) {
            Ok(())
        } else {
            Err(MatchReason::InvalidInput)
        }
    }
    pub(super) fn serialized(&mut self, value: &impl Serialize) -> Result<(), MatchReason> {
        value
            .serialize(&mut InputInspector {
                budget: self,
                depth: 0,
            })
            .map_err(|_| MatchReason::Limit)
    }
    pub(super) fn pattern(
        &mut self,
        pattern: &ResourcePattern,
        depth: usize,
    ) -> Result<(), MatchReason> {
        if let ResourcePattern::Process { argv_prefix, .. } = pattern {
            if argv_prefix.len() > crate::resource::MAX_PROCESS_ARGV {
                return Err(MatchReason::InvalidInput);
            }
            for arg in argv_prefix {
                self.expr(arg, depth + 1)?;
            }
        }
        self.serialized(pattern)?;
        for text in pattern.texts() {
            self.charge(text.len(), text.len().saturating_mul(64))?;
        }
        if let ResourcePattern::Process {
            executable: crate::TextField::Glob { glob },
            ..
        } = pattern
        {
            self.charge(glob.len(), glob.len().saturating_mul(64))?;
        }
        pattern.validate_syntax().map_err(|e| match e {
            crate::glob::GlobError::Limit => MatchReason::Limit,
            _ => MatchReason::InvalidInput,
        })
    }
}

/// Standalone pattern validation has the same relation limits as a query.
pub(crate) fn validate_pattern_input(pattern: &ResourcePattern) -> Result<(), MatchReason> {
    RelationBudget::default().pattern(pattern, 0)
}

// Inspect borrowed values before JSON encoding can scan or allocate an oversized
// string. Container and string reservations bound later canonicalization scratch.
struct InputInspector<'a> {
    budget: &'a mut RelationBudget,
    depth: usize,
}
struct InspectedFields<'a, 'b>(&'a mut InputInspector<'b>);
#[derive(Debug)]
struct InputLimit;
impl std::fmt::Display for InputLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("relation input limit")
    }
}
impl std::error::Error for InputLimit {}
impl serde::ser::Error for InputLimit {
    fn custom<T: std::fmt::Display>(_: T) -> Self {
        Self
    }
}
impl<'b> InputInspector<'b> {
    fn charge(&mut self, work: usize, bytes: usize) -> Result<(), InputLimit> {
        self.budget.charge(work, bytes).map_err(|_| InputLimit)
    }
    fn fields<'a>(&'a mut self, count: usize) -> Result<InspectedFields<'a, 'b>, InputLimit> {
        if self.depth >= RELATION_DEPTH_LIMIT {
            return Err(InputLimit);
        }
        self.charge(count.saturating_add(1), 256)?;
        self.depth += 1;
        Ok(InspectedFields(self))
    }
}
impl<'a, 'b> serde::Serializer for &'a mut InputInspector<'b> {
    type Ok = ();
    type Error = InputLimit;
    type SerializeSeq = InspectedFields<'a, 'b>;
    type SerializeTuple = InspectedFields<'a, 'b>;
    type SerializeTupleStruct = InspectedFields<'a, 'b>;
    type SerializeTupleVariant = InspectedFields<'a, 'b>;
    type SerializeMap = InspectedFields<'a, 'b>;
    type SerializeStruct = InspectedFields<'a, 'b>;
    type SerializeStructVariant = InspectedFields<'a, 'b>;
    fn serialize_bool(self, _: bool) -> Result<(), InputLimit> {
        self.charge(1, 0)
    }
    fn serialize_i8(self, _: i8) -> Result<(), InputLimit> {
        self.charge(1, 0)
    }
    fn serialize_i16(self, _: i16) -> Result<(), InputLimit> {
        self.charge(1, 0)
    }
    fn serialize_i32(self, _: i32) -> Result<(), InputLimit> {
        self.charge(1, 0)
    }
    fn serialize_i64(self, _: i64) -> Result<(), InputLimit> {
        self.charge(1, 0)
    }
    fn serialize_u8(self, _: u8) -> Result<(), InputLimit> {
        self.charge(1, 0)
    }
    fn serialize_u16(self, _: u16) -> Result<(), InputLimit> {
        self.charge(1, 0)
    }
    fn serialize_u32(self, _: u32) -> Result<(), InputLimit> {
        self.charge(1, 0)
    }
    fn serialize_u64(self, _: u64) -> Result<(), InputLimit> {
        self.charge(1, 0)
    }
    fn serialize_f32(self, _: f32) -> Result<(), InputLimit> {
        self.charge(1, 0)
    }
    fn serialize_f64(self, _: f64) -> Result<(), InputLimit> {
        self.charge(1, 0)
    }
    fn serialize_char(self, _: char) -> Result<(), InputLimit> {
        self.charge(1, 0)
    }
    fn serialize_i128(self, _: i128) -> Result<(), InputLimit> {
        self.charge(1, 0)
    }
    fn serialize_u128(self, _: u128) -> Result<(), InputLimit> {
        self.charge(1, 0)
    }

    fn serialize_str(self, value: &str) -> Result<(), InputLimit> {
        self.charge(
            value.len().saturating_add(1),
            value.len().saturating_mul(64),
        )
    }
    fn serialize_bytes(self, value: &[u8]) -> Result<(), InputLimit> {
        self.charge(
            value.len().saturating_add(1),
            value.len().saturating_mul(64),
        )
    }
    fn serialize_none(self) -> Result<(), InputLimit> {
        self.charge(1, 0)
    }
    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<(), InputLimit> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<(), InputLimit> {
        self.charge(1, 0)
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<(), InputLimit> {
        self.charge(1, 0)
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
    ) -> Result<(), InputLimit> {
        self.serialize_str(variant)
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<(), InputLimit> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<(), InputLimit> {
        self.charge(variant.len(), variant.len().saturating_mul(64))?;
        value.serialize(self)
    }
    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, InputLimit> {
        self.fields(len.unwrap_or(0))
    }
    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, InputLimit> {
        self.fields(len)
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleStruct, InputLimit> {
        self.fields(len)
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleVariant, InputLimit> {
        self.fields(len)
    }
    fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, InputLimit> {
        self.fields(len.unwrap_or(0))
    }
    fn serialize_struct(
        self,
        _: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStruct, InputLimit> {
        self.fields(len)
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStructVariant, InputLimit> {
        self.fields(len)
    }
}
impl serde::ser::SerializeSeq for InspectedFields<'_, '_> {
    type Ok = ();
    type Error = InputLimit;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), InputLimit> {
        value.serialize(&mut *self.0)
    }
    fn end(self) -> Result<(), InputLimit> {
        self.0.depth -= 1;
        Ok(())
    }
}
impl serde::ser::SerializeTuple for InspectedFields<'_, '_> {
    type Ok = ();
    type Error = InputLimit;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), InputLimit> {
        value.serialize(&mut *self.0)
    }
    fn end(self) -> Result<(), InputLimit> {
        self.0.depth -= 1;
        Ok(())
    }
}
impl serde::ser::SerializeTupleStruct for InspectedFields<'_, '_> {
    type Ok = ();
    type Error = InputLimit;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), InputLimit> {
        value.serialize(&mut *self.0)
    }
    fn end(self) -> Result<(), InputLimit> {
        self.0.depth -= 1;
        Ok(())
    }
}
impl serde::ser::SerializeTupleVariant for InspectedFields<'_, '_> {
    type Ok = ();
    type Error = InputLimit;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), InputLimit> {
        value.serialize(&mut *self.0)
    }
    fn end(self) -> Result<(), InputLimit> {
        self.0.depth -= 1;
        Ok(())
    }
}
impl serde::ser::SerializeMap for InspectedFields<'_, '_> {
    type Ok = ();
    type Error = InputLimit;
    fn serialize_key<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), InputLimit> {
        value.serialize(&mut *self.0)
    }
    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), InputLimit> {
        value.serialize(&mut *self.0)
    }
    fn end(self) -> Result<(), InputLimit> {
        self.0.depth -= 1;
        Ok(())
    }
}
impl serde::ser::SerializeStruct for InspectedFields<'_, '_> {
    type Ok = ();
    type Error = InputLimit;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), InputLimit> {
        self.0.charge(key.len(), key.len().saturating_mul(64))?;
        value.serialize(&mut *self.0)
    }
    fn end(self) -> Result<(), InputLimit> {
        self.0.depth -= 1;
        Ok(())
    }
}
impl serde::ser::SerializeStructVariant for InspectedFields<'_, '_> {
    type Ok = ();
    type Error = InputLimit;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), InputLimit> {
        self.0.charge(key.len(), key.len().saturating_mul(64))?;
        value.serialize(&mut *self.0)
    }
    fn end(self) -> Result<(), InputLimit> {
        self.0.depth -= 1;
        Ok(())
    }
}
