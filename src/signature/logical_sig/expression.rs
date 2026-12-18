/*
 *  Copyright (C) 2024 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License version 2 as
 *  published by the Free Software Foundation.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston,
 *  MA 02110-1301, USA.
 */

use std::fmt::{self, Write};

pub mod error;
pub use error::Parse as LogExprParseError;

/// Size of modifier match requirement and unique match requirement
type ModifierValue = usize;

/// An expression represents one or more indexes or other expressions bound by a
/// common operator (either & or |), and an optional modifier that futher refines
/// whether the expression matches.
#[derive(Debug)]
pub struct Expr {
    depth: u8,

    operation: Option<Operation>,

    /// Grouped elements that comprise this expression
    elements: Vec<Box<dyn Element>>,

    /// Optional modifier
    modifier: Option<Modifier>,
}

/// Required functionality of an expression `Element`
pub trait Element: fmt::Display + fmt::Debug {
    /// Whether or not this element represents a required or alternative match to
    /// all prior matches within the same expression.
    fn operation(&self) -> Option<Operation>;

    /// Set the operation for this element
    fn set_operation(&mut self, op: Option<Operation>);

    /// Return the optional modifier for this element
    fn modifier(&self) -> Option<Modifier>;

    /// Set the modifier for this element
    fn set_modifier(&mut self, op: Option<Modifier>);

    /// Return this element as a grouped expression when applicable.
    fn as_expr(&self) -> Option<&Expr> {
        None
    }

    /// Return this element as a subsignature index when applicable.
    fn as_sig_index(&self) -> Option<&SigIndex> {
        None
    }
}

/// An element's relationship to the prior element within the same expression.
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Operation {
    /// This element is required, and matching fails if this expression does not
    /// match, and no alternatives are encountered.
    And,
    /// This element provides an an alternative should prior matches fail
    Or,
}

#[derive(Debug)]
/// A reference (by index) to a sub-signature specified within this logical
/// signature.
pub struct SigIndex {
    operation: Option<Operation>,
    index: u8,
    modifier: Option<Modifier>,
}

#[derive(Debug, Clone, Copy)]
/// An element modifier. When specified, `match_req` is compared against the
/// number of matches found in the element, and must conform to the relationship
/// specified by `mod_op`
///
/// If `match_uniq` is specified, at least this many *unique* sub-signatures
/// must match, independent of the total number of matches.
pub struct Modifier {
    /// Relationsihp between number of matches and `match_req`
    pub mod_op: ModOp,
    /// Required number of matches
    pub match_req: ModifierValue,
    /// Minimum number of unique matches
    pub match_uniq: Option<ModifierValue>,
}

impl Expr {
    #[must_use]
    pub fn depth(&self) -> u8 {
        self.depth
    }

    #[must_use]
    pub fn elements(&self) -> &[Box<dyn Element>] {
        &self.elements
    }

    #[must_use]
    pub fn operation(&self) -> Option<Operation> {
        self.operation
    }

    #[must_use]
    pub fn modifier(&self) -> Option<Modifier> {
        self.modifier
    }
}

impl SigIndex {
    #[must_use]
    pub fn sig_index(&self) -> u8 {
        self.index
    }

    #[must_use]
    pub fn operation(&self) -> Option<Operation> {
        self.operation
    }

    #[must_use]
    pub fn modifier(&self) -> Option<Modifier> {
        self.modifier
    }
}

#[derive(Debug, Clone, Copy)]
pub enum ModOp {
    LessThan,
    Equal,
    GreaterThan,
}

/*********************************************************************
 * Expr
 *********************************************************************/

impl fmt::Display for Expr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(op) = self.operation() {
            write!(f, "{op}")?;
        }
        if self.depth > 0 {
            f.write_char('(')?;
        }
        for element in &self.elements {
            write!(f, "{element}")?;
        }
        if self.depth > 0 {
            f.write_char(')')?;
        }
        if let Some(modifier) = &self.modifier {
            write!(f, "{}{}", modifier.mod_op, modifier.match_req)?;
            if let Some(match_uniq) = modifier.match_uniq {
                write!(f, ",{match_uniq}")?;
            }
        }
        Ok(())
    }
}

impl Element for Expr {
    fn operation(&self) -> Option<Operation> {
        self.operation
    }

    fn set_operation(&mut self, op: Option<Operation>) {
        self.operation = op;
    }

    fn modifier(&self) -> Option<Modifier> {
        self.modifier
    }

    fn set_modifier(&mut self, modifier: Option<Modifier>) {
        self.modifier = modifier;
    }

    fn as_expr(&self) -> Option<&Expr> {
        Some(self)
    }
}

/*********************************************************************
 * Modifier
 *********************************************************************/

impl fmt::Display for Modifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.mod_op, self.match_req)?;
        if let Some(match_uniq) = self.match_uniq {
            write!(f, ",{match_uniq}")?;
        }
        Ok(())
    }
}

/*********************************************************************
 * Operation
 *********************************************************************/

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_char(match self {
            Operation::And => '&',
            Operation::Or => '|',
        })
    }
}

impl TryFrom<u8> for Operation {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            b'&' => Ok(Operation::And),
            b'|' => Ok(Operation::Or),
            _ => Err(()),
        }
    }
}

/*********************************************************************
 * Modifier Operation
 *********************************************************************/

impl fmt::Display for ModOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_char(match self {
            ModOp::LessThan => '<',
            ModOp::GreaterThan => '>',
            ModOp::Equal => '=',
        })
    }
}

impl TryFrom<u8> for ModOp {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            b'<' => Ok(ModOp::LessThan),
            b'=' => Ok(ModOp::Equal),
            b'>' => Ok(ModOp::GreaterThan),
            _ => Err(()),
        }
    }
}

/*********************************************************************
 * SigIndex
 *********************************************************************/

impl fmt::Display for SigIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(op) = self.operation() {
            write!(f, "{op}")?;
        }
        write!(f, "{}", self.index)?;
        if let Some(modifier) = &self.modifier {
            write!(f, "{}{}", modifier.mod_op, modifier.match_req)?;
            if let Some(match_uniq) = modifier.match_uniq {
                write!(f, ",{match_uniq}")?;
            }
        }
        Ok(())
    }
}

impl Element for SigIndex {
    fn operation(&self) -> Option<Operation> {
        self.operation
    }

    fn set_operation(&mut self, op: Option<Operation>) {
        self.operation = op;
    }

    fn modifier(&self) -> Option<Modifier> {
        self.modifier
    }

    fn set_modifier(&mut self, modifier: Option<Modifier>) {
        self.modifier = modifier;
    }

    fn as_sig_index(&self) -> Option<&SigIndex> {
        Some(self)
    }
}

/*********************************************************************
 * Element
 *********************************************************************/

impl TryFrom<&[u8]> for Box<dyn Element> {
    type Error = error::Parse;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        let mut parser = ExpressionParser {
            bytes: value,
            pos: 0,
        };
        parser.group(0)
    }
}

// Bound both parsing recursion and subsequent traversal of the expression tree.
const MAX_GROUP_DEPTH: u8 = 64;

struct ExpressionParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl ExpressionParser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_whitespace(&mut self) {
        while self.peek().is_some_and(|byte| byte.is_ascii_whitespace()) {
            self.pos += 1;
        }
    }

    fn position(&self) -> error::Position {
        self.peek()
            .map_or(error::Position::End, |_| self.pos.into())
    }

    fn number(&mut self) -> Result<Option<usize>, error::Parse> {
        let start = self.pos;
        let mut value = 0_usize;
        while let Some(byte @ b'0'..=b'9') = self.peek() {
            value = value
                .checked_mul(10)
                .and_then(|value| value.checked_add(usize::from(byte - b'0')))
                .ok_or_else(|| {
                    error::Parse::ModifierMatchValueOverflow((start..=self.pos).into())
                })?;
            self.pos += 1;
        }
        Ok((self.pos > start).then_some(value))
    }

    fn operand(&mut self, depth: u8) -> Result<Box<dyn Element>, error::Parse> {
        self.skip_whitespace();
        match self.peek() {
            Some(b'(') => {
                if depth == MAX_GROUP_DEPTH {
                    return Err(error::Parse::NestingLimit(self.position()));
                }
                self.pos += 1;
                self.group(depth + 1)
            }
            Some(byte @ b'0'..=b'9') => {
                let position = self.position();
                let mut index = byte - b'0';
                self.pos += 1;
                while let Some(byte @ b'0'..=b'9') = self.peek() {
                    index = index
                        .checked_mul(10)
                        .and_then(|index| index.checked_add(byte - b'0'))
                        .ok_or_else(|| error::Parse::SubSigIndexOverflow(self.position()))?;
                    self.pos += 1;
                }
                if usize::from(index) >= super::MAX_SUBSIGS {
                    return Err(error::Parse::SubSigIndexOverflow(position));
                }
                Ok(Box::new(SigIndex {
                    operation: None,
                    index,
                    modifier: None,
                }))
            }
            _ => Err(error::Parse::ExpectedOperand(self.position())),
        }
    }

    fn modifier(&mut self) -> Result<Option<Modifier>, error::Parse> {
        self.skip_whitespace();
        let Some(mod_op) = self.peek().and_then(|byte| ModOp::try_from(byte).ok()) else {
            return Ok(None);
        };
        self.pos += 1;
        self.skip_whitespace();
        let match_req = self
            .number()?
            .ok_or_else(|| error::Parse::ModifierMatchReqMissing(self.position()))?;
        self.skip_whitespace();
        let match_uniq = if self.peek() == Some(b',') {
            self.pos += 1;
            self.skip_whitespace();
            Some(
                self.number()?
                    .ok_or_else(|| error::Parse::ModifierMatchUniqMissing(self.position()))?,
            )
        } else {
            None
        };
        self.skip_whitespace();
        Ok(Some(Modifier {
            mod_op,
            match_req,
            match_uniq,
        }))
    }

    fn group(&mut self, depth: u8) -> Result<Box<dyn Element>, error::Parse> {
        let mut operation = None;
        let mut elements = Vec::new();
        loop {
            let mut element = self.operand(depth)?;
            element.set_operation(operation);
            element.set_modifier(self.modifier()?);
            elements.push(element);
            match self.peek() {
                Some(b')') if depth > 0 => {
                    self.pos += 1;
                    break;
                }
                None if depth == 0 => break,
                Some(byte @ (b'&' | b'|')) => {
                    operation = Operation::try_from(byte).ok();
                    self.pos += 1;
                }
                Some(byte) => {
                    return Err(error::Parse::InvalidCharacter(self.position(), byte.into()));
                }
                None => return Err(error::Parse::UnclosedGroup),
            }
        }
        Ok(Box::new(Expr {
            depth,
            operation: None,
            elements,
            modifier: None,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::Element;

    fn parse_expr(expr: &[u8]) -> Box<dyn Element> {
        <Box<dyn Element>>::try_from(expr).expect("parse logical expression")
    }

    #[test]
    fn rejects_suspicious_clamav_leaf_suffixes() {
        for expr in [
            b"(0&1&2&3i)|4".as_slice(),
            b"0:0&1",
            b"0,1-4&1,1-4&2,1-4",
            b"0&1&2&3&4%5",
        ] {
            let parsed: Result<Box<dyn Element>, _> = expr.try_into();
            assert!(
                parsed.is_err(),
                "unexpectedly parsed {}",
                String::from_utf8_lossy(expr)
            );
        }
    }

    #[test]
    fn accepts_whitespace_around_operators_and_modifiers() {
        assert_eq!("0&1>200", parse_expr(b"0 & 1 > 200").to_string());
        assert_eq!("0&(1)", parse_expr(b"0 & (1)").to_string());
    }

    #[test]
    fn rejects_whitespace_inside_logical_numbers_or_between_operands() {
        for expr in [
            b"1 2&0".as_slice(),
            b"0&1>2 00",
            b"0&1>2,0 1",
            b"0 (1)",
            b"(0) (1)",
            b"0&1 (2)",
            b"0=1 (2)",
            b"0=1,1 (2)",
        ] {
            let parsed: Result<Box<dyn Element>, _> = expr.try_into();
            assert!(
                parsed.is_err(),
                "unexpectedly parsed {}",
                String::from_utf8_lossy(expr)
            );
        }
    }

    #[test]
    fn trailing_leaf_count_modifier_stays_on_leaf() {
        let expr = parse_expr(b"0&1>200");
        let group = expr.as_expr().expect("top-level expression");
        assert!(group.modifier().is_none());
        assert_eq!("0&1>200", group.to_string());
    }

    #[test]
    fn trailing_group_count_modifier_stays_on_group() {
        let expr = parse_expr(b"0&(1&2)=0");
        let group = expr.as_expr().expect("top-level expression");
        assert!(group.modifier().is_none());
        assert_eq!("0&(1&2)=0", group.to_string());

        let trailing = group.elements()[1]
            .as_expr()
            .expect("second element should be grouped");
        assert!(trailing.modifier().is_some());
    }

    #[test]
    fn whole_parenthesized_expression_modifier_stays_on_group() {
        let expr = parse_expr(b"(0&1)>1");
        let group = expr.as_expr().expect("top-level expression");
        assert!(group.modifier().is_none());
        assert_eq!("(0&1)>1", group.to_string());

        let inner = group.elements()[0]
            .as_expr()
            .expect("first element should be grouped");
        assert!(inner.modifier().is_some());
    }

    #[test]
    fn malformed_expressions_return_errors() {
        for input in [
            "",
            "0)",
            "(0",
            "()",
            "(=1)",
            "0&",
            "&0",
            "0&|1",
            "0=1>2",
            "256",
            "64",
            "0=184467440737095516160",
        ] {
            assert!(
                <Box<dyn Element>>::try_from(input.as_bytes()).is_err(),
                "{input}"
            );
        }
        let deep = format!("{}0{}", "(".repeat(65), ")".repeat(65));
        assert!(matches!(
            <Box<dyn Element>>::try_from(deep.as_bytes()),
            Err(super::error::Parse::NestingLimit(_))
        ));
    }

    #[test]
    fn large_set() {
        // This test mainly confirms that expressions don't crash, and outputs
        // the expressions for human inspection.
        let mut errs = vec![];
        for (i, &expr_bytes) in crate::test_data::TEST_LOGICAL_EXPRS
            .iter()
            .enumerate()
            .skip(6)
        {
            let expr_s = expr_bytes.to_owned();
            let before = std::str::from_utf8(&expr_s).unwrap();
            eprintln!("{i}. before = {before}");
            let element: Result<Box<dyn super::Element>, _> = expr_bytes.try_into();
            match element {
                Ok(element) => {
                    eprintln!("{i}.  after = {element}");
                    let normalized = element.to_string();
                    let reparsed: Result<Box<dyn super::Element>, _> =
                        normalized.as_bytes().try_into();
                    reparsed.expect("normalized expression should parse");
                }
                Err(e) => {
                    eprintln!("{i}.  error = {e}");
                    errs.push((before.to_owned(), e));
                }
            }
        }
        if !errs.is_empty() {
            eprintln!("Encountered {} error(s):", errs.len());
            errs.iter().enumerate().for_each(|(pos, (expr, e))| {
                eprintln!("{}. {} - {}", pos + 1, expr, e);
            });
        }
    }
}
