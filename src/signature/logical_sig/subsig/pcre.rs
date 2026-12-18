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

use crate::{
    feature::{EngineReq, Set},
    regexp::{Match, ParseError},
    sigbytes::AppendSigBytes,
    signature::logical_sig::{expression, SubSigModifier},
    Feature,
};
use std::{fmt::Write, str};
use thiserror::Error;

use super::{SubSig, SubSigType};

#[allow(dead_code)]
#[derive(Debug)]
pub struct PCRESubSig {
    trigger_expr: Box<dyn expression::Element>,
    regexp: Match,
    // TODO: find a more-compact representation
    flags: Vec<Flag>,
    offset: Option<crate::signature::ext_sig::Offset>,
    modifier: Option<SubSigModifier>,
}

impl PCRESubSig {
    #[must_use]
    pub fn trigger_expr(&self) -> &dyn expression::Element {
        self.trigger_expr.as_ref()
    }

    #[must_use]
    pub fn regexp(&self) -> &Match {
        &self.regexp
    }

    #[must_use]
    pub fn flags(&self) -> &[Flag] {
        &self.flags
    }

    #[must_use]
    pub fn offset(&self) -> Option<crate::signature::ext_sig::Offset> {
        self.offset
    }

    #[must_use]
    pub fn modifier(&self) -> Option<SubSigModifier> {
        self.modifier
    }
}

impl SubSig for PCRESubSig {
    fn subsig_type(&self) -> SubSigType {
        SubSigType::Pcre
    }
}

impl EngineReq for PCRESubSig {
    fn features(&self) -> crate::feature::Set {
        Set::from_static(&[Feature::SubSigPcre])
    }
}

impl AppendSigBytes for PCRESubSig {
    fn append_sigbytes(
        &self,
        sb: &mut crate::sigbytes::SigBytes,
    ) -> Result<(), crate::signature::ToSigBytesError> {
        if let Some(offset) = self.offset {
            offset.append_sigbytes(sb)?;
            sb.write_char(':')?;
        }
        write!(sb, "{expr}/", expr = self.trigger_expr)?;
        self.regexp.append_pcre_subsig(sb)?;
        sb.write_char('/')?;
        for flag in &self.flags {
            sb.write_char(match flag {
                Flag::Global => 'g',
                Flag::Rolling => 'r',
                Flag::Encompass => 'e',
                Flag::PcreCaseless => 'i',
                Flag::PcreDotAll => 's',
                Flag::PcreMultiline => 'm',
                Flag::PcreExtended => 'x',
                Flag::PcreAnchored => 'A',
                Flag::PcreDollarEndOnly => 'E',
                Flag::PcreUngreedy => 'U',
            })?;
        }
        Ok(())
    }
}

#[derive(Debug)]
pub enum Flag {
    Global,
    Rolling,
    Encompass,
    PcreCaseless,
    PcreDotAll,
    PcreMultiline,
    PcreExtended,
    PcreAnchored,
    PcreDollarEndOnly,
    PcreUngreedy,
}

#[derive(Debug, Error, PartialEq)]
pub enum PCRESubSigParseError {
    #[error("empty")]
    Empty,

    #[error("empty pattern")]
    EmptyPattern,

    #[error("unknown PCRE flag")]
    UnknownFlag,

    #[error("regexp not unicode: {0}")]
    NotUnicode(str::Utf8Error),

    #[error("parsing logical expression: {0}")]
    ParseLogExpr(#[from] expression::LogExprParseError),

    #[error("loading pattern: {0}")]
    RegexpMatch(#[from] ParseError),

    #[cfg(feature = "validate_regex")]
    #[error("compiling regular expression: {0}")]
    CompileRegex(#[from] regex::Error),
}

impl super::SubSigError for PCRESubSigParseError {
    fn identified(&self) -> bool {
        matches!(
            self,
            PCRESubSigParseError::ParseLogExpr(..)
                | PCRESubSigParseError::NotUnicode(..)
                | PCRESubSigParseError::UnknownFlag
        )
    }
}

impl PCRESubSig {
    pub fn from_bytes(
        bytes: &[u8],
        modifier: Option<SubSigModifier>,
        offset: Option<crate::signature::ext_sig::Offset>,
    ) -> Result<PCRESubSig, PCRESubSigParseError> {
        let subsig = Self::parse_record(bytes, modifier, offset)?;
        #[cfg(feature = "validate_regex")]
        subsig.validate_regex()?;
        Ok(subsig)
    }

    fn parse_record(
        bytes: &[u8],
        modifier: Option<SubSigModifier>,
        offset: Option<crate::signature::ext_sig::Offset>,
    ) -> Result<Self, PCRESubSigParseError> {
        // Due to escaping of slashes, we can't simply split on them
        let mut parts = bytes.splitn(2, |&b| b == b'/');
        let maybe_logexpr = parts.next().ok_or(PCRESubSigParseError::Empty)?;
        let remainder = parts.next().ok_or(PCRESubSigParseError::EmptyPattern)?;
        let trigger_expr: Box<dyn expression::Element> = maybe_logexpr.try_into()?;

        // Now look back from the tail
        let mut parts = remainder.rsplitn(2, |&b| b == b'/');
        // If this part is None, it means no '/' was found
        let flags: Vec<Flag> = parts
            .next()
            .ok_or(PCRESubSigParseError::EmptyPattern)?
            .iter()
            .copied()
            .map(Flag::try_from)
            .collect::<Result<Vec<Flag>, _>>()?;

        let regexp =
            Match::from_pcre_subsig(parts.next().ok_or(PCRESubSigParseError::EmptyPattern)?)?;
        if regexp.raw.is_empty() {
            return Err(PCRESubSigParseError::EmptyPattern);
        }

        Ok(Self {
            trigger_expr,
            regexp,
            flags,
            offset,
            modifier,
        })
    }
    #[cfg(feature = "validate_regex")]
    fn validate_regex(&self) -> Result<(), PCRESubSigParseError> {
        // Validate using the regex crate, which is *not* PCRE-compatible
        let source = str::from_utf8(&self.regexp.raw).map_err(PCRESubSigParseError::NotUnicode)?;
        let anchored;
        let pattern = if self
            .flags
            .iter()
            .any(|flag| matches!(flag, Flag::PcreAnchored))
        {
            anchored = format!(r"\A(?:{source})");
            &anchored
        } else {
            source
        };
        let mut regex = regex::RegexBuilder::new(pattern);
        for flag in &self.flags {
            match flag {
                // Search policy is handled by the engine. Rust regex
                // already gives `$` end-only semantics without multiline.
                Flag::Global
                | Flag::Rolling
                | Flag::Encompass
                | Flag::PcreAnchored
                | Flag::PcreDollarEndOnly => {}
                Flag::PcreCaseless => {
                    regex.case_insensitive(true);
                }
                Flag::PcreDotAll => {
                    regex.dot_matches_new_line(true);
                }
                Flag::PcreMultiline => {
                    regex.multi_line(true);
                }
                Flag::PcreExtended => {
                    regex.ignore_whitespace(true);
                }
                Flag::PcreUngreedy => {
                    regex.swap_greed(true);
                }
            }
        }
        regex.build()?;
        Ok(())
    }
}

impl TryFrom<u8> for Flag {
    type Error = PCRESubSigParseError;

    fn try_from(byte: u8) -> Result<Self, Self::Error> {
        Ok(match byte {
            b'g' => Flag::Global,
            b'r' => Flag::Rolling,
            b'e' => Flag::Encompass,
            b'i' => Flag::PcreCaseless,
            b's' => Flag::PcreDotAll,
            b'm' => Flag::PcreMultiline,
            b'x' => Flag::PcreExtended,
            b'A' => Flag::PcreAnchored,
            b'E' => Flag::PcreDollarEndOnly,
            b'U' => Flag::PcreUngreedy,
            _ => return Err(PCRESubSigParseError::UnknownFlag),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::PCRESubSig;
    use crate::sigbytes::{AppendSigBytes, SigBytes};
    const SAMPLE_SIG: &str = concat!(
        r#"0/willReadFrequently.*?(?P<source_img>(\w+|\w+\x5B\w+\x5D))"#,
        r#"\.createImageData.*?(?P<target_img>(\w+|\w+\x5B\w+\x5D))\s*\x3D\s*"#,
        r#"(?P=source_img)\.getImageData.*?(?P=source_img)\.putImageData\s*\x28\s*(?P=target_img)/si"#
    );

    #[test]
    fn logical_expr() {
        let subsig_bytes = b"0&1&2/function\\s[a-z0-9]+\x28\x29\\s\x7B\\svar\\s[a-z0-9]+=(\"[0-9a-z]{300,400}\"\x2B\\s){10}/";
        let _sig = PCRESubSig::parse_record(subsig_bytes, None, None).unwrap();
    }

    #[cfg(feature = "validate_regex")]
    #[test]
    fn optional_validation_checks_the_rust_regex_subset() {
        assert!(PCRESubSig::from_bytes(b"0/a b+/igreAxEmU", None, None).is_ok());
        assert!(matches!(
            PCRESubSig::from_bytes(SAMPLE_SIG.as_bytes(), None, None),
            Err(super::PCRESubSigParseError::CompileRegex(_))
        ));
    }

    #[test]
    fn export() {
        let bytes = SAMPLE_SIG.as_bytes();
        let sig = PCRESubSig::parse_record(bytes, None, None).unwrap();
        let _ = sig.trigger_expr().operation();
        assert!(sig.offset().is_none());
        assert!(sig.modifier().is_none());
        assert_eq!(sig.flags().len(), 2);
        let regexp = std::str::from_utf8(&sig.regexp().raw).expect("regex bytes");
        assert!(regexp.contains("createImageData"));
        let mut sb = SigBytes::new();
        sig.append_sigbytes(&mut sb).unwrap();
        let exported = sb.to_string();
        assert_eq!(SAMPLE_SIG, &exported);
    }
}
