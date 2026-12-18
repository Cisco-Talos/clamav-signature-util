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

pub mod expression;
pub mod subsig;
pub mod targetdesc;

use self::{
    subsig::{SubSigModifier, SubSigParseError},
    targetdesc::{TargetDescAttr, TargetDescParseError, TargetDescValidationError},
};
use super::bodysig::parse::BodySigParseError;
use crate::{
    feature::EngineReq,
    sigbytes::{AppendSigBytes, FromSigBytes},
    signature::{
        ext_sig::ExtendedSig, FromSigBytesParseError, SigMeta, SigValidationError, Signature,
    },
    util::Range,
};
use std::{collections::HashSet, fmt::Write, str};
use subsig::SubSig;
use targetdesc::TargetDesc;
use thiserror::Error;

// ClamAV's readdb.h limits logical signatures to 64 subsignatures.
const MAX_SUBSIGS: usize = 64;
const MAX_RECORD_BYTES: usize = 1024 * 1024;
const MAX_SPLIT_WORK: usize = 8 * 1024 * 1024;

#[derive(Debug)]
pub struct LogicalSig {
    name: String,
    #[allow(dead_code)]
    target_desc: TargetDesc,
    #[allow(dead_code)]
    expression: Box<dyn expression::Element>,
    #[allow(dead_code)]
    sub_sigs: Vec<Box<dyn SubSig>>,
}

impl LogicalSig {
    #[must_use]
    pub fn target_desc(&self) -> &TargetDesc {
        &self.target_desc
    }

    #[must_use]
    pub fn expression(&self) -> &dyn expression::Element {
        self.expression.as_ref()
    }

    #[must_use]
    pub fn sub_sigs(&self) -> &[Box<dyn SubSig>] {
        &self.sub_sigs
    }
}

#[derive(Debug, Error, PartialEq)]
pub enum ParseError {
    #[error("parsing body signature index {0}: {1}")]
    BodySigParse(usize, BodySigParseError),

    #[error("empty")]
    Empty,

    #[error("missing Expression field")]
    MissingExpression,

    #[error("invalid logical expression: {0}")]
    LogExprParse(#[from] expression::LogExprParseError),

    #[error("missing TargetDesc field")]
    MissingTargetDesc,

    #[error("parsing TargetDesc field: {0}")]
    TargetDesc(#[from] TargetDescParseError),

    #[error("logical signature exceeds the record size limit")]
    RecordSizeLimit,

    #[error(
        "logical signature does not have the {expected} subsignatures named by its expression"
    )]
    SubsigCount { expected: usize },

    #[error("logical signature exceeds the subsignature boundary search limit")]
    SubsigSearchLimit,

    #[error("parsing subsig {0}: {1}")]
    SubSigParse(usize, SubSigParseError),
}

#[derive(Debug, Error, PartialEq)]
pub enum ValidationError {
    #[error("validating TargetDesc: {0}")]
    TargetDesc(#[from] TargetDescValidationError),

    #[error("validating extended signature (subsig {idx}): {err}")]
    SubSig {
        idx: usize,
        err: Box<SigValidationError>,
    },
}

impl Signature for LogicalSig {
    fn name(&self) -> &str {
        &self.name
    }

    fn validate_subelements(&self, sigmeta: &SigMeta) -> Result<(), SigValidationError> {
        self.target_desc
            .validate()
            .map_err(ValidationError::TargetDesc)?;
        for (idx, sub_sig) in self.sub_sigs.iter().enumerate() {
            if let Some(extsig) = sub_sig.downcast_ref::<ExtendedSig>() {
                extsig
                    .validate(sigmeta)
                    .map_err(|err| ValidationError::SubSig {
                        idx,
                        err: Box::new(err),
                    })?;
            }
        }

        Ok(())
    }
}

impl FromSigBytes for LogicalSig {
    fn from_sigbytes<'a, SB: Into<&'a crate::sigbytes::SigBytes>>(
        sb: SB,
    ) -> Result<(Box<dyn Signature>, super::SigMeta), FromSigBytesParseError> {
        let mut sigmeta = SigMeta::default();
        let bytes = sb.into().as_bytes();
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(ParseError::RecordSizeLimit.into());
        }
        let mut fields = bytes.splitn(4, |&byte| byte == b';');

        let name = str::from_utf8(fields.next().ok_or(FromSigBytesParseError::MissingName)?)
            .map_err(FromSigBytesParseError::NameNotUnicode)?
            .into();
        let target_desc: TargetDesc = fields
            .next()
            .ok_or(ParseError::MissingTargetDesc)?
            .try_into()
            .map_err(ParseError::TargetDesc)?;
        let expression: Box<dyn expression::Element> = fields
            .next()
            .ok_or(ParseError::MissingExpression)?
            .try_into()
            .map_err(ParseError::LogExprParse)?;
        let mut max_index = None;
        max_subsig_index(expression.as_ref(), &mut max_index);
        let expected = usize::from(max_index.ok_or(ParseError::MissingExpression)?) + 1;
        let sub_sigs = parse_subsig_fields(fields.next().unwrap_or_default(), expected)?;

        if let Some(range) = target_desc.attrs.iter().find_map(|attr| match attr {
            TargetDescAttr::Engine(Range::Inclusive(range)) => Some(range),
            _ => None,
        }) {
            sigmeta.f_level = Some((*range.start()..=*range.end()).into());
        }

        let sig = Self {
            name,
            target_desc,
            expression,
            sub_sigs,
        };

        Ok((Box::new(sig), sigmeta))
    }
}

impl EngineReq for LogicalSig {
    fn features(&self) -> crate::feature::Set {
        // Collect all the features required by the various subsigs
        self.sub_sigs
            .iter()
            .flat_map(|ss| ss.features())
            .chain(self.target_desc.features())
            .into()
    }
}

impl AppendSigBytes for LogicalSig {
    fn append_sigbytes(
        &self,
        sb: &mut crate::sigbytes::SigBytes,
    ) -> Result<(), crate::signature::ToSigBytesError> {
        write!(sb, "{};", self.name)?;
        self.target_desc.append_sigbytes(sb)?;
        write!(sb, ";{};", self.expression)?;
        for (i, sub_sig) in self.sub_sigs.iter().enumerate() {
            if i > 0 {
                sb.write_char(';')?;
            }
            if let Some(ext_sig) = sub_sig.downcast_ref::<ExtendedSig>() {
                // The extended signature can't be written out directly, as it
                // will also contain the name and offset (which should only be
                // inlcuded if non-default).
                if let Some(offset) = ext_sig.offset {
                    offset.append_sigbytes(sb)?;
                    if ext_sig.body_sig.is_some() {
                        sb.write_char(':')?;
                    }
                }
                if let Some(body_sig) = &ext_sig.body_sig {
                    body_sig.append_sigbytes(sb)?;
                }
                if let Some(modifier) = ext_sig.modifier {
                    sb.write_str("::")?;
                    modifier.append_sigbytes(sb)?;
                }
            } else {
                sub_sig.append_sigbytes(sb)?;
            }
        }
        Ok(())
    }
}

/// Search from the end of a subsignature to find a modifier of the form "::xxx".
///
/// If found, returns the modifier and a subslice (without the modifier).
///
/// If any unknown modifiers are found or the delimiter is missing, returns None
/// and the original slice.
fn find_modifier(haystack: &[u8]) -> (Option<SubSigModifier>, &[u8]) {
    enum State {
        ReadModifier,
        ReadDelimiter,
    }

    let mut modifier = SubSigModifier::default();

    let mut state = State::ReadModifier;
    for (pos, c) in haystack.iter().copied().enumerate().rev() {
        match state {
            State::ReadModifier => match c {
                b'a' => modifier.ascii = true,
                b'i' => modifier.case_insensitive = true,
                b'w' => modifier.widechar = true,
                b'f' => modifier.match_fullword = true,
                b':' => {
                    state = State::ReadDelimiter;
                }
                _ => break,
            },
            State::ReadDelimiter => match c {
                b':' => return (Some(modifier), &haystack[..pos]),
                _ => break,
            },
        }
    }
    (None, haystack)
}

fn max_subsig_index(element: &dyn expression::Element, max_index: &mut Option<u8>) {
    if let Some(sig_index) = element.as_sig_index() {
        *max_index =
            Some(max_index.map_or(sig_index.sig_index(), |max| max.max(sig_index.sig_index())));
    }

    if let Some(expression) = element.as_expr() {
        for child in expression.elements() {
            max_subsig_index(child.as_ref(), max_index);
        }
    }
}

fn parse_subsig_fields(bytes: &[u8], expected: usize) -> Result<Vec<Box<dyn SubSig>>, ParseError> {
    // Most records only need a linear split. Reject an excess of valid
    // fields before considering ambiguous separators within PCRE patterns.
    let mut simple = Vec::with_capacity(expected);
    let mut simple_error = None;
    let mut excess = false;
    for (index, field) in bytes.split(|&byte| byte == b';').enumerate() {
        match parse_subsig(field) {
            Ok(subsig) if index < expected => simple.push(subsig),
            Ok(_) => excess = true,
            Err(error) => {
                simple_error = Some(ParseError::SubSigParse(index, error));
                break;
            }
        }
    }
    if simple_error.is_none() {
        return if !excess && simple.len() == expected {
            Ok(simple)
        } else {
            Err(ParseError::SubsigCount { expected })
        };
    }

    // Some published records include unescaped slashes and semicolons in
    // PCRE patterns. Try alternative splits only if a simple split failed.
    let separators = bytes
        .iter()
        .enumerate()
        .filter_map(|(pos, &byte)| (byte == b';').then_some(pos))
        .collect();
    let mut search = SubsigSplitSearch {
        bytes,
        separators,
        failed: HashSet::new(),
        remaining_work: MAX_SPLIT_WORK,
    };
    simple.clear();
    if search.split(0, expected, &mut simple)? {
        Ok(simple)
    } else {
        Err(simple_error.unwrap_or(ParseError::SubsigCount { expected }))
    }
}

fn parse_subsig(field: &[u8]) -> Result<Box<dyn SubSig>, SubSigParseError> {
    let (modifier, bytes) = find_modifier(field);
    subsig::parse_bytes(bytes, modifier)
}

struct SubsigSplitSearch<'a> {
    bytes: &'a [u8],
    separators: Vec<usize>,
    failed: HashSet<(usize, usize)>,
    remaining_work: usize,
}

impl SubsigSplitSearch<'_> {
    fn candidate(
        &mut self,
        start: usize,
        end: usize,
    ) -> Result<Option<Box<dyn SubSig>>, ParseError> {
        // Charge both per-candidate overhead and every byte reparsed.
        self.remaining_work = self
            .remaining_work
            .checked_sub(64 + end - start)
            .ok_or(ParseError::SubsigSearchLimit)?;
        Ok(parse_subsig(&self.bytes[start..end]).ok())
    }

    fn split(
        &mut self,
        start: usize,
        remaining: usize,
        fields: &mut Vec<Box<dyn SubSig>>,
    ) -> Result<bool, ParseError> {
        if self.failed.contains(&(start, remaining)) {
            return Ok(false);
        }
        if remaining == 1 {
            if let Some(field) = self.candidate(start, self.bytes.len())? {
                fields.push(field);
                return Ok(true);
            }
        } else {
            let first = self.separators.partition_point(|&end| end < start);
            let end_index = self.separators.len().saturating_sub(remaining - 2);
            for index in first..end_index {
                let end = self.separators[index];
                if let Some(field) = self.candidate(start, end)? {
                    fields.push(field);
                    if self.split(end + 1, remaining - 1, fields)? {
                        return Ok(true);
                    }
                    fields.pop();
                }
            }
        }
        self.failed.insert((start, remaining));
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_SIG: &str = concat!(
        "PUA.Email.Phishing.FedEx-1;Engine:51-255,Target:4;(0&1)&(2|3);",
        "697320656e636c6f73656420746f20746865206c6574746572;",
        "636f6d70656e736174696f6e2066726f6d20796f7520666f722069742773206b656570696e67;",
        "6f637465742d73747265616d3b6e616d653d2246656445785f4c6162656c5f49445f4f72646572;",
        "6f637465742d73747265616d3b6e616d653d224c6162656c5f50617263656c5f46656445785f"
    );

    const SAMPLE_SIG_WITH_PCRE_OFFSET: &str = concat!(
        r#"Win.Packed.Gandcrab-6535413-0;"#,
        r#"Engine:81-255,Target:1;"#,
        r#"4;"#,
        r#"5050505050e8{2}(ffff|0000);"#,
        r#"5353535353535353535353ff15;"#,
        r#"5353535353{7}ff15;"#,
        r#"6d73636f7265652e646c6c::w;"#,
        r#"EOF-32:0&1&2&3/\x00{24}[A-Za-z0-9+/=]{8}/"#
    );

    #[test]
    fn enforces_subsignature_count_and_search_budget() {
        use crate::sigbytes::SigBytes;
        let fields = ";4142".repeat(MAX_SUBSIGS);
        let valid = SigBytes::from(format!("test;Target:0;63{fields}"));
        assert!(LogicalSig::from_sigbytes(&valid).is_ok());
        for line in [
            format!("test;Target:0;63{fields};4142"),
            format!("test;Target:0;64{fields};4142"),
            "test;Target:0;1;4142".to_owned(),
        ] {
            assert!(LogicalSig::from_sigbytes(&SigBytes::from(line)).is_err());
        }
        let ambiguous = SigBytes::from(format!("test;Target:0;1;0/a{}", ";".repeat(5000)));
        assert!(matches!(
            LogicalSig::from_sigbytes(&ambiguous),
            Err(FromSigBytesParseError::LogicalSig(
                ParseError::SubsigSearchLimit
            ))
        ));
    }

    #[test]
    fn full_sig() {
        let input = SAMPLE_SIG.into();
        let (sig, _) = LogicalSig::from_sigbytes(&input).unwrap();
        let sig = sig.downcast_ref::<LogicalSig>().unwrap();
        assert_eq!(sig.target_desc().attrs().len(), 2);
        assert_eq!(sig.sub_sigs().len(), 4);
        let expr = sig.expression().as_expr().expect("top-level expression");
        assert_eq!(expr.depth(), 0);
        assert_eq!(expr.elements().len(), 2);
        assert!(expr.modifier().is_none());
    }

    #[test]
    fn test_find_modifier() {
        assert_eq!(
            find_modifier(b"abc"),
            (None::<SubSigModifier>, b"abc".as_ref())
        );
        assert_eq!(
            find_modifier(b"abc:d"),
            (None::<SubSigModifier>, b"abc:d".as_ref())
        );
        assert_eq!(
            find_modifier(b"abc::d"),
            (None::<SubSigModifier>, b"abc::d".as_ref())
        );
        assert_eq!(
            find_modifier(b"abc::a"),
            (
                Some(SubSigModifier {
                    ascii: true,
                    ..Default::default()
                }),
                b"abc".as_ref()
            )
        );
        assert_eq!(
            find_modifier(b"abc::ai"),
            (
                Some(SubSigModifier {
                    ascii: true,
                    case_insensitive: true,
                    ..Default::default()
                }),
                b"abc".as_ref()
            )
        );
        assert_eq!(
            find_modifier(b"blahblahblah::waif"),
            (
                Some(SubSigModifier {
                    ascii: true,
                    case_insensitive: true,
                    widechar: true,
                    match_fullword: true
                }),
                b"blahblahblah".as_ref()
            )
        );
    }

    #[test]
    fn export() {
        let input = SAMPLE_SIG.into();
        let (sig, _) = LogicalSig::from_sigbytes(&input).unwrap();
        let exported = sig.to_sigbytes().unwrap().to_string();
        assert_eq!(SAMPLE_SIG, &exported);
    }

    #[test]
    fn export_with_offset() {
        let input = SAMPLE_SIG_WITH_PCRE_OFFSET.into();
        let (sig, _) = LogicalSig::from_sigbytes(&input).unwrap();
        let exported = sig.to_sigbytes().unwrap().to_string();
        assert_eq!(SAMPLE_SIG_WITH_PCRE_OFFSET, &exported);
    }

    #[test]
    fn parses_pcre_subsignature_with_semicolon() {
        let input = concat!(
            "Demo.Pcre.Semicolon;Engine:90-255,Target:3;0&1;",
            "66756e6374696f6e20;",
            r#"0/= ?([a-z0-9]{4,10}\+)+[a-z0-9]{4,10};\s+[a-z0-9]{4,10}\[\d+\]/"#
        )
        .into();

        let (sig, _) = LogicalSig::from_sigbytes(&input).expect("parse semicolon pcre");
        let sig = sig.downcast_ref::<LogicalSig>().unwrap();

        assert_eq!(2, sig.sub_sigs().len());
    }

    #[test]
    fn parses_pcre_subsignature_with_inner_slash_before_semicolon() {
        let input = concat!(
            "Demo.Pcre.InnerSlashSemicolon;Engine:90-255,Target:0;0;",
            r#"0/foo/bar;baz/"#
        )
        .into();

        let (sig, _) = LogicalSig::from_sigbytes(&input).expect("parse inner slash pcre");
        let sig = sig.downcast_ref::<LogicalSig>().unwrap();

        assert_eq!(1, sig.sub_sigs().len());
    }

    #[test]
    fn parses_pcre_subsignature_when_inner_slash_suffix_looks_like_flags() {
        let input = concat!(
            "Demo.Pcre.InnerSlashFlags;Engine:90-255,Target:0;0;",
            r#"0/foo/g;bar/"#
        )
        .into();

        let (sig, _) = LogicalSig::from_sigbytes(&input).expect("parse flag-like inner slash pcre");
        let sig = sig.downcast_ref::<LogicalSig>().unwrap();

        assert_eq!(1, sig.sub_sigs().len());
    }

    #[test]
    fn splits_after_pcre_with_inner_semicolon_before_following_subsignature() {
        let input = concat!(
            "Demo.Pcre.InnerSlashThenBody;Engine:90-255,Target:0;0&1;",
            r#"0/foo/g;bar/;4142"#
        )
        .into();

        let (sig, _) = LogicalSig::from_sigbytes(&input).expect("parse pcre and body subsig");
        let sig = sig.downcast_ref::<LogicalSig>().unwrap();

        assert_eq!(2, sig.sub_sigs().len());
    }

    #[test]
    fn parses_pcre_subsignature_with_semicolon_alternative() {
        let input = concat!(
            "Demo.Pcre.SemicolonAlternative;Engine:90-255,Target:0;0;",
            r#"0/symbolDict\.Add\s+("|')(\?\?|\*\*|!!|@@|\$\$|^^|;;)("|'),\s*ChrW\(&[a-z0-9]+\)/ig"#
        )
        .into();

        let (sig, _) = LogicalSig::from_sigbytes(&input).expect("parse semicolon alt pcre");
        let sig = sig.downcast_ref::<LogicalSig>().unwrap();

        assert_eq!(1, sig.sub_sigs().len());
    }

    #[test]
    fn parses_pcre_subsignature_ending_with_literal_backslash() {
        let input = concat!(
            "Demo.Pcre.LiteralBackslash;Engine:90-255,Target:0;0&1;",
            r"0/\\/",
            ";6162"
        )
        .into();

        let (sig, _) = LogicalSig::from_sigbytes(&input).expect("parse backslash pcre");
        let sig = sig.downcast_ref::<LogicalSig>().unwrap();

        assert_eq!(2, sig.sub_sigs().len());
    }

    #[test]
    fn parses_daily_wide_body_with_large_square_bracket_gap() {
        let input = concat!(
            "Txt.Trojan.Storm-0978-10006328-0;Engine:90-255,Target:0;0&1&2;",
            "3c68746d6c3e::w;",
            "3c2f7363726970743e::w;",
            "646f63756d656e742e7772697465[2-16]",
            "3c696672616d65207372633d226d68746d6c3a6d732d6974733a633a",
            "[32-128]66696c653030312e7a69702f323232322e63686d3a3a2f",
            "66696c65312e6d6874223e3c2f696672616d653e::w",
        )
        .into();

        let (sig, _) = LogicalSig::from_sigbytes(&input).expect("parse daily wide body");
        let sig = sig.downcast_ref::<LogicalSig>().unwrap();

        assert_eq!(3, sig.sub_sigs().len());
        assert_eq!(input, sig.to_sigbytes().unwrap());
    }

    #[test]
    fn parses_main_ldb_wildcard_heavy_logical_signature() {
        let input = concat!(
            "Win.Packed.Gandcrab-6552923-4;Engine:71-255,Target:1;",
            "0&((1>5)|(2>5)|(3>5)|(4>5)|(5>5)|(6>5)|(7>5)|(8>5)|(9>5))&10;",
            "0:4d5a{-196608}????0080??000080{-255}",
            "00000000000000000000000000000100!(00)000000??0?0080{-4096}",
            "0000000000000000000000000000010000000000??0?0000{-4096}",
            "!(0000)??0?!(0000)01000000000000000000;",
            "6a0?6a0?ff15;5050ff15;5353ff15;5151ff15;5252ff15;",
            "5656ff15;5757ff15;5555ff15;5454ff15;",
            "EOF-208:000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000!(00)!(00)!(00)!(00)",
            "!(00)!(00)!(00)!(00)",
        )
        .into();

        let (sig, _) = LogicalSig::from_sigbytes(&input).expect("parse main wildcard body");
        let sig = sig.downcast_ref::<LogicalSig>().unwrap();

        assert_eq!(11, sig.sub_sigs().len());
    }

    #[test]
    fn get_meta() {
        let input = SAMPLE_SIG.into();
        let (_, sigmeta) = LogicalSig::from_sigbytes(&input).unwrap();
        assert_eq!(
            sigmeta,
            SigMeta {
                f_level: Some((51..=255).into()),
            }
        );
    }

    #[test]
    fn verify_clam_1752() {
        let raw_sig = concat!(
            r#"Win.Trojan.MSShellcode-6360730-0;Engine:81-255,Target:1;1;"#,
            r#"d97424f4(5?|b?);"#,
            r#"0/\xd9\x74\x24\xf4[\x50-\x5f\xb0-\xbf].{0,8}[\x29\x2b\x31\x33]\xc9([\xb0-\xbf]|\x66\xb9)/s"#,
        ).into();
        let (sig, _) = LogicalSig::from_sigbytes(&raw_sig).unwrap();
        let exported = sig.to_sigbytes().unwrap();
        assert_eq!(raw_sig, exported);
    }

    #[test]
    fn validate_min_flevel() {
        // This signature contains a PCRE subsig, which should force a minimum
        // feature level of 81 per the `feature-level.txt` file.
        let raw_sig = br"TestSig;Engine:80-255;1;4142;0/foobar/".into();
        let (sig, sigmeta) = LogicalSig::from_sigbytes(&raw_sig).unwrap();
        assert_eq!(
            sig.validate(&sigmeta),
            Err(SigValidationError::SpecifiedMinFLevelTooLow {
                spec_min_flevel: 80,
                computed_min_flevel: 81,
                feature_set: sig.features().into(),
            })
        );
    }
}
