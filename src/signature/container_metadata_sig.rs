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

mod container_size;
mod container_type;

pub use container_size::ContainerSize;
pub use container_type::ContainerType;

use crate::{
    feature::{EngineReq, Set},
    regexp::Match,
    sigbytes::{AppendSigBytes, FromSigBytes},
    signature::{FromSigBytesParseError, SigMeta, Signature},
    util::{
        parse_bool_from_int, parse_field, parse_number_dec, unescaped_element,
        ParseBoolFromIntError, ParseNumberError, Range, RangeParseError,
    },
    Feature,
};
use container_size::parse;
use std::{fmt::Write, str};
use thiserror::Error;

#[allow(dead_code)]
#[derive(Debug)]
pub struct ContainerMetadataSig {
    name: String,
    container_type: Option<ContainerType>,
    container_size: Option<ContainerSize>,
    filename_regexp: Option<Match>,
    file_size_in_container: Option<Range<usize>>,
    file_size_real: Option<Range<usize>>,
    is_encrypted: Option<bool>,
    file_pos: Option<usize>,
    res1_raw: Option<String>,
    res2_raw: Option<String>,
}

#[derive(Debug, Error, PartialEq)]
pub enum ParseError {
    #[error("missing ContainerType field")]
    MissingContainerType,

    #[error("parsing ContainerType: {0}")]
    ContainerType(#[from] container_type::ParseError),

    #[error("missing ContainerSize field")]
    MissingContainerSize,

    #[error("parsing ContainerType: {0}")]
    ContainerSize(#[from] container_size::ParseError),

    #[error("missing FileNameREGEX field")]
    MissingFilenameRegexp,

    #[error("FileNameREGEX not unicode: {0}")]
    FilenameRegexp(crate::regexp::ParseError),

    #[error("missing FileSizeInContainer field")]
    MissingFSIC,

    #[error("invalid FileSizeInContainer field: {0}")]
    InvalidFSIC(RangeParseError<usize>),

    #[error("invalid FileSizeInContainer field: only exact or inclusive ranges allowed")]
    FSICRangeType,

    #[error("missing FileSizeReal field")]
    MissingFSReal,

    #[error("invalid FileSizeReal field: {0}")]
    InvalidFSReal(RangeParseError<usize>),

    #[error("invalid FileSizeReal field: only exact or inclusive ranges allowed")]
    FSRealRangeType,

    #[error("missing IsEncrypted field")]
    MissingIsEnc,

    #[error("invalid IsEncrypted field: {0}")]
    InvalidIsEnc(ParseBoolFromIntError),

    #[error("missing FilePos field")]
    MissingFilePos,

    #[error("invalid FilePos field: {0}")]
    InvalidFilePos(ParseNumberError<usize>),

    #[error("missing Res1 field")]
    MissingRes1,

    #[error("Res1 field not unicode: {0}")]
    Res1NotUnicode(str::Utf8Error),

    #[error("missing Res2 field")]
    MissingRes2,

    #[error("Res2 field not unicode: {0}")]
    Res2NotUnicode(str::Utf8Error),

    #[error("unexpected trailing CDB field")]
    TrailingField,

    #[error("Parsing min_flevel: {0}")]
    ParseMinFlevel(ParseNumberError<u32>),

    #[error("Parsing max_flevel: {0}")]
    ParseMaxFlevel(ParseNumberError<u32>),
}

#[derive(Debug, Error, PartialEq)]
pub enum ValidationError {}

impl FromSigBytes for ContainerMetadataSig {
    fn from_sigbytes<'a, SB: Into<&'a crate::sigbytes::SigBytes>>(
        sb: SB,
    ) -> Result<(Box<dyn Signature>, SigMeta), FromSigBytesParseError> {
        Self::parse(sb.into(), false)
    }
}

impl ContainerMetadataSig {
    /// Parse the historical utility layout that omits the Res2 field.
    ///
    /// A standard CDB record should use [FromSigBytes]. Its Res2 field can be
    /// numeric, so the two layouts cannot be inferred from their values.
    pub fn from_legacy_without_res2(
        sb: &crate::sigbytes::SigBytes,
    ) -> Result<(Box<dyn Signature>, SigMeta), FromSigBytesParseError> {
        Self::parse(sb, true)
    }

    #[allow(clippy::too_many_lines)]
    fn parse(
        sb: &crate::sigbytes::SigBytes,
        legacy_without_res2: bool,
    ) -> Result<(Box<dyn Signature>, SigMeta), FromSigBytesParseError> {
        let mut sigmeta = SigMeta::default();

        // Split on colons, but taking care to ignore escaped ones in case the regexp contains some
        let mut fields = sb.as_bytes().split(unescaped_element(b'\\', b':'));

        // Field 1
        let name = str::from_utf8(fields.next().ok_or(FromSigBytesParseError::MissingName)?)
            .map_err(FromSigBytesParseError::NameNotUnicode)?
            .to_owned();

        // Field 2
        let container_type = parse_field!(
            OPTIONAL
            fields,
            ContainerType::try_from,
            ParseError::MissingContainerType,
            ParseError::from
        )?;

        // Field 3
        let container_size = parse_field!(
            OPTIONAL
            fields,
            parse,
            ParseError::MissingContainerSize,
            ParseError::from
        )?;

        // Field 4
        let filename_regexp = parse_field!(
            OPTIONAL
            fields,
            Match::try_from,
            ParseError::MissingFilenameRegexp,
            ParseError::FilenameRegexp
        )?;

        // Field 5
        let file_size_in_container = parse_field!(
            OPTIONAL
            fields,
            Range::try_from,
            ParseError::MissingFSIC,
            ParseError::InvalidFSIC
        )?;
        if !matches!(
            file_size_in_container,
            None | Some(Range::Exact(_) | Range::Inclusive(_))
        ) {
            return Err(ParseError::FSICRangeType.into());
        }

        // Field 6
        let file_size_real = parse_field!(
            OPTIONAL
            fields,
            Range::try_from,
            ParseError::MissingFSReal,
            ParseError::InvalidFSReal
        )?;
        if !matches!(
            file_size_real,
            None | Some(Range::Exact(_) | Range::Inclusive(_))
        ) {
            return Err(ParseError::FSRealRangeType.into());
        }

        // Field 7
        let is_encrypted = parse_field!(
            OPTIONAL
            fields,
            parse_bool_from_int,
            ParseError::MissingIsEnc,
            ParseError::InvalidIsEnc
        )?;

        // Field 8
        let file_pos = parse_field!(
            OPTIONAL
            fields,
            parse_number_dec,
            ParseError::MissingFilePos,
            ParseError::InvalidFilePos
        )?;

        // Field 9
        let res1_raw = parse_field!(
            OPTIONAL
            fields,
            parse_res1_raw,
            ParseError::MissingRes1,
            ParseError::Res1NotUnicode
        )?;

        let res2_raw = if legacy_without_res2 {
            None
        } else {
            let res2 = fields.next().ok_or(ParseError::MissingRes2)?;
            Some(
                str::from_utf8(res2)
                    .map_err(ParseError::Res2NotUnicode)?
                    .to_owned(),
            )
        };
        if let Some(min) = fields.next() {
            let min = parse_number_dec(min).map_err(ParseError::ParseMinFlevel)?;
            sigmeta.f_level = Some(if let Some(max) = fields.next() {
                let max = parse_number_dec(max).map_err(ParseError::ParseMaxFlevel)?;
                (min..=max).into()
            } else {
                (min..).into()
            });
        }
        if fields.next().is_some() {
            return Err(ParseError::TrailingField.into());
        }

        Ok((
            Box::new(Self {
                name,
                container_type,
                container_size,
                filename_regexp,
                file_size_in_container,
                file_size_real,
                is_encrypted,
                file_pos,
                res1_raw,
                res2_raw,
            }),
            sigmeta,
        ))
    }
}

impl ContainerMetadataSig {
    #[must_use]
    pub fn container_type(&self) -> Option<ContainerType> {
        self.container_type
    }

    #[must_use]
    pub fn container_size(&self) -> Option<&ContainerSize> {
        self.container_size.as_ref()
    }

    #[must_use]
    pub fn filename_regexp(&self) -> Option<&Match> {
        self.filename_regexp.as_ref()
    }

    #[must_use]
    pub fn file_size_in_container(&self) -> Option<&Range<usize>> {
        self.file_size_in_container.as_ref()
    }

    #[must_use]
    pub fn file_size_real(&self) -> Option<&Range<usize>> {
        self.file_size_real.as_ref()
    }

    #[must_use]
    pub fn is_encrypted(&self) -> Option<bool> {
        self.is_encrypted
    }

    #[must_use]
    pub fn file_pos(&self) -> Option<usize> {
        self.file_pos
    }

    #[must_use]
    pub fn res1_raw(&self) -> Option<&str> {
        self.res1_raw.as_deref()
    }

    /// Return the reserved field when its value is a decimal integer.
    #[must_use]
    pub fn res2(&self) -> Option<isize> {
        self.res2_raw()
            .and_then(|value| parse_number_dec(value.as_bytes()).ok())
    }

    /// Return the Res2 field exactly as written, including an empty value or
    /// wildcard. The explicit historical layout has no Res2 field.
    #[must_use]
    pub fn res2_raw(&self) -> Option<&str> {
        self.res2_raw.as_deref()
    }
}

impl Signature for ContainerMetadataSig {
    fn append_sigbytes_with_meta(
        &self,
        bytes: &mut crate::sigbytes::SigBytes,
        sigmeta: &crate::signature::SigMeta,
    ) -> Result<(), crate::signature::ToSigBytesError> {
        self.append_sigbytes(bytes)?;
        sigmeta.append_flevel_suffix(bytes)
    }

    fn name(&self) -> &str {
        &self.name
    }
}

impl EngineReq for ContainerMetadataSig {
    fn features(&self) -> crate::feature::Set {
        Set::from_static(&[Feature::ContentMetadataSig])
    }
}

impl AppendSigBytes for ContainerMetadataSig {
    fn append_sigbytes(
        &self,
        sb: &mut crate::sigbytes::SigBytes,
    ) -> Result<(), crate::signature::ToSigBytesError> {
        sb.write_str(&self.name)?;
        sb.write_char(':')?;

        if let Some(container_type) = &self.container_type {
            container_type.append_sigbytes(sb)?;
        } else {
            sb.write_char('*')?;
        }
        sb.write_char(':')?;

        if let Some(container_size) = &self.container_size {
            container_size.append_sigbytes(sb)?;
        } else {
            sb.write_char('*')?;
        }
        sb.write_char(':')?;

        if let Some(filename_regexp) = &self.filename_regexp {
            filename_regexp.append_sigbytes(sb)?;
        } else {
            sb.write_char('*')?;
        }
        sb.write_char(':')?;

        if let Some(file_size_in_container) = &self.file_size_in_container {
            file_size_in_container.append_sigbytes(sb)?;
        } else {
            sb.write_char('*')?;
        }
        sb.write_char(':')?;

        if let Some(file_size_real) = &self.file_size_real {
            file_size_real.append_sigbytes(sb)?;
        } else {
            sb.write_char('*')?;
        }
        sb.write_char(':')?;

        sb.write_char(if let Some(is_encrypted) = self.is_encrypted {
            if is_encrypted {
                '1'
            } else {
                '0'
            }
        } else {
            '*'
        })?;
        sb.write_char(':')?;

        if let Some(file_pos) = &self.file_pos {
            write!(sb, "{file_pos}")?;
        } else {
            sb.write_char('*')?;
        }
        sb.write_char(':')?;

        if let Some(res1) = &self.res1_raw {
            write!(sb, "{res1}")?;
        } else {
            sb.write_char('*')?;
        }

        sb.write_char(':')?;
        if let Some(res2) = self.res2_raw() {
            sb.write_str(res2)?;
        }

        Ok(())
    }
}

fn parse_res1_raw(bytes: &[u8]) -> Result<String, str::Utf8Error> {
    str::from_utf8(bytes).map(ToOwned::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sigbytes::SigBytes;

    const SAMPLE_SIG: &[u8] =
        br"Email.Trojan.Toa-1:CL_TYPE_ZIP:1337:Courrt.{1,15}\.scr$:220-221:2008:0:2010:*:*:99:101";

    const SAMPLE_SIG_OLD_FLEVEL_WITHOUT_RES2: &[u8] =
        br"Email.Trojan.Toa-1:CL_TYPE_ZIP:1337:Courrt.{1,15}\.scr$:220-221:2008:0:2010:*:99:101";

    const SAMPLE_SIG_WITH_RES2: &[u8] =
        br"Email.Trojan.Toa-1:CL_TYPE_ZIP:1337:Courrt.{1,15}\.scr$:220-221:2008:0:2010:*:7";

    const SAMPLE_SIG_WITH_MIN_FLEVEL_WITHOUT_RES2: &[u8] =
        br"Email.Trojan.Toa-1:CL_TYPE_ZIP:1337:Courrt.{1,15}\.scr$:220-221:2008:0:2010:*:99";

    const SAMPLE_SIG_WITH_RES2_AND_FLEVEL: &[u8] =
        br"Email.Trojan.Toa-1:CL_TYPE_ZIP:1337:Courrt.{1,15}\.scr$:220-221:2008:0:2010:*:7:99:101";

    const SAMPLE_SIG_WITH_RES2_AND_OPEN_FLEVEL: &[u8] =
        br"Email.Trojan.Toa-1:CL_TYPE_ZIP:1337:Courrt.{1,15}\.scr$:220-221:2008:0:2010:*:99:51";

    const SAMPLE_SIG_WITHOUT_FLEVEL: &[u8] =
        br"Email.Trojan.Toa-1:CL_TYPE_ZIP:1337:Courrt.{1,15}\.scr$:220-221:2008:0:2010:*:";

    #[test]
    fn full_sig() {
        let bytes = SAMPLE_SIG.into();
        let (sig, meta) = ContainerMetadataSig::from_sigbytes(&bytes).unwrap();
        let sig = sig.downcast_ref::<ContainerMetadataSig>().unwrap();
        assert!(matches!(
            sig.container_type(),
            Some(ContainerType::CL_TYPE_ZIP)
        ));
        assert!(sig.container_size().is_some());
        assert!(sig.filename_regexp().is_some());
        assert!(sig.file_size_in_container().is_some());
        assert!(sig.file_size_real().is_some());
        assert_eq!(sig.is_encrypted(), Some(false));
        assert_eq!(sig.file_pos(), Some(2010));
        assert_eq!(sig.res1_raw(), None);
        assert_eq!(sig.res2(), None);
        assert_eq!(
            meta,
            SigMeta {
                f_level: Some((99..=101).into()),
            }
        );
    }

    #[test]
    fn res2_accessor() {
        let bytes = SAMPLE_SIG_WITH_RES2.into();
        let (sig, meta) = ContainerMetadataSig::from_sigbytes(&bytes).unwrap();
        let sig = sig.downcast_ref::<ContainerMetadataSig>().unwrap();
        assert_eq!(sig.res2(), Some(7));
        assert_eq!(meta.f_level, None);
    }

    #[test]
    fn crc_like_res1_field_round_trips_as_raw_text() {
        let input =
            SigBytes::from("Win.Trojan.Trojan-1059:CL_TYPE_ZIP:*:*:20598:21008:1:1:ba9f27fb:");
        let (sig, meta) = ContainerMetadataSig::from_sigbytes(&input).unwrap();
        let sig = sig.downcast_ref::<ContainerMetadataSig>().unwrap();

        assert_eq!(sig.res1_raw(), Some("ba9f27fb"));
        assert_eq!(sig.res2(), None);
        assert_eq!(meta.f_level, None);
        assert_eq!(sig.to_sigbytes().unwrap(), input);
    }

    #[test]
    fn old_layout_without_res2_preserves_flevel() {
        let bytes = SAMPLE_SIG_OLD_FLEVEL_WITHOUT_RES2.into();
        let (sig, meta) = ContainerMetadataSig::from_legacy_without_res2(&bytes).unwrap();
        let sig = sig.downcast_ref::<ContainerMetadataSig>().unwrap();
        assert_eq!(sig.res2(), None);
        assert_eq!(
            meta,
            SigMeta {
                f_level: Some((99..=101).into()),
            }
        );
    }

    #[test]
    fn old_layout_single_min_flevel_without_res2_preserves_flevel() {
        let bytes = SAMPLE_SIG_WITH_MIN_FLEVEL_WITHOUT_RES2.into();
        let (sig, meta) = ContainerMetadataSig::from_legacy_without_res2(&bytes).unwrap();
        let sig = sig.downcast_ref::<ContainerMetadataSig>().unwrap();
        assert_eq!(sig.res2(), None);
        assert_eq!(
            meta,
            SigMeta {
                f_level: Some((99..).into()),
            }
        );
    }

    #[test]
    fn explicit_res2_preserves_following_flevel() {
        let bytes = SAMPLE_SIG_WITH_RES2_AND_FLEVEL.into();
        let (sig, meta) = ContainerMetadataSig::from_sigbytes(&bytes).unwrap();
        let sig = sig.downcast_ref::<ContainerMetadataSig>().unwrap();
        assert_eq!(sig.res2(), Some(7));
        assert_eq!(
            meta,
            SigMeta {
                f_level: Some((99..=101).into()),
            }
        );
    }

    #[test]
    fn small_res2_preserves_following_open_flevel() {
        let bytes =
            b"Email.Trojan.Toa-1:CL_TYPE_ZIP:1337:Courrt.{1,15}\\.scr$:220-221:2008:0:2010:*:7:99"
                .into();
        let (sig, meta) = ContainerMetadataSig::from_sigbytes(&bytes).unwrap();
        let sig = sig.downcast_ref::<ContainerMetadataSig>().unwrap();
        assert_eq!(sig.res2(), Some(7));
        assert_eq!(
            meta,
            SigMeta {
                f_level: Some((99..).into()),
            }
        );
    }

    #[test]
    fn res2_position_does_not_depend_on_its_contents() {
        for value in ["70", "ignored-by-engine", ""] {
            let bytes = SigBytes::from(format!("Example:CL_TYPE_ZIP:*:*:*:*:*:*:*:{value}:99"));
            let (sig, meta) = ContainerMetadataSig::from_sigbytes(&bytes).unwrap();
            assert_eq!(
                sig.downcast_ref::<ContainerMetadataSig>()
                    .unwrap()
                    .res2_raw(),
                Some(value)
            );
            assert_eq!(meta.f_level, Some((99..).into()));
            assert_eq!(sig.to_sigbytes_with_meta(&meta).unwrap(), bytes);
        }
    }

    #[test]
    fn descending_pair_is_explicit_res2_with_open_flevel() {
        let bytes = SAMPLE_SIG_WITH_RES2_AND_OPEN_FLEVEL.into();
        let (sig, meta) = ContainerMetadataSig::from_sigbytes(&bytes).unwrap();
        let sig = sig.downcast_ref::<ContainerMetadataSig>().unwrap();
        assert_eq!(sig.res2(), Some(99));
        assert_eq!(
            meta,
            SigMeta {
                f_level: Some((51..).into()),
            }
        );
    }

    #[test]
    fn bad_filename_regex() {
        // This signature has an 8-bit ASCII '¢' sign in the regexp
        let bytes = SigBytes::from(&[
            0x53u8, 0x61, 0x6e, 0x65, 0x73, 0x65, 0x63, 0x75, 0x72, 0x69, 0x74, 0x79, 0x2e, 0x46,
            0x6f, 0x78, 0x68, 0x6f, 0x6c, 0x65, 0x2e, 0x5a, 0x69, 0x70, 0x5f, 0x66, 0x73, 0x31,
            0x30, 0x32, 0x37, 0x3a, 0x43, 0x4c, 0x5f, 0x54, 0x59, 0x50, 0x45, 0x5f, 0x5a, 0x49,
            0x50, 0x3a, 0x2a, 0x3a, 0x28, 0x3f, 0x69, 0x29, 0x77, 0x68, 0x61, 0x74, 0x73, 0x61,
            0x70, 0x70, 0x20, 0x68, 0x69, 0x73, 0x74, 0xa2, 0x72, 0x69, 0x63, 0x6f, 0x20, 0x64,
            0x65, 0x20, 0x63, 0x6f, 0x6e, 0x76, 0x65, 0x72, 0x73, 0x61, 0x2e, 0x7b, 0x30, 0x2c,
            0x32, 0x30, 0x7d, 0x5c, 0x2e, 0x65, 0x78, 0x65, 0x24, 0x3a, 0x2a, 0x3a, 0x2a, 0x3a,
            0x2a, 0x3a, 0x31, 0x3a, 0x2a, 0x3a, 0x2a, 0x0a,
        ]);
        if let Err(e) = ContainerMetadataSig::from_sigbytes(&bytes) {
            eprintln!("{e}");
        }
    }

    #[test]
    fn export() {
        let input = SAMPLE_SIG_WITHOUT_FLEVEL.into();
        let (sig, _) = ContainerMetadataSig::from_sigbytes(&input).unwrap();
        let exported = sig.to_sigbytes().unwrap();
        assert_eq!(&input, &exported);
    }
}
