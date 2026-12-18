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

/// Body signatures, typically found in extended signatures
pub mod bodysig;
/// Container Metadata signature support
pub mod container_metadata_sig;
/// Digital signature support
#[cfg(feature = "codesign")]
pub mod digital_sig;
/// Extended signature support
pub mod ext_sig;
/// False Positive file hash signature support
pub mod false_positive_filehash;
/// File hash signature support
pub mod filehash;
/// Filetype Magic signatures
pub mod ftmagic;
/// Common functionality for hash-based signatures
pub mod hash;
pub mod intmask;
/// Logical signature support
pub mod logical_sig;
/// Hash-based signature support for Portable Executable files
pub mod pehash;
/// Phishing Signatures
pub mod phishing_sig;
/// Enumeration of signature types
pub mod sigtype;
/// Enumeration of target types (typically found in logical and extended signatures)
pub mod targettype;

use crate::{
    feature::{self, EngineReq},
    sigbytes::{AppendSigBytes, FromSigBytes, SigBytes},
    util::Range,
    SigType,
};
use downcast_rs::{impl_downcast, Downcast};
use std::{collections::TryReserveError, fmt::Write};
use thiserror::Error;

/// Required functionality for a Signature.
pub trait Signature: std::fmt::Debug + EngineReq + AppendSigBytes + Downcast {
    /// Signature name
    fn name(&self) -> &str;

    /// Render the signature object. Use [Self::to_sigbytes_with_meta] to
    /// include metadata stored separately by the parser.
    fn to_sigbytes(&self) -> Result<SigBytes, ToSigBytesError> {
        // Since this doesn't immediately allocate, implementations will still
        // have the opportunity to specify an allocation hint.
        let mut sb = SigBytes::new();
        self.append_sigbytes(&mut sb)?;
        Ok(sb)
    }

    /// Render a complete database record using the metadata returned by parsing.
    ///
    /// This preserves functional-level bounds that are stored outside the
    /// signature object. Inferred bounds may be rendered explicitly.
    fn to_sigbytes_with_meta(&self, sigmeta: &SigMeta) -> Result<SigBytes, ToSigBytesError> {
        let mut bytes = SigBytes::new();
        self.append_sigbytes_with_meta(&mut bytes, sigmeta)?;
        Ok(bytes)
    }

    /// Append the signature and its format-specific record metadata.
    fn append_sigbytes_with_meta(
        &self,
        bytes: &mut SigBytes,
        _sigmeta: &SigMeta,
    ) -> Result<(), ToSigBytesError> {
        self.append_sigbytes(bytes)
    }

    /// Perform all specified validation steps for a signature.
    fn validate(&self, sigmeta: &SigMeta) -> Result<(), SigValidationError> {
        self.validate_subelements(sigmeta)?;
        self.validate_flevel(sigmeta)?;
        Ok(())
    }

    /// Validate a signature's constitute elements and/or their relationship to
    /// one another.
    fn validate_subelements(&self, _sigmeta: &SigMeta) -> Result<(), SigValidationError> {
        Ok(())
    }

    /// Validate a signature's elements, additional verifying that its metadata
    /// (i.e., specified min/max feature levels) doesn't conflict with any of the
    /// elements' constraints
    fn validate_flevel(&self, sigmeta: &SigMeta) -> Result<(), SigValidationError> {
        if let Some(range) = &sigmeta.f_level {
            if let (Some(min), Some(max)) = (range.start(), range.max()) {
                if min > max {
                    return Err(SigValidationError::InvalidFLevelRange { min, max });
                }
            }
        }
        // Check the specified vs. the computed feature level
        if let Some(computed_flevel) = self.computed_feature_level() {
            if let Some(computed_min_flevel) = computed_flevel.start() {
                // Some features within this signature have a minimum feature level.
                // Confirm that the signature specifies it (or a higher level)
                match &sigmeta.f_level {
                    Some(f_level) => match f_level.start() {
                        Some(spec_min_flevel) => {
                            if spec_min_flevel < computed_min_flevel {
                                return Err(SigValidationError::SpecifiedMinFLevelTooLow {
                                    spec_min_flevel,
                                    computed_min_flevel,
                                    feature_set: self.features().into(),
                                });
                            }
                        }
                        None => {
                            // This is the [unlikely] case where a *maximum* FLevel
                            // was specified without a minimum, but a minimum is required.
                            return Err(SigValidationError::MinFLevelNotSpecified {
                                computed_min_flevel,
                                feature_set: self.features().into(),
                            });
                        }
                    },
                    None => {
                        return Err(SigValidationError::MinFLevelNotSpecified {
                            computed_min_flevel,
                            feature_set: self.features().into(),
                        });
                    }
                }
            }
            // TODO: check maximum, as well (but maximums are not presently computed)
        }

        Ok(())
    }
}

impl_downcast!(Signature);

pub trait Validate {
    /// Perform additional validation on a signature element
    fn validate(&self) -> Result<(), SigValidationError> {
        Ok(())
    }
}

/// Additional data obtained from a signature when being parsed, but not
/// necessary for operation of the signature
#[derive(Default, Debug, PartialEq)]
pub struct SigMeta {
    /// Minimum feature level, or range of valid levels
    pub f_level: Option<Range<u32>>,
}

impl SigMeta {
    fn append_flevel_suffix(&self, bytes: &mut SigBytes) -> Result<(), ToSigBytesError> {
        if let Some(range) = &self.f_level {
            bytes.write_char(':')?;
            if let Some(min) = range.start() {
                write!(bytes, "{min}")?;
            }
            if let Some(max) = range.max() {
                write!(bytes, ":{max}")?;
            }
        }
        Ok(())
    }
}

/// Errors that can be encountered when exporting a Signature to its CVD format
#[derive(Debug, Error)]
pub enum ToSigBytesError {
    /// An error occurred while formatting the signature
    #[error("formatting: {0}")]
    Fmt(#[from] std::fmt::Error),

    /// Formatting error that occurred while writing raw data to buffer
    #[error("writing: {0}")]
    Io(#[from] std::io::Error),

    /// Signature type is not supported within CVDs
    #[error("not supported within CVDs")]
    Unsupported,

    /// Not supported value within signature
    #[error("not supported: {0}")]
    UnsupportedValue(String),

    /// Encoding error
    #[error("Failed to encode: {0}")]
    EncodingError(String),

    #[error("reserving memory: {0}")]
    TryReserve(#[from] TryReserveError),
}

/// Parse a CVD-style (single-line) signature from a CVD database. Since each
/// signature type has its own format, the format must be specified.
///
/// # Arguments
///
/// * `sig_type` - the signature type being provided
/// * `data` - signature content
///
/// # Examples
/// ```
/// use clam_sigutil::{
///     signature::{self, Signature},
///     SigType,
/// };
/// let sigdata = b"44d88612fea8a8f36de82e1278abb02f:68:Eicar-Test-Signature".into();
/// let sig = clam_sigutil::signature::parse_from_cvd(SigType::FileHash, &sigdata)
///     .expect("parsed signature");
/// println!("sig name = {}", sig.name());
/// ```
pub fn parse_from_cvd(
    sig_type: SigType,
    data: &SigBytes,
) -> Result<Box<dyn Signature>, FromSigBytesParseError> {
    Ok(parse_from_cvd_with_meta(sig_type, data)?.0)
}

/// Parse a CVD-style (single-line) signature from a CVD database, returning the
/// associated metadata encoded into the record. Since each signature type has
/// its own format, the format must be specified.
///
/// # Arguments
///
/// * `sig_type` - the signature type being provided
/// * `data` - signature content
///
/// # Examples
/// ```
/// use clam_sigutil::{
///     signature::{self, Signature},
///     SigType,
/// };
/// let sigdata = b"44d88612fea8a8f36de82e1278abb02f:68:Eicar-Test-Signature:51:255".into();
/// let (sig, meta) = clam_sigutil::signature::parse_from_cvd_with_meta(SigType::FileHash, &sigdata)
///     .expect("parsed signature");
/// println!("sig name = {}", sig.name());
/// println!("metadata = {:?}", meta);
/// ```
pub fn parse_from_cvd_with_meta(
    sig_type: SigType,
    data: &SigBytes,
) -> Result<(Box<dyn Signature>, SigMeta), FromSigBytesParseError> {
    let (sig, sigmeta) = match sig_type {
        SigType::Extended => ext_sig::ExtendedSig::from_sigbytes(data)?,
        SigType::Logical => logical_sig::LogicalSig::from_sigbytes(data)?,
        SigType::FileHash => filehash::FileHashSig::from_sigbytes(data)?,
        SigType::FalsePositiveFileHash => {
            false_positive_filehash::FalsePositiveFileHashSig::from_sigbytes(data)?
        }
        SigType::PESectionHash => pehash::PESectionHashSig::from_sigbytes(data)?,
        SigType::PEImportHash => pehash::PEImportHashSig::from_sigbytes(data)?,
        SigType::ContainerMetadata => {
            container_metadata_sig::ContainerMetadataSig::from_sigbytes(data)?
        }
        SigType::PhishingURL => phishing_sig::PhishingSig::from_sigbytes(data)?,
        SigType::FTMagic => ftmagic::FTMagicSig::from_sigbytes(data)?,
        SigType::DigitalSignature => {
            #[cfg(feature = "codesign")]
            {
                digital_sig::DigitalSig::from_sigbytes(data)?
            }
            #[cfg(not(feature = "codesign"))]
            {
                return Err(FromSigBytesParseError::UnsupportedSigType);
            }
        }
        _ => return Err(FromSigBytesParseError::UnsupportedSigType),
    };

    Ok((sig, sigmeta))
}

#[cfg(test)]
mod export_tests {
    use super::*;

    #[test]
    fn hash_records_reject_sizes_the_engine_cannot_load() {
        const MD5: &str = "44d88612fea8a8f36de82e1278abb02f";
        for kind in ["hdb", "sfp", "mdb", "imp"] {
            for value in ["0", "4294967295"] {
                let fields = if kind == "mdb" {
                    format!("{value}:{MD5}")
                } else {
                    format!("{MD5}:{value}")
                };
                let bytes = SigBytes::from(format!("{fields}:Test"));
                assert!(matches!(
                    parse_from_cvd_with_meta(kind.parse().unwrap(), &bytes),
                    Err(FromSigBytesParseError::HashSig(
                        hash::ParseError::InvalidFileSize(_)
                    ))
                ));
            }
        }
    }

    #[test]
    fn database_exports_round_trip_functionality_bounds() {
        const SHA256: &str = "71e7b604d18aefd839e51a39c88df8383bb4c071dc31f87f00a2b5df580d4495";
        for (kind, sample) in [
            ("sfp", format!("{SHA256}:*:Test:74:255")),
            ("hsb", format!("{SHA256}:*:Test:230:255")),
            ("msb", format!("*:{SHA256}:Test:74:255")),
            ("imp", format!("{SHA256}:*:Test:91:255")),
            ("ndb", "Test:0:*:4142:90:255".to_owned()),
            ("cdb", "Test:CL_TYPE_ZIP:*:*:*:*:*:*:*:70:99:255".to_owned()),
            (
                "ftm",
                "0:0:ffd8ff:JPEG:CL_TYPE_ANY:CL_TYPE_GRAPHICS::121".to_owned(),
            ),
            ("pdb", "H:example.org:99-105".to_owned()),
        ] {
            let kind: SigType = kind.parse().unwrap();
            let expected = SigBytes::from(sample);
            let (sig, meta) = parse_from_cvd_with_meta(kind, &expected).unwrap();
            let exported = sig.to_sigbytes_with_meta(&meta).unwrap();
            assert_eq!(exported, expected);
            let (_, reparsed) = parse_from_cvd_with_meta(kind, &exported).unwrap();
            assert_eq!(reparsed, meta);
        }
    }
}

#[cfg(all(test, not(feature = "codesign")))]
mod tests {
    use super::{parse_from_cvd_with_meta, FromSigBytesParseError};
    use crate::{sigbytes::SigBytes, SigType};

    #[cfg(not(feature = "codesign"))]
    #[test]
    fn digital_signature_records_are_unsupported_without_codesign_feature() {
        let bytes = SigBytes::from("90::pkcs7-pem:AAAA");
        let error = parse_from_cvd_with_meta(SigType::DigitalSignature, &bytes)
            .expect_err("codesign-disabled builds should not parse ClamAV .sign records");
        assert_eq!(error, FromSigBytesParseError::UnsupportedSigType);
    }
}

/// Errors that can be encountered while parsing signature input
#[derive(Error, Debug, PartialEq)]
pub enum FromSigBytesParseError {
    #[error("unsupported signature type")]
    UnsupportedSigType,

    #[error("missing Name field")]
    MissingName,

    #[error("missing field: {0}")]
    MissingField(String),

    #[error("invalid value for: {0}")]
    InvalidValueFor(String),

    #[error("signature name not unicode")]
    NameNotUnicode(std::str::Utf8Error),

    #[error("parsing hash-based signature: {0}")]
    HashSig(#[from] hash::ParseError),

    #[error("parsing extended signature: {0}")]
    ExtendedSig(#[from] ext_sig::ExtendedSigParseError),

    #[error("parsing logical signature: {0}")]
    LogicalSig(#[from] logical_sig::ParseError),

    #[error("parsing container metadata signature: {0}")]
    ContainerMetaSig(#[from] container_metadata_sig::ParseError),

    #[error("parsing phishing URL signature: {0}")]
    PhishingSig(#[from] phishing_sig::ParseError),

    #[error("parsing file type magic signature: {0}")]
    FTMagicSig(#[from] ftmagic::FTMagicParseError),
}

#[derive(Error, Debug, PartialEq)]
pub enum SigValidationError {
    #[error("functional level minimum {min} exceeds maximum {max}")]
    InvalidFLevelRange { min: u32, max: u32 },

    #[error("validating hash-based signature: {0}")]
    HashSig(#[from] hash::ValidationError),

    #[error("validating logical signature: {0}")]
    LogicalSig(#[from] logical_sig::ValidationError),

    #[error("validating container metadata signature: {0}")]
    ContainerMetaSig(#[from] container_metadata_sig::ValidationError),

    #[error("specified minimum feature level ({spec_min_flevel}) is lower than computed ({computed_min_flevel}), requires features {feature_set:?}")]
    SpecifiedMinFLevelTooLow {
        spec_min_flevel: u32,
        computed_min_flevel: u32,
        feature_set: feature::SetWithMinFlevel,
    },

    #[error("specified maximum feature level ({spec_max_flevel}) is higher than computed ({required_max_flevel}), {reason}")]
    SpecifiedMaxFLevelTooHigh {
        spec_max_flevel: u32,
        required_max_flevel: u32,
        reason: String,
    },

    #[error("minimum feature level unspecified; must be at least ({computed_min_flevel}), requires features {feature_set:?}")]
    MinFLevelNotSpecified {
        computed_min_flevel: u32,
        feature_set: feature::SetWithMinFlevel,
    },
}
