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
    feature::{EngineReq, Feature, Set},
    sigbytes::{AppendSigBytes, FromSigBytes, SigBytes},
    signature::{hash::ParseError, FromSigBytesParseError, SigMeta, Signature},
    util::{self, parse_field, parse_number_dec, Hash},
};
use std::{fmt::Write, str};

/// Hash-based signatures
#[derive(Debug)]
pub struct PESectionHashSig {
    name: String,
    size: Option<usize>,
    hash: Hash,
}

impl PESectionHashSig {
    #[must_use]
    pub fn size(&self) -> Option<usize> {
        self.size
    }

    #[must_use]
    pub fn hash(&self) -> &Hash {
        &self.hash
    }
}

/// Hash signatures over a PE import table (`.imp`).
#[derive(Debug)]
pub struct PEImportHashSig {
    name: String,
    size: Option<usize>,
    hash: Hash,
}

impl PEImportHashSig {
    #[must_use]
    pub fn size(&self) -> Option<usize> {
        self.size
    }

    #[must_use]
    pub fn hash(&self) -> &Hash {
        &self.hash
    }
}

impl Signature for PEImportHashSig {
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

impl EngineReq for PEImportHashSig {
    fn features(&self) -> Set {
        let hash_feature = match self.hash {
            Hash::Md5(_) => None,
            Hash::Sha1(_) => Some(Feature::HashSha1),
            Hash::Sha2_256(_) => Some(Feature::HashSha256),
        };
        Set::from(
            std::iter::once(Feature::PEImportHash)
                .chain(self.size.is_none().then_some(Feature::HashSizeUnknown))
                .chain(hash_feature),
        )
    }
}

impl AppendSigBytes for PEImportHashSig {
    fn append_sigbytes(&self, sb: &mut SigBytes) -> Result<(), crate::signature::ToSigBytesError> {
        append_pe_import_hash_sigbytes(sb, self.size, &self.hash, &self.name)
    }
}

impl FromSigBytes for PEImportHashSig {
    fn from_sigbytes<'a, SB: Into<&'a SigBytes>>(
        sb: SB,
    ) -> Result<(Box<dyn crate::Signature>, super::SigMeta), FromSigBytesParseError> {
        let (name, size, hash, sigmeta) = parse_pe_import_hash_sigbytes(sb)?;
        Ok((Box::new(Self { name, size, hash }), sigmeta))
    }
}

impl Signature for PESectionHashSig {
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

impl EngineReq for PESectionHashSig {
    fn features(&self) -> Set {
        Set::from_static(match (self.size, &self.hash) {
            (None, Hash::Sha1(_)) => &[Feature::HashSizeUnknown, Feature::HashSha1],
            (None, Hash::Sha2_256(_)) => &[Feature::HashSizeUnknown, Feature::HashSha256],
            (Some(_), Hash::Sha1(_)) => &[Feature::HashSha1],
            (Some(_), Hash::Sha2_256(_)) => &[Feature::HashSha256],
            _ => return Set::default(),
        })
    }
}

impl AppendSigBytes for PESectionHashSig {
    fn append_sigbytes(&self, sb: &mut SigBytes) -> Result<(), crate::signature::ToSigBytesError> {
        append_pe_hash_sigbytes(sb, self.size, &self.hash, &self.name)
    }
}

impl FromSigBytes for PESectionHashSig {
    fn from_sigbytes<'a, SB: Into<&'a SigBytes>>(
        sb: SB,
    ) -> Result<(Box<dyn crate::Signature>, super::SigMeta), FromSigBytesParseError> {
        let (name, size, hash, sigmeta) = parse_pe_hash_sigbytes(sb)?;
        Ok((Box::new(Self { name, size, hash }), sigmeta))
    }
}

fn append_pe_hash_sigbytes(
    sb: &mut SigBytes,
    size: Option<usize>,
    hash: &Hash,
    name: &str,
) -> Result<(), crate::signature::ToSigBytesError> {
    let size_hint = name.len() + hash.size() * 2 + 10;
    sb.try_reserve_exact(size_hint)?;

    if let Some(size) = size {
        write!(sb, "{size}")?;
    } else {
        sb.write_char('*')?;
    }

    write!(sb, ":{hash}:{name}")?;
    Ok(())
}

fn append_pe_import_hash_sigbytes(
    sb: &mut SigBytes,
    size: Option<usize>,
    hash: &Hash,
    name: &str,
) -> Result<(), crate::signature::ToSigBytesError> {
    let size_hint = name.len() + hash.size() * 2 + 10;
    sb.try_reserve_exact(size_hint)?;

    write!(sb, "{hash}:")?;
    if let Some(size) = size {
        write!(sb, "{size}")?;
    } else {
        sb.write_char('*')?;
    }
    write!(sb, ":{name}")?;
    Ok(())
}

fn parse_pe_hash_sigbytes<'a, SB: Into<&'a SigBytes>>(
    sb: SB,
) -> Result<(String, Option<usize>, Hash, super::SigMeta), FromSigBytesParseError> {
    let mut sigmeta = SigMeta::default();
    let mut fields = sb.into().as_bytes().split(|b| *b == b':');
    let size = parse_field!(
        OPTIONAL
        fields,
        super::hash::parse_file_size,
        ParseError::MissingFileSize,
        std::convert::identity
    )?;
    let hash = util::parse_hash(
        fields
            .next()
            .ok_or(ParseError::MissingField("hash_string".to_string()))?,
    )
    .map_err(ParseError::ParseHash)?;
    let name = str::from_utf8(fields.next().ok_or(FromSigBytesParseError::MissingName)?)
        .map_err(FromSigBytesParseError::NameNotUnicode)?
        .to_owned();

    // Parse optional min/max flevel
    if let Some(min_flevel) = fields.next() {
        let min_flevel = parse_number_dec(min_flevel).map_err(ParseError::ParseMinFlevel)?;

        if let Some(max_flevel) = fields.next() {
            let max_flevel = parse_number_dec(max_flevel).map_err(ParseError::ParseMaxFlevel)?;
            sigmeta.f_level = Some((min_flevel..=max_flevel).into());
        } else {
            sigmeta.f_level = Some((min_flevel..).into());
        }
    } else if let Some(min_flevel) = pe_section_hash_min_flevel(size, &hash) {
        sigmeta.f_level = Some((min_flevel..).into());
    }

    Ok((name, size, hash, sigmeta))
}

fn pe_section_hash_min_flevel(size: Option<usize>, hash: &Hash) -> Option<u32> {
    let hash_min = match hash {
        Hash::Sha1(_) => Feature::HashSha1.min_flevel(),
        Hash::Sha2_256(_) => Feature::HashSha256.min_flevel(),
        Hash::Md5(_) => return None,
    };

    Some(match size {
        Some(_) => hash_min,
        None => hash_min.max(Feature::HashSizeUnknown.min_flevel()),
    })
}

fn parse_pe_import_hash_sigbytes<'a, SB: Into<&'a SigBytes>>(
    sb: SB,
) -> Result<(String, Option<usize>, Hash, super::SigMeta), FromSigBytesParseError> {
    let mut sigmeta = SigMeta::default();
    let mut fields = sb.into().as_bytes().split(|b| *b == b':');
    let hash = util::parse_hash(
        fields
            .next()
            .ok_or(ParseError::MissingField("hash_string".to_string()))?,
    )
    .map_err(ParseError::ParseHash)?;
    let size = parse_field!(
        OPTIONAL
        fields,
        super::hash::parse_file_size,
        ParseError::MissingFileSize,
        std::convert::identity
    )?;
    let name = str::from_utf8(fields.next().ok_or(FromSigBytesParseError::MissingName)?)
        .map_err(FromSigBytesParseError::NameNotUnicode)?
        .to_owned();

    // Parse optional min/max flevel
    if let Some(min_flevel) = fields.next() {
        let min_flevel = parse_number_dec(min_flevel).map_err(ParseError::ParseMinFlevel)?;

        if let Some(max_flevel) = fields.next() {
            let max_flevel = parse_number_dec(max_flevel).map_err(ParseError::ParseMaxFlevel)?;
            sigmeta.f_level = Some((min_flevel..=max_flevel).into());
        } else {
            sigmeta.f_level = Some((min_flevel..).into());
        }
    } else {
        sigmeta.f_level = Some((Feature::PEImportHash.min_flevel()..).into());
    }

    Ok((name, size, hash, sigmeta))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    #[test]
    fn eicar() {
        let bytes = b"45056:f9b304ced34fcce3ab75c6dc58ad59e4d62177ffed35494f79f09bc4e8986c16:Win.Test.EICAR_MSB-1".into();
        let (sig, meta) = PESectionHashSig::from_sigbytes(&bytes).unwrap();
        let sig = sig.downcast_ref::<PESectionHashSig>().unwrap();
        assert_eq!(sig.name, "Win.Test.EICAR_MSB-1");
        assert_eq!(sig.size, Some(45056));
        assert_eq!(sig.size(), Some(45056));
        assert_eq!(
            meta.f_level,
            Some((Feature::HashSha256.min_flevel()..).into())
        );
        sig.validate(&meta).unwrap();
        assert_eq!(
            sig.hash,
            crate::util::Hash::Sha2_256(hex!(
                "f9b304ced34fcce3ab75c6dc58ad59e4d62177ffed35494f79f09bc4e8986c16"
            ))
        );
        assert_eq!(
            sig.hash(),
            &crate::util::Hash::Sha2_256(hex!(
                "f9b304ced34fcce3ab75c6dc58ad59e4d62177ffed35494f79f09bc4e8986c16"
            ))
        );
    }

    #[test]
    fn export() {
        let bytes = b"45056:f9b304ced34fcce3ab75c6dc58ad59e4d62177ffed35494f79f09bc4e8986c16:Win.Test.EICAR_MSB-1".into();
        let (sig, _) = PESectionHashSig::from_sigbytes(&bytes).unwrap();
        let sig = sig.downcast_ref::<PESectionHashSig>().unwrap();
        let exported = sig.to_sigbytes().unwrap();
        assert_eq!(&bytes, &exported);
    }

    #[test]
    fn sha1_section_hash_without_explicit_flevel_infers_required_minimum() {
        let bytes = b"45056:62dd70f5e7530e0239901ac186f1f9ae39292561:Win.Test.EICAR_MDB-1".into();
        let (sig, meta) = PESectionHashSig::from_sigbytes(&bytes).unwrap();
        let sig = sig.downcast_ref::<PESectionHashSig>().unwrap();
        assert_eq!(
            meta.f_level,
            Some((Feature::HashSha1.min_flevel()..).into())
        );
        sig.validate(&meta).unwrap();
    }

    #[test]
    fn wildcard_sha_section_hash_without_explicit_flevel_infers_required_minimum() {
        let bytes = b"*:62dd70f5e7530e0239901ac186f1f9ae39292561:Win.Test.EICAR_MDB-1".into();
        let (sig, meta) = PESectionHashSig::from_sigbytes(&bytes).unwrap();
        let sig = sig.downcast_ref::<PESectionHashSig>().unwrap();
        let expected_min = Feature::HashSha1
            .min_flevel()
            .max(Feature::HashSizeUnknown.min_flevel());
        assert_eq!(meta.f_level, Some((expected_min..).into()));
        sig.validate(&meta).unwrap();
    }

    #[test]
    fn import_hash() {
        let bytes = b"44d88612fea8a8f36de82e1278abb02f:*:Win.Test.IMP-1".into();
        let (sig, _) = PEImportHashSig::from_sigbytes(&bytes).unwrap();
        let sig = sig.downcast_ref::<PEImportHashSig>().unwrap();
        assert_eq!(sig.name(), "Win.Test.IMP-1");
        assert_eq!(sig.size(), None);
        assert_eq!(
            sig.hash(),
            &crate::util::Hash::Md5(hex!("44d88612fea8a8f36de82e1278abb02f"))
        );
        let exported = sig.to_sigbytes().unwrap();
        assert_eq!(&bytes, &exported);
    }

    #[test]
    fn sized_import_hash_uses_hdb_field_order_and_flevel_90() {
        let bytes = b"44d88612fea8a8f36de82e1278abb02f:68:Win.Test.IMP-1:90".into();
        let (sig, meta) = PEImportHashSig::from_sigbytes(&bytes).unwrap();
        let sig = sig.downcast_ref::<PEImportHashSig>().unwrap();
        assert_eq!(sig.name(), "Win.Test.IMP-1");
        assert_eq!(sig.size(), Some(68));
        assert_eq!(
            sig.hash(),
            &crate::util::Hash::Md5(hex!("44d88612fea8a8f36de82e1278abb02f"))
        );
        assert!(sig.validate(&meta).is_ok());
        let exported = sig.to_sigbytes().unwrap();
        assert_eq!(
            &SigBytes::from("44d88612fea8a8f36de82e1278abb02f:68:Win.Test.IMP-1"),
            &exported
        );
    }

    #[test]
    fn import_hash_infers_flevel_90_and_validates_explicit_bounds() {
        for (digest, size) in [
            ("44d88612fea8a8f36de82e1278abb02f", "68"),
            ("62dd70f5e7530e0239901ac186f1f9ae39292561", "*"),
            (
                "71e7b604d18aefd839e51a39c88df8383bb4c071dc31f87f00a2b5df580d4495",
                "68",
            ),
        ] {
            let bytes = SigBytes::from(format!("{digest}:{size}:Win.Test.IMP"));
            let (sig, meta) = PEImportHashSig::from_sigbytes(&bytes).unwrap();
            assert_eq!(meta.f_level, Some((90..).into()));
            sig.validate(&meta).unwrap();

            for (bounds, valid) in [("89:255", false), ("95:94", false), ("90:255", true)] {
                let bytes = SigBytes::from(format!("{digest}:{size}:Win.Test.IMP:{bounds}"));
                let (sig, meta) = PEImportHashSig::from_sigbytes(&bytes).unwrap();
                assert_eq!(sig.validate(&meta).is_ok(), valid);
                assert_eq!(sig.to_sigbytes_with_meta(&meta).unwrap(), bytes);
                let (_, reparsed) =
                    PEImportHashSig::from_sigbytes(&sig.to_sigbytes_with_meta(&meta).unwrap())
                        .unwrap();
                assert_eq!(reparsed, meta);
            }
        }
    }
}
