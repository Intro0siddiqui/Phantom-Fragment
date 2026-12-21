use anyhow::Result;
use std::io::{Read, Write};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum CompressionError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Compression error: {0}")]
    Compression(String),
}

/// Default upper bound on decompressed output size (1 GiB) to guard against decompression bombs.
pub const DEFAULT_MAX_DECOMPRESSED_BYTES: u64 = 1024 * 1024 * 1024;

fn copy_with_limit<R: Read, W: Write>(reader: &mut R, output: &mut W, limit: u64) -> Result<()> {
    let mut limited = reader.take(limit.saturating_add(1));
    let copied = std::io::copy(&mut limited, output)?;
    if copied > limit {
        return Err(CompressionError::Compression(format!(
            "Decompressed output exceeds safety limit of {} bytes",
            limit
        ))
        .into());
    }
    Ok(())
}

pub trait Compressor {
    fn compress<R: Read, W: Write>(&self, input: &mut R, output: &mut W) -> Result<()>;
    fn decompress<R: Read, W: Write>(&self, input: &mut R, output: &mut W) -> Result<()>;
}

pub struct ZstdCompressor {
    level: i32,
}

impl ZstdCompressor {
    pub fn new(level: i32) -> Self {
        Self { level }
    }
}

impl Compressor for ZstdCompressor {
    fn compress<R: Read, W: Write>(&self, input: &mut R, output: &mut W) -> Result<()> {
        let mut encoder = zstd::Encoder::new(output, self.level)?;
        std::io::copy(input, &mut encoder)?;
        encoder.finish()?;
        Ok(())
    }

    fn decompress<R: Read, W: Write>(&self, input: &mut R, output: &mut W) -> Result<()> {
        let mut decoder = zstd::Decoder::new(input)?;
        copy_with_limit(&mut decoder, output, DEFAULT_MAX_DECOMPRESSED_BYTES)
    }
}

pub struct GzipCompressor {
    level: flate2::Compression,
}

impl GzipCompressor {
    pub fn new(level: u32) -> Self {
        Self {
            level: flate2::Compression::new(level),
        }
    }
}

impl Compressor for GzipCompressor {
    fn compress<R: Read, W: Write>(&self, input: &mut R, output: &mut W) -> Result<()> {
        let mut encoder = flate2::write::GzEncoder::new(output, self.level);
        std::io::copy(input, &mut encoder)?;
        encoder.finish()?;
        Ok(())
    }

    fn decompress<R: Read, W: Write>(&self, input: &mut R, output: &mut W) -> Result<()> {
        let mut decoder = flate2::read::GzDecoder::new(input);
        copy_with_limit(&mut decoder, output, DEFAULT_MAX_DECOMPRESSED_BYTES)
    }
}

pub struct Lz4Compressor {
    level: u32,
}

impl Lz4Compressor {
    pub fn new(level: u32) -> Self {
        Self { level }
    }
}

impl Compressor for Lz4Compressor {
    fn compress<R: Read, W: Write>(&self, input: &mut R, output: &mut W) -> Result<()> {
        let mut encoder = lz4::EncoderBuilder::new().level(self.level).build(output)?;
        std::io::copy(input, &mut encoder)?;
        let (_output, result) = encoder.finish();
        result.map_err(|e| e.into())
    }

    fn decompress<R: Read, W: Write>(&self, input: &mut R, output: &mut W) -> Result<()> {
        let mut decoder = lz4::Decoder::new(input)?;
        copy_with_limit(&mut decoder, output, DEFAULT_MAX_DECOMPRESSED_BYTES)
    }
}
