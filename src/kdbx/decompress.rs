use super::result::Result;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use std::io::Read;
use std::io::Write as IoWrite;

pub trait Decompress {
    fn decompress(&self, in_buffer: &[u8]) -> Result<Vec<u8>>;
    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>>;
    fn is_compressed(&self) -> bool;
}

pub struct NoCompression;

impl Decompress for NoCompression {
    fn decompress(&self, in_buffer: &[u8]) -> Result<Vec<u8>> {
        Ok(in_buffer.to_vec())
    }

    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>> {
        Ok(in_buffer.to_vec())
    }

    fn is_compressed(&self) -> bool {
        false
    }
}

pub struct GZipCompression;

impl Decompress for GZipCompression {
    fn decompress(&self, in_buffer: &[u8]) -> Result<Vec<u8>> {
        let mut res = Vec::new();
        let mut decoder = GzDecoder::new(in_buffer);
        decoder.read_to_end(&mut res)?;
        Ok(res)
    }

    fn compress(&self, in_buffer: &[u8]) -> Result<Vec<u8>> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(in_buffer)?;
        Ok(encoder.finish()?)
    }

    fn is_compressed(&self) -> bool {
        true
    }
}
