/*
Based on:
https://github.com/sseemayer/keepass-rs/blob/master/src/hmac_block_stream.rs
*/

use super::super::result::{DatabaseIntegrityError, Result};
use byteorder::{ByteOrder, LittleEndian};
use hmac::{Hmac, Mac, NewMac};
use sha2::{Digest, Sha256, Sha512};

use cipher::generic_array::{GenericArray, typenum::U64};

pub(crate) fn write_hmac_block_stream(data: &[u8], key: &GenericArray<u8, U64>) -> Result<Vec<u8>> {
    const BLOCK_SIZE: usize = 1024 * 1024;
    let mut out = Vec::new();

    for (block_index, block) in data.chunks(BLOCK_SIZE).enumerate() {
        let hmac_block_key = get_hmac_block_key(block_index, key)?;
        let mut block_index_buf = [0u8; 8];
        LittleEndian::write_u64(&mut block_index_buf, block_index as u64);
        let mut size_buf = [0u8; 4];
        LittleEndian::write_u32(&mut size_buf, block.len() as u32);

        let mut mac = <Hmac<Sha256>>::new_from_slice(&hmac_block_key).unwrap();
        mac.update(&block_index_buf);
        mac.update(&size_buf);
        mac.update(block);
        out.extend_from_slice(mac.finalize().into_bytes().as_slice());
        out.extend_from_slice(&size_buf);
        out.extend_from_slice(block);
    }

    let block_index = data.len().div_ceil(BLOCK_SIZE);
    let hmac_block_key = get_hmac_block_key(block_index, key)?;
    let mut block_index_buf = [0u8; 8];
    LittleEndian::write_u64(&mut block_index_buf, block_index as u64);
    let size_buf = [0u8; 4];
    let mut mac = <Hmac<Sha256>>::new_from_slice(&hmac_block_key).unwrap();
    mac.update(&block_index_buf);
    mac.update(&size_buf);
    out.extend_from_slice(mac.finalize().into_bytes().as_slice());
    out.extend_from_slice(&size_buf);

    Ok(out)
}

/// Read from a HMAC block stream into a raw buffer
pub(crate) fn read_hmac_block_stream(data: &[u8], key: &GenericArray<u8, U64>) -> Result<Vec<u8>> {
    // keepassxc src/streams/HmacBlockStream.cpp

    let mut out = Vec::new();

    let mut pos = 0;
    let mut block_index = 0;

    while pos < data.len() {
        let hmac = &data[pos..(pos + 32)];
        let size_bytes = &data[(pos + 32)..(pos + 36)];
        let size = LittleEndian::read_u32(size_bytes) as usize;
        let block = &data[(pos + 36)..(pos + 36 + size)];

        // verify block hmac
        let hmac_block_key = get_hmac_block_key(block_index, key)?;
        let mut block_index_buf = [0u8; 8];
        LittleEndian::write_u64(&mut block_index_buf, block_index as u64);

        let mut mac = <Hmac<Sha256>>::new_from_slice(&hmac_block_key).unwrap();
        mac.update(&block_index_buf);
        mac.update(&size_bytes);
        mac.update(&block);

        if mac.finalize().into_bytes().as_slice() != hmac {
            return Err(DatabaseIntegrityError::BlockHashMismatch { block_index }.into());
        }

        pos += 36 + size;
        block_index += 1;

        out.extend(block);
    }

    Ok(out)
}

pub(crate) fn get_hmac_block_key(
    block_index: usize,
    key: &GenericArray<u8, U64>,
) -> Result<GenericArray<u8, U64>> {
    let mut digest = Sha512::new();
    digest.update(block_index.to_le_bytes());
    digest.update(key);

    Ok(digest.finalize())
}
