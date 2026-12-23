//! Legacy CrackProof EXE shell layout.
//!
//! This older layout is a PE32 image with one executable section and a small
//! loader appended inside that section. The loader decrypts its second stage
//! and the protected image blocks from bytecode it generates at runtime. The
//! encoding is deterministic, so the same transforms are applied statically:
//! decode the generated AL-operation programs from their LFSR-protected
//! buffers, derive the byte transforms, decode the block table and blocks, and
//! rebuild the import directory from the loader's import metadata.

use super::Kind;
use super::error::UnpackError;

const SECTION_NAME: &[u8; 8] = b"peC\0\0\0\0\0";
const PE32_OPTIONAL_MAGIC: u16 = 0x10b;
const SIZE_OF_HEADERS: u32 = 0x1000;
const SECTION_ALIGNMENT: u32 = 0x1000;
const FILE_ALIGNMENT: u32 = 0x200;
const SECTION_VA: u32 = 0x1000;
const SECTION_RAW_OFFSET: u32 = 0x1000;
const SECTION_CHARACTERISTICS: u32 = 0xe000_0060;
const SECTION_MIN_RAW_SIZE: u32 = 0x2000;
/// The loader stub sits in this many bytes before the section's raw end.
const ENTRY_TAIL_WINDOW: u64 = 0x4000;

const ENTRY_STUB_PREFIX: &[u8] = &[0x60, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x5d, 0x81, 0xed];

const LOOPBODY_LODSB_OFFSET: u32 = 0x7b;
const LOOPBODY_OFFSET: u32 = 0x7c;
const LOOPBODY_LEN: usize = 0x30;

const STAGE2_OFFSET: u32 = 0x468;
const STAGE2_LEN: usize = 0x17a7;

const BLOCKFUNC_LODSB_OFFSET: u32 = 0xc87;
const BLOCKFUNC_OFFSET: u32 = 0xc88;
const BLOCKFUNC_LEN: usize = 0x30;

const CONFIG_IMAGE_BASE_OFFSET: u32 = 0xffd;
const CONFIG_BLOCK_TABLE_OFFSET: u32 = 0x1021;
const IMPORT_TABLE_OFFSET: u32 = 0x144b;

const CONFIG_IN_STAGE2: usize = (CONFIG_IMAGE_BASE_OFFSET as usize) - (STAGE2_OFFSET as usize);
const BLOCK_TABLE_IN_STAGE2: usize =
    (CONFIG_BLOCK_TABLE_OFFSET as usize) - (STAGE2_OFFSET as usize);
const IMPORT_TABLE_IN_STAGE2: usize = (IMPORT_TABLE_OFFSET as usize) - (STAGE2_OFFSET as usize);
const BLOCKFUNC_LODSB_IN_STAGE2: usize =
    (BLOCKFUNC_LODSB_OFFSET as usize) - (STAGE2_OFFSET as usize);
const BLOCKFUNC_IN_STAGE2: usize = (BLOCKFUNC_OFFSET as usize) - (STAGE2_OFFSET as usize);

const MAX_BLOCKS: usize = 1024;
const MAX_IMPORTS: usize = 256;
const MAX_THUNKS: usize = 65_536;
const MAX_STRING_LEN: usize = 4096;
const MAX_BYTECODE_STEPS: usize = 1024;

fn malformed(reason: &'static str) -> UnpackError {
    UnpackError::LegacyLayoutInvalid { reason }
}

#[derive(Debug, Clone, Copy)]
struct HeaderLayout {
    headers: senbei_pe::Headers,
    section: senbei_pe::Section,
}

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    let bytes: [u8; 2] = data.get(offset..offset.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_u32_checked(data: &[u8], offset: usize) -> Result<u32, UnpackError> {
    read_u32(data, offset).ok_or_else(|| malformed("legacy loader field is truncated"))
}

fn write_u32_checked(data: &mut [u8], offset: usize, value: u32) -> Result<(), UnpackError> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| malformed("legacy output field offset overflows"))?;
    let slot = data
        .get_mut(offset..end)
        .ok_or_else(|| malformed("legacy output field is truncated"))?;
    slot.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

/// Structural header signature discoverable from the first pages of a file,
/// so folder scans and full-input detection agree.
fn header_layout(input: &[u8]) -> Option<HeaderLayout> {
    let headers = senbei_pe::parse(input).ok()?;
    if headers.is_pe32_plus || headers.sections != 1 {
        return None;
    }
    if senbei_pe::characteristics(input, headers).ok()? & 0x2000 != 0 {
        return None;
    }
    let optional = headers.pe_offset.checked_add(24)?;
    if read_u16(input, optional)? != PE32_OPTIONAL_MAGIC {
        return None;
    }
    if read_u32(input, optional.checked_add(32)?)? != SECTION_ALIGNMENT
        || read_u32(input, optional.checked_add(36)?)? != FILE_ALIGNMENT
        || read_u32(input, optional.checked_add(60)?)? != SIZE_OF_HEADERS
    {
        return None;
    }
    let section = senbei_pe::sections(input, headers)
        .ok()?
        .into_iter()
        .next()?;
    let name = input.get(headers.sections_offset..headers.sections_offset.checked_add(8)?)?;
    if name != SECTION_NAME
        || section.virtual_address != SECTION_VA
        || section.raw_offset != SECTION_RAW_OFFSET
        || section.characteristics != SECTION_CHARACTERISTICS
        || section.raw_size < SECTION_MIN_RAW_SIZE
        || section.virtual_size < section.raw_size
    {
        return None;
    }
    let raw_end = section.raw_end();
    let entry = u64::from(headers.entry_rva);
    if entry < u64::from(section.virtual_address)
        || entry >= raw_end
        || raw_end - entry > ENTRY_TAIL_WINDOW
    {
        return None;
    }
    let section_end = u64::from(section.virtual_address) + u64::from(section.raw_size);
    let (import_rva, _) = senbei_pe::data_directory(input, headers, 1).ok()?;
    if import_rva == 0
        || u64::from(import_rva) < u64::from(section.virtual_address)
        || u64::from(import_rva) >= section_end
    {
        return None;
    }
    let virtual_end = u64::from(section.virtual_address) + u64::from(section.virtual_size);
    if headers.size_of_image == 0 || virtual_end > u64::from(headers.size_of_image) {
        return None;
    }
    Some(HeaderLayout { headers, section })
}

/// Whether `input` has the legacy shell header layout.
pub(crate) fn detect(input: &[u8]) -> Option<Kind> {
    header_layout(input).map(|_| Kind::NativeExe)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AlOp {
    Inc,
    Dec,
    Add(u8),
    Sub(u8),
    Xor(u8),
    Or(u8),
    And(u8),
    AddCl,
    SubCl,
    XorCl,
    OrCl,
    AndCl,
    Rol(u8),
    Ror(u8),
    Shl(u8),
    Shr(u8),
    Sar(u8),
}

/// Parse the tiny generated bytecode program that transforms one byte per
/// loop iteration. The program starts at a `lodsb` and ends at a `loop` back
/// to that same instruction; `jmp short` skips padding bytes. Any other
/// opcode rejects the candidate.
fn parse_ops(code: &[u8], start: usize) -> Result<Vec<AlOp>, UnpackError> {
    if code.get(start) != Some(&0xac) {
        return Err(malformed("generated bytecode does not start with lodsb"));
    }
    let mut ops = Vec::new();
    let mut pc = start;
    for _ in 0..MAX_BYTECODE_STEPS {
        let opcode = *code
            .get(pc)
            .ok_or_else(|| malformed("generated bytecode is truncated"))?;
        match opcode {
            0xac | 0xaa | 0x90 | 0xf8 | 0xf9 | 0xfc => pc += 1,
            0xeb => {
                let rel = *code
                    .get(pc + 1)
                    .ok_or_else(|| malformed("generated bytecode is truncated"))?
                    as i8;
                let target = isize::try_from(pc)
                    .ok()
                    .and_then(|pc| pc.checked_add(2))
                    .and_then(|next| next.checked_add(isize::from(rel)))
                    .filter(|target| *target > pc as isize && *target < code.len() as isize)
                    .ok_or_else(|| malformed("generated short jump leaves its buffer"))?;
                pc = target as usize;
            }
            0xe2 => {
                let rel = *code
                    .get(pc + 1)
                    .ok_or_else(|| malformed("generated bytecode is truncated"))?
                    as i8;
                let target = isize::try_from(pc)
                    .ok()
                    .and_then(|pc| pc.checked_add(2))
                    .and_then(|next| next.checked_add(isize::from(rel)))
                    .ok_or_else(|| malformed("generated loop target overflows"))?;
                if target != start as isize {
                    return Err(malformed("generated loop does not return to its loader"));
                }
                if ops.is_empty() {
                    return Err(malformed("generated bytecode has no AL operation"));
                }
                return Ok(ops);
            }
            0xfe => {
                let modrm = *code
                    .get(pc + 1)
                    .ok_or_else(|| malformed("generated bytecode is truncated"))?;
                pc += 2;
                ops.push(match modrm {
                    0xc8 => AlOp::Dec,
                    0xc0 => AlOp::Inc,
                    _ => return Err(malformed("unsupported generated AL increment")),
                });
            }
            0x04 | 0x2c | 0x34 | 0x0c | 0x24 => {
                let imm = *code
                    .get(pc + 1)
                    .ok_or_else(|| malformed("generated bytecode is truncated"))?;
                pc += 2;
                ops.push(match opcode {
                    0x04 => AlOp::Add(imm),
                    0x2c => AlOp::Sub(imm),
                    0x34 => AlOp::Xor(imm),
                    0x0c => AlOp::Or(imm),
                    _ => AlOp::And(imm),
                });
            }
            0x02 | 0x2a | 0x32 | 0x0a | 0x22 => {
                let modrm = *code
                    .get(pc + 1)
                    .ok_or_else(|| malformed("generated bytecode is truncated"))?;
                pc += 2;
                if modrm != 0xc1 {
                    return Err(malformed(
                        "generated AL/CL operation has unexpected operands",
                    ));
                }
                ops.push(match opcode {
                    0x02 => AlOp::AddCl,
                    0x2a => AlOp::SubCl,
                    0x32 => AlOp::XorCl,
                    0x0a => AlOp::OrCl,
                    _ => AlOp::AndCl,
                });
            }
            0xc0 => {
                let modrm = *code
                    .get(pc + 1)
                    .ok_or_else(|| malformed("generated bytecode is truncated"))?;
                let imm = *code
                    .get(pc + 2)
                    .ok_or_else(|| malformed("generated bytecode is truncated"))?;
                pc += 3;
                ops.push(match modrm {
                    0xc0 => AlOp::Rol(imm),
                    0xc8 => AlOp::Ror(imm),
                    0xe0 | 0xf0 => AlOp::Shl(imm),
                    0xe8 => AlOp::Shr(imm),
                    0xf8 => AlOp::Sar(imm),
                    _ => return Err(malformed("unsupported generated AL rotate")),
                });
            }
            _ => return Err(malformed("unsupported generated bytecode opcode")),
        }
    }
    Err(malformed("generated bytecode step limit exceeded"))
}

fn apply_op(op: AlOp, al: u8, cl: u8) -> u8 {
    match op {
        AlOp::Inc => al.wrapping_add(1),
        AlOp::Dec => al.wrapping_sub(1),
        AlOp::Add(imm) => al.wrapping_add(imm),
        AlOp::Sub(imm) => al.wrapping_sub(imm),
        AlOp::Xor(imm) => al ^ imm,
        AlOp::Or(imm) => al | imm,
        AlOp::And(imm) => al & imm,
        AlOp::AddCl => al.wrapping_add(cl),
        AlOp::SubCl => al.wrapping_sub(cl),
        AlOp::XorCl => al ^ cl,
        AlOp::OrCl => al | cl,
        AlOp::AndCl => al & cl,
        AlOp::Rol(imm) => al.rotate_left(u32::from(imm & 7)),
        AlOp::Ror(imm) => al.rotate_right(u32::from(imm & 7)),
        AlOp::Shl(imm) => {
            if imm >= 8 {
                0
            } else {
                al << imm
            }
        }
        AlOp::Shr(imm) => {
            if imm >= 8 {
                0
            } else {
                al >> imm
            }
        }
        AlOp::Sar(imm) => {
            if imm >= 8 {
                if al & 0x80 != 0 { 0xff } else { 0 }
            } else {
                ((al as i8) >> imm) as u8
            }
        }
    }
}

fn apply_transform(ops: &[AlOp], data: &mut [u8], seed_ecx: u32) {
    let mut ecx = seed_ecx;
    for byte in data {
        let cl = ecx as u8;
        let mut al = *byte;
        for &op in ops {
            al = apply_op(op, al, cl);
        }
        *byte = al;
        ecx = ecx.wrapping_sub(1);
    }
}

fn lfsr_decrypt(data: &mut [u8]) {
    let mut key: u16 = 1;
    for byte in data {
        let mut al = *byte;
        for bit in 0..8 {
            al ^= ((key & 1) as u8) << bit;
            key <<= 1;
            if key & 0x8000 != 0 {
                key ^= 0x8003;
            }
        }
        *byte = al;
    }
}

struct ImportEntry {
    dll_rva: u32,
    iat_rva: u32,
    lookup_rva: u32,
}

fn decrypt_c_string(data: &mut [u8], offset: usize, limit: usize) -> Result<(), UnpackError> {
    let end = offset
        .checked_add(MAX_STRING_LEN)
        .ok_or_else(|| malformed("import string offset overflows"))?
        .min(limit)
        .min(data.len());
    let mut index = offset;
    while index < end {
        let byte = data
            .get_mut(index)
            .ok_or_else(|| malformed("import string is truncated"))?;
        if *byte == 0 {
            return Ok(());
        }
        *byte = byte.rotate_left(4);
        index += 1;
    }
    Err(malformed("import string is not terminated"))
}

/// Statically unpack a legacy shell image into a runnable PE file.
pub(crate) fn recover(input: &[u8]) -> Result<Vec<u8>, UnpackError> {
    let layout =
        header_layout(input).ok_or_else(|| malformed("header is not a legacy shell image"))?;
    let headers = layout.headers;
    let section = layout.section;
    let raw_end = section.raw_end();
    if raw_end > input.len() as u64 {
        return Err(malformed("section raw data extends past input"));
    }
    let raw_end_usize = raw_end as usize;
    let entry = usize::try_from(headers.entry_rva)
        .map_err(|_| malformed("entry RVA does not fit in memory"))?;
    let stub_prefix = input
        .get(
            entry
                ..entry
                    .checked_add(ENTRY_STUB_PREFIX.len())
                    .ok_or_else(|| malformed("entry stub offset overflows"))?,
        )
        .ok_or_else(|| malformed("entry stub is truncated"))?;
    if stub_prefix != ENTRY_STUB_PREFIX {
        return Err(malformed("entry stub does not match the legacy loader"));
    }

    let loopbody_lodsb = entry
        .checked_add(LOOPBODY_LODSB_OFFSET as usize)
        .ok_or_else(|| malformed("loopbody offset overflows"))?;
    if input.get(loopbody_lodsb) != Some(&0xac) {
        return Err(malformed("legacy loopbody loader is missing"));
    }
    let loopbody_offset = entry
        .checked_add(LOOPBODY_OFFSET as usize)
        .ok_or_else(|| malformed("loopbody offset overflows"))?;
    let loopbody_end = loopbody_offset
        .checked_add(LOOPBODY_LEN)
        .ok_or_else(|| malformed("loopbody range overflows"))?;
    let mut loopbody = input
        .get(loopbody_offset..loopbody_end)
        .ok_or_else(|| malformed("legacy loopbody is truncated"))?
        .to_vec();
    lfsr_decrypt(&mut loopbody);
    let mut loop_code = Vec::with_capacity(1 + LOOPBODY_LEN + 0x20);
    loop_code.push(0xac);
    loop_code.extend_from_slice(&loopbody);
    let loop_tail_end = loopbody_end.saturating_add(0x20).min(raw_end_usize);
    if loop_tail_end <= loopbody_end {
        return Err(malformed("legacy loopbody tail is truncated"));
    }
    loop_code.extend_from_slice(
        input
            .get(loopbody_end..loop_tail_end)
            .ok_or_else(|| malformed("legacy loopbody tail is truncated"))?,
    );
    let stage_ops = parse_ops(&loop_code, 0)?;

    let stage2_start = entry
        .checked_add(STAGE2_OFFSET as usize)
        .ok_or_else(|| malformed("stage2 offset overflows"))?;
    let stage2_end = stage2_start
        .checked_add(STAGE2_LEN)
        .ok_or_else(|| malformed("stage2 range overflows"))?;
    if stage2_end > raw_end_usize {
        return Err(malformed("stage2 extends past the section"));
    }
    let mut stage2 = input
        .get(stage2_start..stage2_end)
        .ok_or_else(|| malformed("legacy stage2 is truncated"))?
        .to_vec();
    apply_transform(&stage_ops, &mut stage2, STAGE2_LEN as u32);

    let blockfunc_end = BLOCKFUNC_IN_STAGE2
        .checked_add(BLOCKFUNC_LEN)
        .ok_or_else(|| malformed("block decryptor range overflows"))?;
    lfsr_decrypt(
        stage2
            .get_mut(BLOCKFUNC_IN_STAGE2..blockfunc_end)
            .ok_or_else(|| malformed("block decryptor is truncated"))?,
    );
    let block_ops = parse_ops(&stage2, BLOCKFUNC_LODSB_IN_STAGE2)?;

    let image_base = read_u32_checked(&stage2, CONFIG_IN_STAGE2)?;
    let oep = read_u32_checked(&stage2, CONFIG_IN_STAGE2 + 4)?;
    let table_rva = read_u32_checked(&stage2, BLOCK_TABLE_IN_STAGE2)?;
    let table_len = read_u32_checked(&stage2, BLOCK_TABLE_IN_STAGE2 + 4)?;
    if image_base == 0 {
        return Err(malformed("legacy config image base is zero"));
    }
    let section_virtual_end = u64::from(section.virtual_address) + u64::from(section.virtual_size);
    if u64::from(oep) < u64::from(section.virtual_address) || u64::from(oep) >= section_virtual_end
    {
        return Err(malformed("legacy entry point is outside the image section"));
    }
    if table_len < 8 {
        return Err(malformed("legacy block table is too small"));
    }
    let table_start = table_rva as usize;
    let table_size = table_len as usize;
    let table_end = table_start
        .checked_add(table_size)
        .ok_or_else(|| malformed("legacy block table range overflows"))?;
    if u64::from(table_rva) < u64::from(section.virtual_address) || table_end > raw_end_usize {
        return Err(malformed("legacy block table is outside the section"));
    }

    let mut image = input.to_vec();
    apply_transform(
        &block_ops,
        image
            .get_mut(table_start..table_end)
            .ok_or_else(|| malformed("legacy block table is truncated"))?,
        table_len,
    );

    let mut blocks = Vec::new();
    let mut cursor = table_start;
    let max_entries = (table_size / 8).min(MAX_BLOCKS);
    let mut terminated = false;
    for _ in 0..max_entries {
        let rva = read_u32_checked(&image, cursor)?;
        let len = read_u32_checked(&image, cursor + 4)?;
        cursor += 8;
        if len == 0 {
            terminated = true;
            break;
        }
        let end = u64::from(rva)
            .checked_add(u64::from(len))
            .ok_or_else(|| malformed("legacy block range overflows"))?;
        if end > raw_end || len == 0 {
            return Err(malformed("legacy block is outside the image"));
        }
        blocks.push((rva as usize, len as usize));
    }
    if !terminated || blocks.is_empty() {
        return Err(malformed("legacy block table is malformed"));
    }
    for (rva, len) in blocks {
        apply_transform(
            &block_ops,
            image
                .get_mut(
                    rva..rva
                        .checked_add(len)
                        .ok_or_else(|| malformed("legacy block range overflows"))?,
                )
                .ok_or_else(|| malformed("legacy block is truncated"))?,
            len as u32,
        );
    }

    let mut imports = Vec::new();
    let mut import_cursor = IMPORT_TABLE_IN_STAGE2;
    let mut import_terminated = false;
    for _ in 0..MAX_IMPORTS {
        let dll_rva = read_u32_checked(&stage2, import_cursor)?;
        let iat_rva = read_u32_checked(&stage2, import_cursor + 4)?;
        let lookup_rva = read_u32_checked(&stage2, import_cursor + 8)?;
        import_cursor += 12;
        if iat_rva == 0 {
            import_terminated = true;
            break;
        }
        for rva in [dll_rva, iat_rva, lookup_rva] {
            if rva != 0 && u64::from(rva) >= raw_end {
                return Err(malformed("legacy import metadata points outside the image"));
            }
        }
        if dll_rva == 0 || iat_rva == 0 {
            return Err(malformed("legacy import metadata is incomplete"));
        }
        imports.push(ImportEntry {
            dll_rva,
            iat_rva,
            lookup_rva,
        });
    }
    if !import_terminated || imports.is_empty() {
        return Err(malformed("legacy import metadata is malformed"));
    }

    for entry in &imports {
        decrypt_c_string(&mut image, entry.dll_rva as usize, raw_end_usize)?;
        let thunk_rva = if entry.lookup_rva != 0 {
            entry.lookup_rva
        } else {
            entry.iat_rva
        };
        let mut thunk_offset = thunk_rva as usize;
        let mut thunk_terminated = false;
        for _ in 0..MAX_THUNKS {
            let value = read_u32_checked(&image, thunk_offset)?;
            thunk_offset += 4;
            if value == 0 {
                thunk_terminated = true;
                break;
            }
            if value & 0x8000_0000 == 0 {
                if u64::from(value) + 2 >= raw_end {
                    return Err(malformed("legacy import thunk points outside the image"));
                }
                decrypt_c_string(&mut image, value as usize + 2, raw_end_usize)?;
            }
        }
        if !thunk_terminated {
            return Err(malformed("legacy import thunk table is not terminated"));
        }
    }

    let descriptor_size = (imports.len() + 1)
        .checked_mul(20)
        .ok_or_else(|| malformed("legacy import descriptor table overflows"))?;
    let descriptor_end = table_start
        .checked_add(descriptor_size)
        .ok_or_else(|| malformed("legacy import descriptor table overflows"))?;
    if descriptor_end > raw_end_usize || descriptor_end > image.len() {
        return Err(malformed("legacy import descriptor table does not fit"));
    }
    image
        .get_mut(table_start..raw_end_usize)
        .ok_or_else(|| malformed("legacy loader tail is truncated"))?
        .fill(0);
    for (index, entry) in imports.iter().enumerate() {
        let offset = table_start + index * 20;
        let source = if entry.lookup_rva != 0 {
            entry.lookup_rva
        } else {
            entry.iat_rva
        };
        write_u32_checked(&mut image, offset, source)?;
        write_u32_checked(&mut image, offset + 4, 0)?;
        write_u32_checked(&mut image, offset + 8, 0)?;
        write_u32_checked(&mut image, offset + 12, entry.dll_rva)?;
        write_u32_checked(&mut image, offset + 16, entry.iat_rva)?;
    }

    let optional = headers
        .pe_offset
        .checked_add(24)
        .ok_or_else(|| malformed("optional header offset overflows"))?;
    write_u32_checked(&mut image, optional + 16, oep)?;
    let directory_base = optional
        .checked_add(if headers.is_pe32_plus { 112 } else { 96 })
        .ok_or_else(|| malformed("data directory offset overflows"))?;
    write_u32_checked(&mut image, directory_base + 8, table_rva)?;
    write_u32_checked(&mut image, directory_base + 12, descriptor_size as u32)?;
    Ok(image)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put16(data: &mut [u8], offset: usize, value: u16) {
        data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put32(data: &mut [u8], offset: usize, value: u32) {
        data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// Generated program: `lodsb; add al,1; ...; stosb; loop back`.
    fn nop_body_with_imm(opcode: u8, imm: u8) -> Vec<u8> {
        let mut body = vec![0x90; LOOPBODY_LEN];
        body[0] = opcode;
        body[1] = imm;
        body
    }

    fn encode_generated(body: &[u8]) -> Vec<u8> {
        let mut encoded = body.to_vec();
        lfsr_decrypt(&mut encoded);
        encoded
    }

    fn nibble_swap_bytes(bytes: &[u8]) -> Vec<u8> {
        bytes.iter().map(|b| b.rotate_left(4)).collect()
    }

    fn build_fixture() -> Vec<u8> {
        let file_len = 0x6000usize;
        let raw_size = (file_len as u32) - SECTION_RAW_OFFSET;
        let raw_end = SECTION_RAW_OFFSET + raw_size;
        let entry = raw_end - 0x1d60;
        let mut image = vec![0u8; file_len];

        image[..2].copy_from_slice(b"MZ");
        let pe_off = 0x100usize;
        put32(&mut image, 0x3c, pe_off as u32);
        image[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        put16(&mut image, pe_off + 4, 0x014c);
        put16(&mut image, pe_off + 6, 1);
        put16(&mut image, pe_off + 20, 0xe0);
        put16(&mut image, pe_off + 22, 0x010f);
        let opt = pe_off + 24;
        put16(&mut image, opt, PE32_OPTIONAL_MAGIC);
        put32(&mut image, opt + 16, entry);
        put32(&mut image, opt + 28, 0x400000);
        put32(&mut image, opt + 32, SECTION_ALIGNMENT);
        put32(&mut image, opt + 36, FILE_ALIGNMENT);
        put32(&mut image, opt + 56, 0x6000);
        put32(&mut image, opt + 60, SIZE_OF_HEADERS);
        put32(&mut image, opt + 92, 16);
        // Protected import directory placeholder inside the section.
        put32(&mut image, opt + 96 + 8, 0x5000);
        put32(&mut image, opt + 96 + 12, 0x28);
        let section = pe_off + 24 + 0xe0;
        image[section..section + 8].copy_from_slice(SECTION_NAME);
        put32(&mut image, section + 8, raw_size);
        put32(&mut image, section + 12, SECTION_VA);
        put32(&mut image, section + 16, raw_size);
        put32(&mut image, section + 20, SECTION_RAW_OFFSET);
        put32(&mut image, section + 36, SECTION_CHARACTERISTICS);

        image[entry as usize..entry as usize + ENTRY_STUB_PREFIX.len()]
            .copy_from_slice(ENTRY_STUB_PREFIX);
        let loop_lodsb = entry as usize + LOOPBODY_LODSB_OFFSET as usize;
        image[loop_lodsb] = 0xac;
        let loop_body = encode_generated(&nop_body_with_imm(0x04, 1));
        let loop_offset = entry as usize + LOOPBODY_OFFSET as usize;
        image[loop_offset..loop_offset + LOOPBODY_LEN].copy_from_slice(&loop_body);
        let loop_tail = loop_offset + LOOPBODY_LEN;
        image[loop_tail] = 0xaa;
        image[loop_tail + 1] = 0xe2;
        image[loop_tail + 2] = 0xcc;

        let stage2_off = entry as usize + STAGE2_OFFSET as usize;
        let mut stage2 = vec![0u8; STAGE2_LEN];
        let block_body = encode_generated(&nop_body_with_imm(0x04, 2));
        stage2[BLOCKFUNC_LODSB_IN_STAGE2] = 0xac;
        stage2[BLOCKFUNC_IN_STAGE2..BLOCKFUNC_IN_STAGE2 + BLOCKFUNC_LEN]
            .copy_from_slice(&block_body);
        let block_tail = BLOCKFUNC_IN_STAGE2 + BLOCKFUNC_LEN;
        stage2[block_tail] = 0xaa;
        stage2[block_tail + 1] = 0xe2;
        stage2[block_tail + 2] = 0xcc;

        let table_rva = 0x3800u32;
        let table_len = 0x30u32;
        let oep = 0x1400u32;
        put32(&mut stage2, CONFIG_IN_STAGE2, 0x400000);
        put32(&mut stage2, CONFIG_IN_STAGE2 + 4, oep);
        put32(&mut stage2, CONFIG_IN_STAGE2 + 8, 0x1d);
        put32(&mut stage2, BLOCK_TABLE_IN_STAGE2, table_rva);
        put32(&mut stage2, BLOCK_TABLE_IN_STAGE2 + 4, table_len);
        put32(&mut stage2, IMPORT_TABLE_IN_STAGE2, 0x1010);
        put32(&mut stage2, IMPORT_TABLE_IN_STAGE2 + 4, 0x1080);
        put32(&mut stage2, IMPORT_TABLE_IN_STAGE2 + 8, 0x1040);
        // terminator entry is all zero
        // Invert `add al,1` for the encrypted stage2 image.
        for byte in stage2.iter_mut() {
            *byte = byte.wrapping_sub(1);
        }
        image[stage2_off..stage2_off + STAGE2_LEN].copy_from_slice(&stage2);

        // Block plaintext: hint/name strings are nibble-swapped until imports
        // are rebuilt; blocks contain the encrypted strings, not plaintext.
        let mut block1 = vec![0u8; 0x200];
        let dll_name = nibble_swap_bytes(b"demo.dll\0");
        let func_name = nibble_swap_bytes(b"DemoEntry\0");
        block1[0x10..0x10 + dll_name.len()].copy_from_slice(&dll_name);
        put32(&mut block1, 0x40, 0x10a0);
        put32(&mut block1, 0x80, 0x10a0);
        put16(&mut block1, 0xa0, 0);
        block1[0xa2..0xa2 + func_name.len()].copy_from_slice(&func_name);
        let mut block2 = vec![0x90u8; 0x10];
        block2[..4].copy_from_slice(&[0x55, 0x8b, 0xec, 0xc3]);
        // Invert `add al,2` for the encrypted block and block-table image.
        for byte in block1.iter_mut() {
            *byte = byte.wrapping_sub(2);
        }
        for byte in block2.iter_mut() {
            *byte = byte.wrapping_sub(2);
        }
        image[0x1000..0x1200].copy_from_slice(&block1);
        image[0x1400..0x1410].copy_from_slice(&block2);

        let mut table = vec![0u8; table_len as usize];
        put32(&mut table, 0, 0x1000);
        put32(&mut table, 4, 0x200);
        put32(&mut table, 8, 0x1400);
        put32(&mut table, 12, 0x10);
        for byte in table.iter_mut() {
            *byte = byte.wrapping_sub(2);
        }
        image[table_rva as usize..table_rva as usize + table_len as usize].copy_from_slice(&table);
        image
    }

    #[test]
    fn generated_program_parses_skips_and_rejects_unknown_ops() {
        let mut code = vec![
            0xac, 0x04, 0x05, 0xeb, 0x03, 0xde, 0xad, 0xbe, 0xfe, 0xc8, 0x2a, 0xc1, 0xaa,
        ];
        code.extend_from_slice(&[0xe2, 0xf1]);
        let ops = parse_ops(&code, 0).expect("valid program");
        assert_eq!(ops, [AlOp::Add(5), AlOp::Dec, AlOp::SubCl]);
        let mut bad = code.clone();
        bad[1] = 0x06;
        assert!(parse_ops(&bad, 0).is_err());
        let mut wrong_loop = code.clone();
        wrong_loop[code.len() - 1] = 0x00;
        assert!(parse_ops(&wrong_loop, 0).is_err());
    }

    #[test]
    fn transform_uses_countdown_cl_and_wraps() {
        let ops = [AlOp::AddCl, AlOp::Rol(1)];
        let mut data = [0u8, 0xff, 0x40];
        apply_transform(&ops, &mut data, 2);
        assert_eq!(
            data,
            [
                2u8.rotate_left(1),
                0u8.rotate_left(1),
                0x40u8.rotate_left(1)
            ]
        );
    }

    #[test]
    fn legacy_header_is_detected_from_an_eight_kib_prefix() {
        let fixture = build_fixture();
        assert_eq!(detect(&fixture), Some(Kind::NativeExe));
        assert_eq!(detect(&fixture[..8192]), Some(Kind::NativeExe));
        assert_eq!(
            crate::windows::detect(&fixture[..8192]).map(|d| (d.kind, d.legacy_shell)),
            Some((Kind::NativeExe, true))
        );
        let non_legacy = {
            let mut copy = fixture.clone();
            copy[0x1f8..0x200].copy_from_slice(b"text\0\0\0\0");
            copy
        };
        assert_eq!(detect(&non_legacy), None);
    }

    #[test]
    fn recovery_decodes_blocks_imports_and_entry_point() {
        let mut fixture = build_fixture();
        let recovered = recover(&fixture).expect("synthetic legacy fixture recovers");
        let headers = senbei_pe::parse(&recovered).expect("header");
        assert_eq!(headers.entry_rva, 0x1400);
        assert_eq!(&recovered[0x1010..0x1019], b"demo.dll\0");
        assert_eq!(&recovered[0x10a2..0x10ac], b"DemoEntry\0");
        let (import_rva, import_size) =
            senbei_pe::data_directory(&recovered, headers, 1).expect("import dir");
        assert_eq!(import_rva, 0x3800);
        assert_eq!(import_size, 40);
        assert_eq!(recovered[0x1400..0x1404], [0x55, 0x8b, 0xec, 0xc3]);
        assert_eq!(read_u32(&recovered, 0x3800), Some(0x1040));
        assert_eq!(read_u32(&recovered, 0x380c), Some(0x1010));
        assert_eq!(read_u32(&recovered, 0x3810), Some(0x1080));
        let report = crate::windows::check_integrity(&recovered);
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.severity == crate::windows::IntegritySeverity::Fatal),
            "{:?}",
            report.findings
        );

        let entry = 0x6000usize - 0x1d60;
        fixture[entry + LOOPBODY_OFFSET as usize] ^= 0xff;
        assert!(recover(&fixture).is_err());

        let mut truncated = build_fixture();
        truncated.truncate(0x5000);
        assert!(recover(&truncated).is_err());
    }

    #[test]
    fn public_profile_routes_legacy_shell_through_exe_layout() {
        let fixture = build_fixture();
        let inspected = crate::windows::inspect_profile(&fixture);
        assert_eq!(inspected.recognition, crate::RecognitionStatus::Recognized);
        assert!(
            inspected
                .evidence
                .contains(&crate::ProtectionEvidence::LegacyShellHeader)
        );
        assert_eq!(inspected.candidates.len(), 1);
        assert_eq!(inspected.candidates[0].layout, crate::LayoutKind::ExeStyle);
        assert_eq!(
            inspected.candidates[0].outcome,
            crate::AttemptOutcome::NotAttempted
        );

        let (profile, result) = crate::windows::unpack_auto_profiled(&fixture);
        let (kind, recovered) = result.expect("synthetic legacy fixture recovers");
        assert_eq!(kind, Kind::NativeExe);
        assert_eq!(profile.recognition, crate::RecognitionStatus::Recognized);
        assert!(
            profile
                .evidence
                .contains(&crate::ProtectionEvidence::LegacyShellHeader)
        );
        assert_eq!(profile.selected, Some(crate::LayoutKind::ExeStyle));
        assert_eq!(profile.recovery, crate::RecoveryStatus::Succeeded);
        assert_ne!(profile.static_validation, crate::ValidationStatus::Failed);
        assert_eq!(recovered.len(), fixture.len());
    }
}
