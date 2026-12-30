//! What the debugger has to know about instructions.

use iced_x86::{Decoder, DecoderOptions, FlowControl, Formatter, Instruction, MasmFormatter};

use crate::Line;

/// The longest instruction there is.
pub const LONGEST: usize = 15;

fn decode(bytes: &[u8], address: u64, bits: u8) -> Decoder<'_> {
    Decoder::with_ip(u32::from(bits), bytes, address, DecoderOptions::NONE)
}

/// Where a step over the instruction at an address ends, if that is not one step: behind a call, or
/// behind an instruction that repeats itself.
pub fn behind(bytes: &[u8], address: u64, bits: u8) -> Option<u64> {
    let instruction = decode(bytes, address, bits).decode();
    let calls = matches!(
        instruction.flow_control(),
        FlowControl::Call | FlowControl::IndirectCall
    );
    let repeats = instruction.is_string_instruction()
        && (instruction.has_rep_prefix() || instruction.has_repne_prefix());
    (!instruction.is_invalid() && (calls || repeats)).then(|| instruction.next_ip())
}

/// The first instructions in some bytes, as text.
pub fn lines(bytes: &[u8], address: u64, bits: u8, most: usize) -> Vec<Line> {
    let mut formatter = MasmFormatter::new();
    formatter
        .options_mut()
        .set_space_after_operand_separator(true);
    formatter.options_mut().set_first_operand_char_index(8);
    let mut decoder = decode(bytes, address, bits);
    let mut instruction = Instruction::default();
    let mut lines = Vec::new();
    while decoder.can_decode() && lines.len() < most {
        decoder.decode_out(&mut instruction);
        if instruction.is_invalid() {
            break;
        }
        let mut text = String::new();
        formatter.format(&instruction, &mut text);
        lines.push(Line {
            address: instruction.ip(),
            text,
        });
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_over_calls_and_repeats_only() {
        // call $+5
        assert_eq!(behind(&[0xe8, 0, 0, 0, 0], 0x1000, 64), Some(0x1005));
        // call qword ptr [rax]
        assert_eq!(behind(&[0xff, 0x10], 0x1000, 64), Some(0x1002));
        // rep movsb
        assert_eq!(behind(&[0xf3, 0xa4], 0x1000, 32), Some(0x1002));
        // movsb, jmp, ret
        for other in [&[0xa4][..], &[0xeb, 0x10], &[0xc3]] {
            assert_eq!(behind(other, 0x1000, 64), None);
        }
    }

    #[test]
    fn writes_instructions() {
        let bytes = [0x48, 0x8b, 0x44, 0x24, 0x28, 0xc3, 0x06];
        let lines = lines(&bytes, 0x1000, 64, 10);
        let shown: Vec<_> = lines.iter().map(|l| (l.address, l.text.as_str())).collect();
        assert_eq!(shown, [(0x1000, "mov     rax, [rsp+28h]"), (0x1005, "ret")]);
    }
}
