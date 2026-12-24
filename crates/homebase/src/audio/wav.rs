//! WAV: the header describes the audio, and the audio is the `data` chunk.
//!
//! Plain audio, which is nearly every WAV file, has a block of fixed size
//! for each moment sampled, so the length is the size of the audio divided
//! by the blocks in a second. Compressed audio has no such rule, and the
//! bytes per second its header gives are often wrong; its length is the
//! number of samples its `fact` chunk gives, where it has one.

use super::{Input, le32, millis};

/// A size a writer leaves in a WAV header when it does not yet know how
/// much audio will follow.
const UNKNOWN_SIZE: u32 = u32::MAX;
/// The kind of audio a header gives when the real kind is further on.
const EXTENSIBLE: u16 = 0xfffe;
/// How much of the format chunk says what is wanted, in a header of that
/// kind and in any other.
const LONG_FORMAT: usize = 26;
const FORMAT: usize = 16;

fn le16(bytes: &[u8]) -> u16 {
    u16::from_le_bytes([bytes[0], bytes[1]])
}

#[derive(Default)]
enum State {
    /// The twelve bytes that say this is a WAV file.
    #[default]
    Start,
    /// The eight bytes that name a chunk and give its size.
    Chunk,
    /// The start of the format chunk, which is this long.
    Format(u32),
    /// The first four bytes of the fact chunk, which is this long.
    Fact(u32),
    /// The audio itself, to the end of the file.
    Data,
    /// Not a file whose length can be read.
    Unknown,
}

#[derive(Default)]
pub(super) struct Wav {
    state: State,
    /// Samples a second.
    rate: u32,
    /// The size of a block, when the audio is plain: one sample for each
    /// channel.
    block: Option<u16>,
    /// How many samples the file says it holds, when it says.
    samples: Option<u32>,
    /// How much audio the header says there is, in bytes.
    declared: u32,
    /// How much followed the header of the audio.
    seen: u64,
}

impl Wav {
    pub(super) fn feed(&mut self, input: &mut Input, data: &mut &[u8]) {
        loop {
            match self.state {
                State::Unknown => return,
                State::Data => {
                    self.seen += data.len() as u64;
                    *data = &[];
                    return;
                }
                State::Start => {
                    if !input.take(12, data) {
                        return;
                    }
                    input.next(0);
                    self.state = State::Chunk;
                }
                State::Chunk => {
                    if !input.take(8, data) {
                        return;
                    }
                    let size = le32(&input.piece[4..]);
                    let mut skip = 0;
                    match &input.piece[..4] {
                        b"fmt " if size as usize >= FORMAT => self.state = State::Format(size),
                        b"fact" if size >= 4 => self.state = State::Fact(size),
                        b"fmt " => self.state = State::Unknown,
                        b"data" => {
                            self.declared = size;
                            self.state = State::Data;
                        }
                        // Any other chunk is passed over, with the byte that
                        // pads an odd size to an even one.
                        _ => skip = u64::from(size) + u64::from(size & 1),
                    }
                    input.next(skip);
                }
                State::Format(size) => {
                    let long = size as usize >= LONG_FORMAT;
                    let wanted = if long { LONG_FORMAT } else { FORMAT };
                    if !input.take(wanted, data) {
                        return;
                    }
                    let format = &input.piece;
                    let kind = match le16(format) {
                        EXTENSIBLE if long => le16(&format[24..]),
                        kind => kind,
                    };
                    // Whole numbers, fractions, and the two telephone
                    // encodings: all a fixed size to the sample.
                    let plain = matches!(kind, 1 | 3 | 6 | 7);
                    self.rate = le32(&format[4..]);
                    self.block = plain.then(|| le16(&format[12..]));
                    input.next(u64::from(size) - wanted as u64 + u64::from(size & 1));
                    self.state = State::Chunk;
                }
                State::Fact(size) => {
                    if !input.take(4, data) {
                        return;
                    }
                    self.samples = Some(le32(&input.piece));
                    input.next(u64::from(size - 4) + u64::from(size & 1));
                    self.state = State::Chunk;
                }
            }
        }
    }

    pub(super) fn millis(&self) -> Option<u64> {
        let State::Data = self.state else {
            return None;
        };
        // Plain audio is as long as what arrived, whatever size the header
        // gave: a header may be unfilled, promise more than came, or give
        // less than a decoder would go on to read.
        if let Some(block) = self.block {
            return millis(self.seen, u64::from(self.rate) * u64::from(block));
        }
        let declared = match self.declared {
            0 | UNKNOWN_SIZE => None,
            declared => Some(u64::from(declared)),
        };
        let bytes = declared.map_or(self.seen, |declared| self.seen.min(declared));
        let samples = match self.samples? {
            0 | UNKNOWN_SIZE => return None,
            samples => u128::from(samples),
        };
        // Of a file cut short, the same share of the samples as of the
        // audio arrived.
        let arrived = match declared {
            Some(declared) => samples * u128::from(bytes) / u128::from(declared),
            None => samples,
        };
        millis(arrived as u64, u64::from(self.rate))
    }
}
