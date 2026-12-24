//! FLAC: after the four bytes that name the format comes a block that
//! describes the stream, with its sample rate and how many samples it has.

use super::{Input, millis};

/// The name of the format, the header of the first block, and as much of
/// that block as ends with the number of samples.
const START: usize = 4 + 4 + 18;

#[derive(Default)]
pub(super) struct Flac {
    /// Samples a second, and samples in all, once read.
    stream: Option<(u64, u64)>,
    done: bool,
}

impl Flac {
    pub(super) fn feed(&mut self, input: &mut Input, data: &mut &[u8]) {
        if self.done || !input.take(START, data) {
            return;
        }
        self.done = true;
        let piece = &input.piece;
        // The stream's description must be the first block, and whole.
        let size = usize::from(piece[5]) << 16 | usize::from(piece[6]) << 8 | usize::from(piece[7]);
        if piece[4] & 0x7f == 0 && size >= 34 {
            let info = &piece[8..];
            // Twenty bits of rate, then three of channels and five of
            // sample size, then thirty-six of sample count.
            let rate =
                u64::from(info[10]) << 12 | u64::from(info[11]) << 4 | u64::from(info[12]) >> 4;
            let samples = info[14..18]
                .iter()
                .fold(u64::from(info[13] & 0x0f), |n, b| n << 8 | u64::from(*b));
            self.stream = Some((rate, samples));
        }
        input.next(0);
    }

    pub(super) fn millis(&self) -> Option<u64> {
        // A count of zero means the writer did not know it.
        let (rate, samples @ 1..) = self.stream? else {
            return None;
        };
        millis(samples, rate)
    }
}
