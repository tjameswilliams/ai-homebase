//! MP4 (`.m4a`, `.mp4`, `.mov`): the file is a run of boxes, each starting
//! with its size and a four-letter name. The `moov` box describes the
//! recording, and its `mvhd` box gives the length. `moov` often comes after
//! the audio, which is one big `mdat` box and is passed over by its size.

use super::{Input, be32, millis};

#[derive(Default)]
enum State {
    /// The eight bytes that start a box: its size and name.
    #[default]
    Box,
    /// The eight more bytes of a size too big for the first four.
    BigBox([u8; 4]),
    /// The start of the movie header.
    Header,
    /// Read to the header, or to where there can be none.
    Done,
}

#[derive(Default)]
pub(super) struct Mp4 {
    state: State,
    /// Inside the box that describes the recording.
    in_movie: bool,
    /// Units a second, and the length in those units, once read.
    length: Option<(u64, u64)>,
}

impl Mp4 {
    /// Start on a box with this name, whose size counts `header` bytes
    /// already read.
    fn open(&mut self, input: &mut Input, name: [u8; 4], size: u64, header: u64) {
        input.next(0);
        self.state = match &name {
            // The boxes inside this one are read as they come.
            b"moov" if !self.in_movie => {
                self.in_movie = true;
                State::Box
            }
            b"mvhd" if self.in_movie => State::Header,
            // A size of zero means the box runs to the end of the file.
            _ if size < header => State::Done,
            _ => {
                input.next(size - header);
                State::Box
            }
        };
    }

    pub(super) fn feed(&mut self, input: &mut Input, data: &mut &[u8]) {
        loop {
            match self.state {
                State::Done => return,
                State::Box => {
                    if !input.take(8, data) {
                        return;
                    }
                    let size = be32(&input.piece);
                    let name = [
                        input.piece[4],
                        input.piece[5],
                        input.piece[6],
                        input.piece[7],
                    ];
                    if size == 1 {
                        input.next(0);
                        self.state = State::BigBox(name);
                    } else {
                        self.open(input, name, u64::from(size), 8);
                    }
                }
                State::BigBox(name) => {
                    if !input.take(8, data) {
                        return;
                    }
                    let size =
                        u64::from(be32(&input.piece)) << 32 | u64::from(be32(&input.piece[4..]));
                    self.open(input, name, size, 16);
                }
                State::Header => {
                    if !input.take(32, data) {
                        return;
                    }
                    let header = &input.piece;
                    // Two dates come first, in four bytes each or eight.
                    self.length = match header[0] {
                        0 => match be32(&header[16..]) {
                            u32::MAX => None,
                            length => Some((u64::from(be32(&header[12..])), u64::from(length))),
                        },
                        1 => {
                            let length = u64::from(be32(&header[24..])) << 32
                                | u64::from(be32(&header[28..]));
                            (length != u64::MAX).then_some((u64::from(be32(&header[20..])), length))
                        }
                        _ => None,
                    };
                    input.next(0);
                    self.state = State::Done;
                }
            }
        }
    }

    pub(super) fn millis(&self) -> Option<u64> {
        // A length of zero is what a file written in fragments gives.
        let (rate, length @ 1..) = self.length? else {
            return None;
        };
        millis(length, rate)
    }
}
