//! Ogg, holding Vorbis or Opus: the file is a run of pages, and each page
//! gives the position reached by its end, counted in samples. The first
//! page says which codec it is and how to read that count; the last page
//! that gives one gives the length.
//!
//! Only a file with one stream in it is measured. Several streams side by
//! side, or one after another, each count from their own start, and adding
//! them up is more than a page header tells.

use super::{Input, le32, millis};

/// The position a page gives when no sound ends on it.
const NO_POSITION: u64 = u64::MAX;
/// Opus always counts at this rate, whatever the recording's was.
const OPUS_RATE: u64 = 48_000;

#[derive(Clone, Copy)]
enum Codec {
    /// Positions count samples at this rate.
    Vorbis { rate: u64 },
    /// Positions count from this many samples before the sound starts.
    Opus { pre_skip: u64 },
}

#[derive(Default)]
enum State {
    /// The 27 bytes that start a page.
    #[default]
    Page,
    /// The sizes of a page's segments, one byte each.
    Segments {
        count: usize,
        position: u64,
        serial: u32,
        first: bool,
    },
    /// The start of the first page's contents, which names the codec.
    Codec { size: u64, serial: u32 },
    /// Not a file whose length can be read.
    Lost,
}

#[derive(Default)]
pub(super) struct Ogg {
    state: State,
    /// The stream being measured: its number and its codec.
    stream: Option<(u32, Codec)>,
    /// The last position a page of that stream gave.
    position: Option<u64>,
}

impl Ogg {
    pub(super) fn feed(&mut self, input: &mut Input, data: &mut &[u8]) {
        loop {
            match self.state {
                State::Lost => return,
                State::Page => {
                    if !input.take(27, data) {
                        return;
                    }
                    let page = &input.piece;
                    self.state = if &page[..4] == b"OggS" && page[4] == 0 {
                        State::Segments {
                            count: usize::from(page[26]),
                            position: u64::from(le32(&page[6..]))
                                | u64::from(le32(&page[10..])) << 32,
                            serial: le32(&page[14..]),
                            first: page[5] & 0x02 != 0,
                        }
                    } else {
                        State::Lost
                    };
                    input.next(0);
                }
                State::Segments {
                    count,
                    position,
                    serial,
                    first,
                } => {
                    if !input.take(count, data) {
                        return;
                    }
                    let size: u64 = input.piece.iter().map(|b| u64::from(*b)).sum();
                    input.next(0);
                    if first {
                        // A second stream: see the top of this file.
                        self.state = match self.stream {
                            None => State::Codec { size, serial },
                            Some(_) => State::Lost,
                        };
                        continue;
                    }
                    if self.stream.is_some_and(|(ours, _)| ours == serial)
                        && position != NO_POSITION
                    {
                        self.position = Some(position);
                    }
                    input.next(size);
                    self.state = State::Page;
                }
                State::Codec { size, serial } => {
                    if size < 16 {
                        self.state = State::Lost;
                        continue;
                    }
                    if !input.take(16, data) {
                        return;
                    }
                    let start = &input.piece;
                    let codec = if &start[..7] == b"\x01vorbis" {
                        Some(Codec::Vorbis {
                            rate: u64::from(le32(&start[12..])),
                        })
                    } else if &start[..8] == b"OpusHead" {
                        let pre_skip = u64::from(start[10]) | u64::from(start[11]) << 8;
                        Some(Codec::Opus { pre_skip })
                    } else {
                        None
                    };
                    input.next(size - 16);
                    self.state = match codec {
                        Some(codec) => {
                            self.stream = Some((serial, codec));
                            State::Page
                        }
                        None => State::Lost,
                    };
                }
            }
        }
    }

    pub(super) fn millis(&self) -> Option<u64> {
        if matches!(self.state, State::Lost) {
            return None;
        }
        let position = self.position?;
        match self.stream?.1 {
            Codec::Vorbis { rate } => millis(position, rate),
            Codec::Opus { pre_skip } => millis(position.saturating_sub(pre_skip), OPUS_RATE),
        }
    }
}
