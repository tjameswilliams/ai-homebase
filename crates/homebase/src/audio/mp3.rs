//! MP3: the file is a run of frames, each a fixed number of samples long
//! and each starting with four bytes that give its size. Nothing says how
//! many frames there are, so they are counted: read a frame's four bytes,
//! pass over the rest of it, and so on to the end.
//!
//! A file may hold other things: a tag at either end, or damage. A frame is
//! therefore only believed where another like it follows, and when what
//! follows a frame is not one, the next such pair is looked for. And a
//! file is only measured when its frames make up most of it, since any
//! large file holds a few runs of bytes that look like a pair of frames.

use super::{Input, millis};

/// How far past the start, or past a tag there, the first frame is looked
/// for before the file is taken not to be MP3 after all.
const START_LIMIT: u64 = 64 * 1024;

/// What the four bytes at the start of a frame say.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) struct Header {
    /// What every frame of one file has in common.
    kind: (u8, u8, u32),
    /// The frame's length in bytes, with these four.
    size: usize,
    /// How many samples the frame holds.
    samples: u64,
    /// Where in the frame an encoder's note about the file would be.
    note: usize,
}

impl Header {
    pub(super) fn read(bytes: &[u8]) -> Option<Self> {
        if bytes[0] != 0xff || bytes[1] & 0xe0 != 0xe0 {
            return None;
        }
        // Version 1, 2 or "2.5", and layer 1, 2 or 3.
        let version = match bytes[1] >> 3 & 3 {
            3 => 1,
            2 => 2,
            0 => 25,
            _ => return None,
        };
        let layer = match bytes[1] >> 1 & 3 {
            3 => 1,
            2 => 2,
            1 => 3,
            _ => return None,
        };
        const KBPS: [[u32; 14]; 5] = [
            [
                32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448,
            ],
            [
                32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384,
            ],
            [
                32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
            ],
            [
                32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256,
            ],
            [8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
        ];
        let table = match (version, layer) {
            (1, layer) => usize::from(layer) - 1,
            (_, 1) => 3,
            _ => 4,
        };
        // A frame that leaves its bit rate open cannot be passed over.
        let bit_rate = match usize::from(bytes[2] >> 4) {
            0 | 15 => return None,
            index => KBPS[table][index - 1] * 1000,
        };
        let rate = match (version, bytes[2] >> 2 & 3) {
            (_, 3) => return None,
            (1, index) => [44_100, 48_000, 32_000][usize::from(index)],
            (2, index) => [22_050, 24_000, 16_000][usize::from(index)],
            (_, index) => [11_025, 12_000, 8_000][usize::from(index)],
        };
        let padding = u32::from(bytes[2] >> 1 & 1);
        let (size, samples) = match (layer, version) {
            (1, _) => ((12 * bit_rate / rate + padding) * 4, 384),
            (2, _) | (3, 1) => (144 * bit_rate / rate + padding, 1152),
            _ => (72 * bit_rate / rate + padding, 576),
        };
        let mono = bytes[3] >> 6 == 3;
        let note = 4 + match (version, mono) {
            (1, false) => 32,
            (1, true) | (_, false) => 17,
            _ => 9,
        };
        (size > 4).then_some(Self {
            kind: (version, layer, rate),
            size: size as usize,
            samples,
            note,
        })
    }

    /// True when the frame starting with `frame` holds an encoder's note
    /// about the file in place of sound.
    fn is_note(&self, frame: &[u8]) -> bool {
        let named = |at: usize, names: &[&[u8]]| {
            frame
                .get(at..at + 4)
                .is_some_and(|name| names.contains(&name))
        };
        named(self.note, &[b"Xing", b"Info"]) || named(36, &[b"VBRI"])
    }
}

#[derive(Default)]
enum State {
    /// Looking for a frame that another like it follows.
    #[default]
    Search,
    /// At the start of a frame.
    Frame,
    /// Not an MP3 file after all.
    Lost,
}

#[derive(Default)]
pub(super) struct Mp3 {
    state: State,
    /// What is being searched.
    window: Vec<u8>,
    /// How much was searched before the first frame.
    searched: u64,
    /// What every frame must have in common with the first.
    kind: Option<(u8, u8, u32)>,
    samples: u64,
    /// The next frame is an encoder's note, and holds no sound.
    note_next: bool,
    /// How many bytes were shown, and how many of them were in frames.
    seen: u64,
    framed: u64,
}

impl Mp3 {
    /// Where in the window a frame starts that another like it follows.
    /// Without one, the window is cut down to what could still become one.
    fn find(&mut self) -> Option<usize> {
        let window = &self.window;
        let mut at = 0;
        let found = loop {
            let Some(mark) = window[at..].iter().position(|b| *b == 0xff) else {
                at = window.len();
                break None;
            };
            at += mark;
            let Some(bytes) = window.get(at..at + 4) else {
                break None;
            };
            let Some(header) =
                Header::read(bytes).filter(|h| self.kind.is_none_or(|kind| h.kind == kind))
            else {
                at += 1;
                continue;
            };
            let Some(after) = window.get(at + header.size..at + header.size + 4) else {
                break None;
            };
            if Header::read(after).is_some_and(|next| next.kind == header.kind) {
                break Some(header);
            }
            at += 1;
        };
        match found {
            Some(header) => {
                if self.kind.is_none() {
                    self.note_next = header.is_note(&window[at..]);
                }
                self.kind = Some(header.kind);
                Some(at)
            }
            None => {
                if self.kind.is_none() {
                    self.searched += at as u64;
                    if self.searched > START_LIMIT {
                        self.state = State::Lost;
                    }
                }
                self.window.drain(..at);
                None
            }
        }
    }

    /// Count frames for as long as one follows another.
    fn walk(&mut self, input: &mut Input, data: &mut &[u8]) {
        while input.take(4, data) {
            match Header::read(&input.piece).filter(|header| Some(header.kind) == self.kind) {
                Some(header) => {
                    if !std::mem::take(&mut self.note_next) {
                        self.samples += header.samples;
                    }
                    self.framed += header.size as u64;
                    input.next(header.size as u64 - 4);
                }
                None => {
                    self.window = std::mem::take(&mut input.piece);
                    self.state = State::Search;
                    return;
                }
            }
        }
    }

    pub(super) fn feed(&mut self, input: &mut Input, data: &mut &[u8]) {
        self.seen += data.len() as u64;
        if let State::Frame = self.state {
            self.walk(input, data);
        }
        // Whatever is left is searched, and walked again from each frame
        // found in it.
        while let State::Search = self.state {
            self.window.extend_from_slice(data);
            *data = &[];
            let Some(at) = self.find() else {
                return;
            };
            let found = self.window.split_off(at);
            self.window.clear();
            self.state = State::Frame;
            let mut rest = &found[..];
            self.walk(input, &mut rest);
            if let State::Search = self.state {
                self.window.extend_from_slice(rest);
            }
        }
    }

    pub(super) fn millis(&self) -> Option<u64> {
        if matches!(self.state, State::Lost) || self.framed < self.seen / 2 {
            return None;
        }
        millis(self.samples, u64::from(self.kind?.2))
    }
}
