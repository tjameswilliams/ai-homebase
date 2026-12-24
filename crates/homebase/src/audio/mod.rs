//! How long an uploaded recording is, worked out as it streams past.
//!
//! A transcription is billed by the length of the audio, and not every
//! provider's answer says what that was. Where the upload itself says, the
//! gateway can read it there: a [`Meter`] is shown the file's bytes in
//! order, keeps none of the audio, and gives the length at the end. A file
//! in a format it does not know, or one that does not add up, has no
//! length: nothing here guesses.
//!
//! What is read is what the file says of itself. Whoever made the file
//! could have made it say less than a decoder will find in it, so a length
//! measured here is not proof against a client that means to deceive.
//!
//! The format is told from how the file starts, never from its name:
//!
//! * WAV: the header gives the size of the audio and how much of it makes
//!   a second.
//! * FLAC: the first block gives the sample rate and the number of samples.
//! * Ogg, holding Vorbis or Opus: every page says how many samples have
//!   been played by its end, so the last page gives the length.
//! * MP4 (`.m4a`, `.mp4`, `.mov`): the movie header gives the length,
//!   wherever in the file it comes.
//! * MP3: there is no header for the whole file, so every frame is counted.
//!
//! Each of these is read from fixed-size pieces a few bytes long, with
//! everything between them passed over, so the cost of measuring does not
//! grow with the size of the audio.

mod flac;
mod mp3;
mod mp4;
mod ogg;
mod wav;

/// How much of the start of a file is looked at to tell its format.
const HEAD: usize = 12;

/// The bytes of a file as they arrive, for a reader that wants fixed-size
/// pieces of it and passes over the rest.
#[derive(Default)]
struct Input {
    /// The start of the piece being read.
    piece: Vec<u8>,
    /// Bytes to pass over before the piece starts.
    skip: u64,
}

impl Input {
    /// Pass over what is to be skipped, then fill the piece being read up
    /// to `size` bytes from the front of `data`. True once it is whole.
    fn take(&mut self, size: usize, data: &mut &[u8]) -> bool {
        let passed = self.skip.min(data.len() as u64);
        self.skip -= passed;
        *data = &data[passed as usize..];
        if self.skip > 0 {
            return false;
        }
        let wanted = size.saturating_sub(self.piece.len()).min(data.len());
        self.piece.extend_from_slice(&data[..wanted]);
        *data = &data[wanted..];
        self.piece.len() >= size
    }

    /// Done with the piece: the next one starts `skip` bytes on.
    fn next(&mut self, skip: u64) {
        self.piece.clear();
        self.skip = skip;
    }
}

fn le32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn be32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// The longest recording that is believed, in milliseconds: the same
/// thousand million seconds that bound a length read from an answer.
const LONGEST: u128 = 1_000_000_000_000;

/// `count` of something that comes `rate` times a second, in milliseconds.
/// `None` when that is no length a recording could have.
fn millis(count: u64, rate: u64) -> Option<u64> {
    if rate == 0 {
        return None;
    }
    let length = u128::from(count) * 1000 / u128::from(rate);
    (length <= LONGEST).then_some(length as u64)
}

enum Format {
    /// Not yet told. `tagged` once an ID3 tag has been passed over, as
    /// comes before the audio of an MP3 file and sometimes of others.
    Unsure {
        tagged: bool,
    },
    Wav(wav::Wav),
    Flac(flac::Flac),
    Ogg(ogg::Ogg),
    Mp4(mp4::Mp4),
    Mp3(mp3::Mp3),
    /// Not a file whose length can be read.
    Unknown,
}

/// What a file is from its first bytes, where in them its reader should
/// start, and how far to pass over first.
fn tell(head: &[u8], tagged: bool) -> (Format, usize, u64) {
    // An ID3 tag: ten bytes that give its size, seven bits to the byte.
    if &head[..3] == b"ID3"
        && head[3] != 0xff
        && head[4] != 0xff
        && head[6..10].iter().all(|b| b & 0x80 == 0)
    {
        let size = head[6..10]
            .iter()
            .fold(0usize, |size, b| size << 7 | usize::from(*b));
        let footer = if head[5] & 0x10 != 0 { 10 } else { 0 };
        let whole = 10 + size + footer;
        let after = Format::Unsure { tagged: true };
        return (after, whole.min(HEAD), whole.saturating_sub(HEAD) as u64);
    }
    let format = if matches!(&head[..4], b"RIFF" | b"RF64") && &head[8..12] == b"WAVE" {
        Format::Wav(wav::Wav::default())
    } else if &head[..4] == b"fLaC" {
        Format::Flac(flac::Flac::default())
    } else if &head[..4] == b"OggS" {
        Format::Ogg(ogg::Ogg::default())
    } else if &head[4..8] == b"ftyp" {
        Format::Mp4(mp4::Mp4::default())
    } else if tagged || mp3::Header::read(&head[..4]).is_some() {
        Format::Mp3(mp3::Mp3::default())
    } else {
        Format::Unknown
    };
    (format, 0, 0)
}

/// Reads the length of one audio file from its bytes, in order.
pub(crate) struct Meter {
    input: Input,
    format: Format,
}

impl Meter {
    pub(crate) fn new() -> Self {
        Self {
            input: Input::default(),
            format: Format::Unsure { tagged: false },
        }
    }

    pub(crate) fn feed(&mut self, mut data: &[u8]) {
        while let Format::Unsure { tagged } = self.format {
            if !self.input.take(HEAD, &mut data) {
                return;
            }
            let head = std::mem::take(&mut self.input.piece);
            let (format, from, skip) = tell(&head, tagged);
            self.format = format;
            self.input.skip = skip;
            // The reader starts where the file does, or where a tag ends.
            self.read(&head[from..]);
        }
        self.read(data);
    }

    fn read(&mut self, mut data: &[u8]) {
        let input = &mut self.input;
        match &mut self.format {
            Format::Unsure { .. } => {
                input.take(HEAD, &mut data);
            }
            Format::Wav(wav) => wav.feed(input, &mut data),
            Format::Flac(flac) => flac.feed(input, &mut data),
            Format::Ogg(ogg) => ogg.feed(input, &mut data),
            Format::Mp4(mp4) => mp4.feed(input, &mut data),
            Format::Mp3(mp3) => mp3.feed(input, &mut data),
            Format::Unknown => {}
        }
    }

    /// The length of the audio in milliseconds, once the whole file has
    /// been fed. `None` when the file did not say.
    pub(crate) fn millis(&self) -> Option<u64> {
        match &self.format {
            Format::Unsure { .. } | Format::Unknown => None,
            Format::Wav(wav) => wav.millis(),
            Format::Flac(flac) => flac.millis(),
            Format::Ogg(ogg) => ogg.millis(),
            Format::Mp4(mp4) => mp4.millis(),
            Format::Mp3(mp3) => mp3.millis(),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn measured(file: &[u8], step: usize) -> Option<u64> {
        let mut meter = Meter::new();
        for chunk in file.chunks(step) {
            meter.feed(chunk);
        }
        meter.millis()
    }

    /// The length read from a file, which must not depend on how the file
    /// is cut up.
    fn length(file: &[u8]) -> Option<u64> {
        let whole = measured(file, file.len().max(1));
        for step in [1, 3, 7, 44, 4096] {
            assert_eq!(measured(file, step), whole, "by {step}");
        }
        whole
    }

    /// A WAV file of 16-bit mono at `rate` samples a second, with `before`
    /// between the format and the audio, and `declared` as the audio's size
    /// in the header.
    pub(crate) fn wav(rate: u32, before: &[u8], declared: u32, audio: &[u8]) -> Vec<u8> {
        let mut file = b"RIFF\0\0\0\0WAVEfmt \x10\0\0\0\x01\0\x01\0".to_vec();
        file.extend(rate.to_le_bytes());
        file.extend((rate * 2).to_le_bytes());
        file.extend(b"\x02\0\x10\0");
        file.extend(before);
        file.extend(b"data");
        file.extend(declared.to_le_bytes());
        file.extend(audio);
        file
    }

    #[test]
    fn reads_the_length_of_a_wav_file() {
        // 2.5 seconds of 16-bit mono at 8 kHz: 16 000 bytes a second.
        let audio = vec![0u8; 40_000];
        let plain = wav(8_000, b"", 40_000, &audio);
        // A chunk of odd size, padded, sits before the audio; another after.
        let noted = [
            wav(8_000, b"LIST\x05\0\0\0abcde\0", 40_000, &audio),
            b"LIST\x04\0\0\0tail".to_vec(),
        ]
        .concat();
        // A header written before the length was known, either way.
        let streamed = wav(8_000, b"", u32::MAX, &audio);
        let unfilled = wav(8_000, b"", 0, &audio);
        // The bytes a second the header gives are not what is gone by.
        let mut misled = plain.clone();
        misled[28..32].copy_from_slice(&1000u32.to_le_bytes());
        // A longer format chunk, which gives the kind of audio further on.
        let extended = |kind: u8| {
            let mut file = plain.clone();
            file[16] = 40;
            file[20..22].copy_from_slice(&[0xfe, 0xff]);
            file.splice(
                36..36,
                [&[22, 0, 16, 0, 4, 0, 0, 0, kind][..], &[0; 15]].concat(),
            );
            file
        };
        // RF64 keeps its sizes elsewhere, so what arrives is counted.
        let mut large = streamed.clone();
        large[..4].copy_from_slice(b"RF64");
        for file in [
            &plain,
            &noted,
            &streamed,
            &unfilled,
            &misled,
            &extended(1),
            &large,
        ] {
            assert_eq!(length(file), Some(2500));
        }
        // A header that promises more than arrives is not believed, nor one
        // that gives less.
        assert_eq!(length(&plain[..plain.len() - 8_000]), Some(2000));
        assert_eq!(length(&wav(8_000, b"", 16, &audio)), Some(2500));
        assert_eq!(length(&wav(8_000, b"", 40_000, b"")), Some(0));

        // Compressed audio is as long as the file says it is, if it says.
        let compressed = |fact: &[u8]| {
            let mut file = wav(8_000, fact, 40_000, &audio);
            file[20] = 2;
            file[32..34].copy_from_slice(&1024u16.to_le_bytes());
            file
        };
        let said = compressed(b"fact\x04\0\0\0\x20\x4e\0\0");
        assert_eq!(length(&said), Some(2500));
        assert_eq!(length(&said[..said.len() - 8_000]), Some(2000));
        assert_eq!(length(&compressed(b"")), None);
        assert_eq!(length(&compressed(b"fact\x04\0\0\0\0\0\0\0")), None);
        assert_eq!(length(&compressed(b"fact\x02\0\0\0\x20\x4e")), None);
        assert_eq!(length(&extended(2)), None);

        // No audio yet, no rate, or no format at all.
        let mut no_format = plain.clone();
        no_format[12..16].copy_from_slice(b"junk");
        let mut short_format = plain.clone();
        short_format[16] = 8;
        assert_eq!(length(&plain[..36]), None);
        assert_eq!(length(&wav(0, b"", 1000, &audio)), None);
        assert_eq!(length(&no_format), None);
        assert_eq!(length(&short_format), None);
    }

    /// A FLAC file in stereo, 16 bits to the sample.
    fn flac(first_block: u8, rate: u64, samples: u64) -> Vec<u8> {
        let mut file = b"fLaC".to_vec();
        file.extend([first_block, 0, 0, 34]);
        // The smallest and largest blocks and frames, which are not read.
        file.extend([0x10, 0, 0x10, 0, 0, 0, 0, 0, 0, 0]);
        file.extend((rate << 44 | 1 << 41 | 15 << 36 | samples).to_be_bytes());
        file.extend([0x5a; 16]);
        file.extend(b"\x81\0\0\x04....");
        file.extend([0xff; 2000]);
        file
    }

    #[test]
    fn reads_the_length_of_a_flac_file() {
        assert_eq!(length(&flac(0, 44_100, 110_250)), Some(2500));
        // More samples than fit in 32 bits: a day at 96 kHz.
        assert_eq!(length(&flac(0, 96_000, 96_000 * 86_400)), Some(86_400_000));
        // A tag put in front by a program that tags every file alike.
        let tagged = [
            b"ID3\x03\0\0\0\0\x02\x2c".to_vec(),
            vec![0xff; 300],
            flac(0, 48_000, 48_000),
        ];
        assert_eq!(length(&tagged.concat()), Some(1000));
        // The writer did not know the length, or the first block is another,
        // or the length is more than any recording has.
        assert_eq!(length(&flac(0, 44_100, 0)), None);
        assert_eq!(length(&flac(0, 1, (1 << 36) - 1)), None);
        assert_eq!(length(&flac(0, 0, 44_100)), None);
        assert_eq!(length(&flac(4, 44_100, 110_250)), None);
        assert_eq!(length(&flac(0, 44_100, 110_250)[..25]), None);
    }

    fn page(kind: u8, position: u64, stream: u32, content: &[u8]) -> Vec<u8> {
        let mut page = b"OggS\0".to_vec();
        page.push(kind);
        page.extend(position.to_le_bytes());
        page.extend(stream.to_le_bytes());
        // The page's number and checksum, which are not read.
        page.extend([0u8; 8]);
        let mut sizes = vec![255u8; content.len() / 255];
        sizes.push((content.len() % 255) as u8);
        page.push(sizes.len() as u8);
        page.extend(sizes);
        page.extend(content);
        page
    }

    #[test]
    fn reads_the_length_of_an_ogg_file() {
        const FIRST: u8 = 2;
        const LAST: u8 = 4;
        let vorbis = [
            b"\x01vorbis\0\0\0\0\x02".as_slice(),
            &44_100u32.to_le_bytes(),
            &[0; 14],
        ]
        .concat();
        let opus = b"OpusHead\x01\x02\x38\x01\x80\xbb\0\0\0\0\0";
        // Audio that happens to hold the mark of a page.
        let sound = b"OggS\0\x04".repeat(500);
        let file = |head: &[u8], last: u64| {
            [
                page(FIRST, 0, 7, head),
                page(0, 0, 7, b"comments"),
                page(0, 40_000, 7, &sound),
                page(0, last, 7, &sound),
                // A page on which no sound ends, and one with nothing in it.
                page(0, u64::MAX, 7, &sound),
                page(LAST, u64::MAX, 7, b""),
            ]
            .concat()
        };
        assert_eq!(length(&file(&vorbis, 110_250)), Some(2500));
        // Opus counts at 48 kHz, from a little before the sound starts.
        assert_eq!(length(&file(opus, 120_000 + 312)), Some(2500));
        // A position no recording reaches is not a length.
        assert_eq!(length(&file(&vorbis, 1 << 62)), None);
        // Cut short, it is as long as what arrived.
        let whole = file(&vorbis, 110_250);
        let two = whole.len() - 2 * (27 + 12 + sound.len()) - 28 - 100;
        assert_eq!(measured(&whole[..two], 512), Some(907));

        // Another stream beside it or after it, a codec that is not known,
        // a file with no sound in it, and one that stops being Ogg.
        let second = [
            whole.clone(),
            page(FIRST, 0, 8, &vorbis),
            page(LAST, 500, 8, &sound),
        ];
        assert_eq!(length(&second.concat()), None);
        assert_eq!(
            length(&file(b"\x7fFLAC\x01\0\0\x01fLaC\0\0\0\x22", 110_250)),
            None
        );
        assert_eq!(length(&file(b"short", 110_250)), None);
        let silent = [page(FIRST, 0, 7, &vorbis), page(0, 0, 7, b"comments")].concat();
        assert_eq!(length(&silent[..silent.len() - 39]), None);
        assert_eq!(
            length(&[whole, b"something else entirely, after it".to_vec()].concat()),
            None
        );
    }

    fn boxed(name: &[u8; 4], content: &[u8]) -> Vec<u8> {
        [
            &(content.len() as u32 + 8).to_be_bytes(),
            &name[..],
            content,
        ]
        .concat()
    }

    /// The box that describes a recording `length` units long at `rate`
    /// units a second.
    fn movie(version: u8, rate: u32, length: u64) -> Vec<u8> {
        let mut header = vec![version, 0, 0, 0];
        if version == 0 {
            header.extend([0x11; 8]);
            header.extend(rate.to_be_bytes());
            header.extend((length as u32).to_be_bytes());
        } else {
            header.extend([0x11; 16]);
            header.extend(rate.to_be_bytes());
            header.extend(length.to_be_bytes());
        }
        header.extend([0u8; 80]);
        boxed(
            b"moov",
            &[boxed(b"mvhd", &header), boxed(b"trak", &[0x22; 300])].concat(),
        )
    }

    #[test]
    fn reads_the_length_of_an_mp4_file() {
        let start = boxed(b"ftyp", b"M4A \0\0\0\0isomiso2");
        // Audio that happens to hold the name of the box looked for.
        let sound = b"\0\0\0\x20moovmvhd".repeat(400);
        let audio = boxed(b"mdat", &sound);
        let file = |parts: &[&[u8]]| length(&[&start[..], &parts.concat()].concat());
        // The description after the audio, or before it.
        assert_eq!(
            file(&[&boxed(b"free", b""), &audio, &movie(0, 1000, 2500)]),
            Some(2500)
        );
        assert_eq!(file(&[&movie(0, 44_100, 110_250), &audio]), Some(2500));
        // Lengths and sizes in eight bytes.
        assert_eq!(
            file(&[&movie(1, 48_000, 48_000 * 86_400 * 2), &audio]),
            Some(172_800_000)
        );
        let big = [
            &[0, 0, 0, 1][..],
            b"mdat",
            &(sound.len() as u64 + 16).to_be_bytes(),
            &sound,
        ]
        .concat();
        assert_eq!(file(&[&big, &movie(0, 1000, 2500)]), Some(2500));

        // A length left out, as a recording written in pieces has; a header
        // of a kind not known; audio that runs to the end of the file with
        // nothing after; and no description at all.
        assert_eq!(file(&[&movie(0, 1000, 0), &audio]), None);
        assert_eq!(file(&[&movie(0, 1000, u64::from(u32::MAX)), &audio]), None);
        assert_eq!(file(&[&movie(1, 1000, u64::MAX), &audio]), None);
        assert_eq!(file(&[&movie(0, 0, 2500), &audio]), None);
        assert_eq!(file(&[&movie(2, 1000, 2500), &audio]), None);
        let open = [&[0, 0, 0, 0][..], b"mdat", &sound, &movie(0, 1000, 2500)].concat();
        assert_eq!(file(&[&open]), None);
        assert_eq!(file(&[&audio]), None);
        assert_eq!(file(&[&audio, &movie(0, 1000, 2500)[..30]]), None);
    }

    /// 128 kbit/s at 44.1 kHz in stereo: 417 bytes and 1152 samples each.
    const FRAME: [u8; 4] = [0xff, 0xfb, 0x90, 0x00];

    fn frames(header: [u8; 4], size: usize, count: usize) -> Vec<u8> {
        let mut frame = header.to_vec();
        frame.resize(size, 0x55);
        // What looks like the start of a frame, but for what follows it.
        frame[50..54].copy_from_slice(&[0xff, 0xfb, 0xa0, 0x00]);
        frame.repeat(count)
    }

    #[test]
    fn reads_the_length_of_an_mp3_file() {
        // A hundred frames: 115 200 samples.
        let plain = frames(FRAME, 417, 100);
        assert_eq!(length(&plain), Some(2612));
        // Every other frame a byte longer, as most files have.
        let padded = [
            frames(FRAME, 417, 1),
            frames([0xff, 0xfb, 0x92, 0x00], 418, 1),
        ]
        .concat();
        assert_eq!(length(&padded.repeat(50)), Some(2612));
        // Half the sample rate: half the samples to a frame.
        assert_eq!(
            length(&frames([0xff, 0xf3, 0x80, 0x00], 208, 100)),
            Some(2612)
        );
        // Layer 2 at 48 kHz, as older recordings are.
        assert_eq!(
            length(&frames([0xff, 0xfd, 0xa4, 0x00], 576, 100)),
            Some(2400)
        );

        // Tags at both ends, the first holding what looks like frames.
        let tag = [b"ID3\x04\0\0\0\0\x06\x44".as_slice(), &plain[..836]].concat();
        let old_tag = [b"TAG".as_slice(), &[0x20; 125]].concat();
        assert_eq!(length(&[&tag[..], &plain, &old_tag].concat()), Some(2612));
        // A tag with a footer, and a second tag after the first.
        let footed = [
            b"ID3\x04\0\x10\0\0\0\x05tags.3DI\x04\0\x10\0\0\0\x05".as_slice(),
            &tag,
        ]
        .concat();
        assert_eq!(length(&[&footed[..], &plain].concat()), Some(2612));
        // A little that is not sound between the tag and the first frame.
        assert_eq!(
            length(&[&tag[..], &[0u8; 700], &plain].concat()),
            Some(2612)
        );

        // An encoder's note in the first frame is not sound.
        let mut noted = frames(FRAME, 417, 101);
        noted[36..40].copy_from_slice(b"Info");
        assert_eq!(length(&noted), Some(2612));
        let mut mono = frames([0xff, 0xfb, 0x90, 0xc0], 417, 101);
        mono[21..25].copy_from_slice(b"Xing");
        assert_eq!(length(&mono), Some(2612));

        // Damage in the middle is stepped over to the next frames.
        let mut damage = vec![0u8; 1000];
        damage[10..14].copy_from_slice(&[0xff, 0xfb, 0xa0, 0x00]);
        damage[600..603].copy_from_slice(&[0xff, 0xff, 0xfb]);
        let mended = [&plain[..417 * 40], &damage, &plain[..417 * 60 - 5]].concat();
        assert_eq!(length(&mended), Some(2612));
    }

    #[test]
    fn a_file_that_is_not_what_it_seems_has_no_length() {
        let plain = frames(FRAME, 417, 100);
        let other = b"not a recording at all ".repeat(4000);
        // Mostly something else, with a few frames in it.
        assert_eq!(length(&[&plain[..834], &other].concat()), None);
        assert_eq!(length(&[&FRAME[..], &other].concat()), None);
        // Tagged like an MP3 file, with no frames anywhere near the start.
        let tag = b"ID3\x04\0\0\0\0\0\x04tags";
        assert_eq!(length(&[&tag[..], &other, &plain].concat()), None);
        assert_eq!(length(tag), None);
        // A frame that leaves its size open, and layers that do not exist.
        assert_eq!(length(&frames([0xff, 0xfb, 0x00, 0x00], 417, 100)), None);
        assert_eq!(length(&frames([0xff, 0xf1, 0x50, 0x80], 417, 100)), None);

        for file in [
            &b""[..],
            b"RIFF",
            b"RIFF\0\0\0\0AVI LIST\0\0\0\0",
            b"\x1a\x45\xdf\xa3 a WebM file, which is not read",
            b"\0\0\0\x1cmoov, where a file type was expected",
            b"fLaC\0\0\0\x22",
            b"OggS",
            b"ID3",
        ] {
            assert_eq!(length(file), None, "{:?}", &file[..file.len().min(16)]);
        }
    }
}
