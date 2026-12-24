//! Request bodies the gateway looks inside: which kind one is, and where a
//! multipart form keeps its plain fields.
//!
//! A form is read in two ways. [`model_field`] finds the `model` field of a
//! form held in memory, for the address that has to change it. [`Scanner`]
//! reads the plain fields of a form as it streams past, keeping none of its
//! files, for the proxy that only wants to know what was asked for. It can
//! show one uploaded file to an audio [`Meter`] on the way.

use std::ops::Range;

use crate::audio::Meter;

/// The most header bytes one part of a form may have.
const HEADERS_LIMIT: usize = 16 * 1024;
/// The longest value of a plain field that is kept.
const VALUE_LIMIT: usize = 1024;
/// The most blank space that may follow a boundary before its line ends.
const PADDING_LIMIT: usize = 1024;

#[derive(Debug, PartialEq)]
pub(crate) enum FormError {
    /// Not a multipart form divided by the boundary it was said to have.
    NotForm,
    /// No `model` field, or more than one.
    NoModel,
}

/// What kind of body a request says it carries, as far as this address reads.
#[derive(Debug, PartialEq)]
pub(crate) enum Kind<'a> {
    Json,
    /// A multipart form, and the boundary between its parts if one is named.
    Form(Option<&'a str>),
}

pub(crate) fn kind(content_type: &str) -> Option<Kind<'_>> {
    let mut items = content_type.split(';');
    let media = items.next().unwrap_or("").trim();
    if media.eq_ignore_ascii_case("application/json") || media.ends_with("+json") {
        return Some(Kind::Json);
    }
    if !media.eq_ignore_ascii_case("multipart/form-data") {
        return None;
    }
    // A boundary cannot contain `;`, so the split above did not cut one.
    let boundary = items.find_map(|item| {
        let (key, value) = item.split_once('=')?;
        let value = value.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .unwrap_or(value);
        (key.trim().eq_ignore_ascii_case("boundary") && !value.is_empty()).then_some(value)
    });
    Some(Kind::Form(boundary))
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let first = *needle.first()?;
    let mut from = 0;
    while let Some(at) = haystack[from..].iter().position(|&b| b == first) {
        let at = from + at;
        if haystack[at..].starts_with(needle) {
            return Some(at);
        }
        from = at + 1;
    }
    None
}

/// If a delimiter line (`--<boundary>`) starts at `at`: where the line ends,
/// and whether it is the one that closes the form.
fn delimiter(body: &[u8], at: usize, dashed: &[u8]) -> Option<(usize, bool)> {
    let rest = body.get(at..)?.strip_prefix(dashed)?;
    if rest.starts_with(b"--") {
        return Some((body.len() - rest.len() + 2, true));
    }
    let padding = rest
        .iter()
        .take_while(|&&b| b == b' ' || b == b'\t')
        .count();
    let rest = rest[padding..].strip_prefix(b"\r\n")?;
    Some((body.len() - rest.len(), false))
}

/// Split a header value at its first `;` that is not inside quotes.
fn split_parameter(value: &str) -> (&str, Option<&str>) {
    let (mut quoted, mut escaped) = (false, false);
    for (at, c) in value.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ';' if !quoted => return (&value[..at], Some(&value[at + 1..])),
            _ => {}
        }
    }
    (value, None)
}

/// The field name a part's headers give it, unless the part is a file.
fn field_name(headers: &[u8]) -> Option<String> {
    part_name(headers)
        .filter(|(_, file)| !file)
        .map(|(name, _)| name)
}

/// The name a part's headers give it, and whether the part is a file.
fn part_name(headers: &[u8]) -> Option<(String, bool)> {
    let headers = std::str::from_utf8(headers).ok()?;
    let disposition = headers.split("\r\n").find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("content-disposition")
            .then_some(value)
    })?;
    let (mut name, mut file) = (None, false);
    // The first item is the disposition itself, `form-data`.
    let (_, mut rest) = split_parameter(disposition);
    while let Some(parameters) = rest {
        let (parameter, after) = split_parameter(parameters);
        rest = after;
        let Some((key, value)) = parameter.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        if key.eq_ignore_ascii_case("filename") || key.eq_ignore_ascii_case("filename*") {
            file = true;
        }
        if key.eq_ignore_ascii_case("name") {
            name = Some(
                match value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
                    Some(inner) => inner.replace("\\\"", "\"").replace("\\\\", "\\"),
                    None => value.to_owned(),
                },
            );
        }
    }
    name.map(|name| (name, file))
}

/// Where the value of the one `model` field of a multipart form lies in
/// `body`.
pub(crate) fn model_field(body: &[u8], boundary: &str) -> Result<Range<usize>, FormError> {
    let dashed = [b"--", boundary.as_bytes()].concat();
    let between = [b"\r\n", dashed.as_slice()].concat();
    // The next delimiter line at or after `from`: where the part before it
    // ends, where the line itself ends, and whether it closes the form.
    let next = |mut from: usize| {
        loop {
            let at = from + find(body.get(from..)?, &between)?;
            if let Some((end, closing)) = delimiter(body, at + 2, &dashed) {
                return Some((at, end, closing));
            }
            from = at + 2;
        }
    };

    // The first delimiter opens the body, or follows a preamble.
    let (mut at, mut closing) = match delimiter(body, 0, &dashed) {
        Some(first) => first,
        None => next(0)
            .map(|(_, end, closing)| (end, closing))
            .ok_or(FormError::NotForm)?,
    };
    let mut found = None;
    while !closing {
        let (end, after, last) = next(at).ok_or(FormError::NotForm)?;
        let part = &body[at..end];
        // Headers, an empty line, then the value. A part may have no headers.
        let (headers, value) = if part.is_empty() {
            (0, at)
        } else if part.starts_with(b"\r\n") {
            (0, at + 2)
        } else {
            let headers = find(part, b"\r\n\r\n").ok_or(FormError::NotForm)?;
            (headers, at + headers + 4)
        };
        if field_name(&body[at..at + headers]).as_deref() == Some("model")
            && found.replace(value..end).is_some()
        {
            return Err(FormError::NoModel);
        }
        (at, closing) = (after, last);
    }
    found.ok_or(FormError::NoModel)
}

/// What follows a boundary on its line.
#[derive(Debug, PartialEq)]
enum Ending {
    /// The line ends: another part follows, this many bytes on.
    Part(usize),
    /// `--`: the form ends here.
    Close,
    /// Something else: this was not a delimiter after all.
    Neither,
    /// Too little has arrived to tell.
    Unknown,
}

fn ending(after: &[u8]) -> Ending {
    if after.starts_with(b"--") {
        return Ending::Close;
    }
    if after.len() < 2 && b"--".starts_with(after) {
        return Ending::Unknown;
    }
    let padding = after
        .iter()
        .take_while(|&&b| b == b' ' || b == b'\t')
        .count();
    match &after[padding..] {
        rest if rest.starts_with(b"\r\n") => Ending::Part(padding + 2),
        b"" | b"\r" if padding <= PADDING_LIMIT => Ending::Unknown,
        _ => Ending::Neither,
    }
}

/// A plain field being read: its name and its value so far, or `None` once
/// the value has outgrown [`VALUE_LIMIT`].
type Kept = (String, Option<Vec<u8>>);

/// Where the value of the part being read goes.
enum Sink {
    /// Nowhere: the preamble, a file, or a field nobody asked for.
    Nowhere,
    /// Into a field that was asked for.
    Field(Kept),
    /// To the meter, as the file whose length is wanted.
    Meter,
}

enum State {
    /// Before the first part, or inside one.
    Value(Sink),
    /// Just past a delimiter line, where a part's headers start.
    Headers,
    /// Past the closing delimiter, or given up on.
    Done,
}

/// Reads the plain fields of a multipart form as it streams past, holding
/// on to no more than a few values and one part's headers.
pub(crate) struct Scanner {
    /// `\r\n--<boundary>`.
    delimiter: Vec<u8>,
    wanted: &'static [&'static str],
    state: State,
    /// Bytes that cannot be judged until more arrive.
    held: Vec<u8>,
    fields: Vec<Kept>,
    /// The file field to measure, and what measures it.
    measured: Option<(&'static str, Meter)>,
    /// How many files that field has held so far.
    measured_files: usize,
    broken: bool,
}

impl Scanner {
    /// Read the fields named in `wanted` from a form with this boundary.
    pub(crate) fn new(boundary: &str, wanted: &'static [&'static str]) -> Self {
        Self {
            delimiter: [b"\r\n--", boundary.as_bytes()].concat(),
            wanted,
            // The first delimiter needs no line break before it; supplying
            // one lets it be found like every other.
            held: b"\r\n".to_vec(),
            state: State::Value(Sink::Nowhere),
            fields: Vec::new(),
            measured: None,
            measured_files: 0,
            broken: false,
        }
    }

    /// Also measure the audio uploaded as the file field called `field`.
    pub(crate) fn measuring(mut self, field: &'static str) -> Self {
        self.measured = Some((field, Meter::new()));
        self
    }

    fn give_up(&mut self) {
        self.broken = true;
        self.state = State::Done;
    }

    pub(crate) fn feed(&mut self, chunk: &[u8]) {
        if matches!(self.state, State::Done) {
            return;
        }
        let mut data = std::mem::take(&mut self.held);
        data.extend_from_slice(chunk);
        let mut at = 0;
        loop {
            let rest = &data[at..];
            match &mut self.state {
                State::Done => break,
                State::Value(sink) => {
                    let mut keep = |value: &[u8]| match sink {
                        Sink::Nowhere | Sink::Field((_, None)) => {}
                        Sink::Field((_, slot @ Some(_))) => {
                            if slot.as_ref().map_or(0, Vec::len) + value.len() > VALUE_LIMIT {
                                *slot = None;
                            } else if let Some(so_far) = slot {
                                so_far.extend_from_slice(value);
                            }
                        }
                        Sink::Meter => {
                            if let Some((_, meter)) = &mut self.measured {
                                meter.feed(value);
                            }
                        }
                    };
                    let Some(found) = find(rest, &self.delimiter) else {
                        // All of it is the value, but for an end that could
                        // be the start of a delimiter.
                        let sure = rest.len().saturating_sub(self.delimiter.len() - 1);
                        keep(&rest[..sure]);
                        at += sure;
                        break;
                    };
                    let line = found + self.delimiter.len();
                    match ending(&rest[line..]) {
                        Ending::Unknown => {
                            keep(&rest[..found]);
                            at += found;
                            break;
                        }
                        Ending::Neither => {
                            keep(&rest[..found + 2]);
                            at += found + 2;
                        }
                        end => {
                            keep(&rest[..found]);
                            if let Sink::Field(kept) = std::mem::replace(sink, Sink::Nowhere) {
                                self.fields.push(kept);
                            }
                            (at, self.state) = match end {
                                Ending::Part(more) => (at + line + more, State::Headers),
                                _ => (at, State::Done),
                            };
                        }
                    }
                }
                State::Headers => {
                    // A part with nothing in it: the next delimiter is here.
                    if rest.starts_with(&self.delimiter) {
                        match ending(&rest[self.delimiter.len()..]) {
                            Ending::Unknown => break,
                            Ending::Part(more) => {
                                at += self.delimiter.len() + more;
                                continue;
                            }
                            Ending::Close => {
                                self.state = State::Done;
                                continue;
                            }
                            Ending::Neither => {}
                        }
                    } else if self.delimiter.starts_with(rest) {
                        break;
                    }
                    // No headers at all, then the value.
                    if rest.starts_with(b"\r\n") {
                        at += 2;
                        self.state = State::Value(Sink::Nowhere);
                        continue;
                    }
                    let Some(end) = find(rest, b"\r\n\r\n") else {
                        // The end of the headers may be all but here.
                        if rest.len() > HEADERS_LIMIT + 3 || find(rest, &self.delimiter).is_some() {
                            self.give_up();
                        }
                        break;
                    };
                    // Headers that run into the next part are not headers.
                    let reach = (end + 2 + self.delimiter.len()).min(rest.len());
                    if end > HEADERS_LIMIT || find(&rest[..reach], &self.delimiter).is_some() {
                        self.give_up();
                        break;
                    }
                    let sink = match part_name(&rest[..end]) {
                        Some((name, false)) if self.wanted.contains(&name.as_str()) => {
                            Sink::Field((name, Some(Vec::new())))
                        }
                        Some((name, true))
                            if self
                                .measured
                                .as_ref()
                                .is_some_and(|(field, _)| *field == name) =>
                        {
                            // Only one file can be the recording.
                            self.measured_files += 1;
                            if self.measured_files == 1 {
                                Sink::Meter
                            } else {
                                Sink::Nowhere
                            }
                        }
                        _ => Sink::Nowhere,
                    };
                    at += end + 4;
                    self.state = State::Value(sink);
                }
            }
        }
        if !matches!(self.state, State::Done) {
            data.drain(..at);
            self.held = data;
        }
    }

    /// True when the form was read to its end and made sense throughout.
    pub(crate) fn complete(&self) -> bool {
        matches!(self.state, State::Done) && !self.broken
    }

    /// The length in milliseconds of the audio in the one measured file, in
    /// a form that has been read to its end. `None` when there are several
    /// files, or the file does not say how long it is.
    pub(crate) fn audio_millis(&self) -> Option<u64> {
        if !self.complete() || self.measured_files != 1 {
            return None;
        }
        self.measured.as_ref()?.1.millis()
    }

    /// True when a form that has been read to its end has a plain field
    /// called `name`, whether or not [`Scanner::field`] can give its value.
    pub(crate) fn has(&self, name: &str) -> bool {
        self.complete() && self.fields.iter().any(|(field, _)| field == name)
    }

    /// The value of the one field called `name`, in a form that has been
    /// read to its end. `None` when there are several, or the value is very
    /// long or is not text.
    pub(crate) fn field(&self, name: &str) -> Option<&str> {
        if !self.complete() {
            return None;
        }
        let mut found = self.fields.iter().filter(|(field, _)| field == name);
        let (Some((_, value)), None) = (found.next(), found.next()) else {
            return None;
        };
        std::str::from_utf8(value.as_deref()?).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value<'a>(body: &'a str, boundary: &str) -> Result<&'a str, FormError> {
        model_field(body.as_bytes(), boundary).map(|range| &body[range])
    }

    #[test]
    fn reads_the_content_type() {
        assert_eq!(kind("application/json; charset=utf-8"), Some(Kind::Json));
        assert_eq!(kind("application/vnd.api+json"), Some(Kind::Json));
        assert_eq!(
            kind("multipart/form-data; boundary=----abc123"),
            Some(Kind::Form(Some("----abc123")))
        );
        assert_eq!(
            kind(r#"Multipart/Form-Data; charset=utf-8; Boundary="a b=c""#),
            Some(Kind::Form(Some("a b=c")))
        );
        assert_eq!(kind("multipart/form-data"), Some(Kind::Form(None)));
        assert_eq!(
            kind("multipart/form-data; boundary="),
            Some(Kind::Form(None))
        );
        assert_eq!(kind("multipart/mixed; boundary=x"), None);
        assert_eq!(kind("audio/wav"), None);
        assert_eq!(kind(""), None);
    }

    #[test]
    fn finds_the_model_wherever_it_is_in_the_form() {
        let file = "--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\nContent-Type: audio/wav\r\n\r\nRIFF\r\n\r\n--xy\r\n--x-\r\n";
        let model = "--x\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\np/whisper\r\n";
        let other = "--x\r\ncontent-disposition:form-data;name=language\r\n\r\nen\r\n";
        for form in [
            format!("{model}{file}{other}--x--\r\n"),
            format!("{file}{model}{other}--x--"),
            format!("{file}{other}{model}--x--\r\ntrailer"),
            format!("preamble\r\n{other}{model}--x  \r\n\r\n\r\n--x--"),
        ] {
            assert_eq!(value(&form, "x"), Ok("p/whisper"), "{form:?}");
        }
        // The value is taken as written, and may be empty or span lines.
        for (written, boundary) in [("", "x"), (" p/a ", "x"), ("p/a\r\n--x", "xx")] {
            let form = format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=model\r\n\r\n{written}\r\n--{boundary}--"
            );
            assert_eq!(value(&form, boundary), Ok(written), "{form:?}");
        }
    }

    #[test]
    fn only_a_plain_field_called_model_counts() {
        let part = |disposition: &str| {
            format!("--x\r\n{disposition}\r\n\r\np/a\r\n--x\r\n\r\nno headers\r\n--x\r\n\r\n--x--")
        };
        for disposition in [
            "Content-Disposition: form-data; name=\"model\"",
            "CONTENT-DISPOSITION: form-data ; NAME = model",
            "X-Other: 1\r\nContent-Disposition: form-data; name=\"model\"\r\nContent-Type: text/plain",
        ] {
            assert_eq!(value(&part(disposition), "x"), Ok("p/a"), "{disposition}");
        }
        for disposition in [
            "Content-Disposition: form-data; name=\"models\"",
            "Content-Disposition: form-data; name=\"file\"; filename=\"model\"",
            "Content-Disposition: form-data; name=\"model\"; filename=\"m.bin\"",
            "Content-Disposition: form-data; filename=\"a;name=model\"; name=\"file\"",
            "Content-Disposition: form-data; name=\"a\\\";name=model\"",
            "Content-Type: text/plain; name=\"model\"",
            "X-Name: model",
        ] {
            assert_eq!(
                value(&part(disposition), "x"),
                Err(FormError::NoModel),
                "{disposition}"
            );
        }
        // Two of them leave the choice open, so neither is taken.
        let twice = "--x\r\nContent-Disposition: form-data; name=model\r\n\r\np/a\r\n--x\r\nContent-Disposition: form-data; name=model\r\n\r\nq/b\r\n--x--";
        assert_eq!(value(twice, "x"), Err(FormError::NoModel));
        assert_eq!(value("--x--", "x"), Err(FormError::NoModel));
    }

    #[test]
    fn refuses_what_is_not_a_form() {
        let model = "Content-Disposition: form-data; name=model";
        for (body, boundary) in [
            ("", "x"),
            (r#"{"model":"p/a"}"#, "x"),
            // Another boundary than the one named.
            (&*format!("--y\r\n{model}\r\n\r\np/a\r\n--y--"), "x"),
            // Never closed.
            (&*format!("--x\r\n{model}\r\n\r\np/a\r\n"), "x"),
            (&*format!("--x\r\n{model}\r\n\r\np/a\r\n--x\r\n"), "x"),
            // Headers that never end.
            (&*format!("--x\r\n{model}\r\np/a\r\n--x--"), "x"),
            // Bare line feeds.
            (&*format!("--x\n{model}\n\np/a\n--x--"), "x"),
        ] {
            assert_eq!(
                model_field(body.as_bytes(), boundary),
                Err(FormError::NotForm),
                "{body:?}"
            );
        }
    }

    /// What a scanner makes of `body` when it arrives `step` bytes at a time.
    fn scanned(body: &[u8], boundary: &str, step: usize) -> (bool, Option<String>, Option<String>) {
        let mut scanner = Scanner::new(boundary, &["model", "n"]);
        for chunk in body.chunks(step) {
            scanner.feed(chunk);
        }
        (
            scanner.complete(),
            scanner.field("model").map(str::to_owned),
            scanner.field("n").map(str::to_owned),
        )
    }

    #[test]
    fn a_form_is_read_the_same_however_it_is_cut_up() {
        let file = "--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.wav\"\r\nContent-Type: audio/wav\r\n\r\nRIFF\r\n\r\n--xy\r\n--x-\r\n--\r\n";
        let model = "--x\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\np/whisper\r\n";
        let n = "--x  \r\ncontent-disposition:form-data;name=n\r\n\r\n3\r\n";
        let bare = "--x\r\n\r\nno headers\r\n--x\r\n\r\n";
        for form in [
            format!("{model}{file}{n}--x--\r\n"),
            format!("{file}{n}{model}--x--"),
            format!("preamble\r\n{n}{bare}{file}{model}--x--\r\ntrailer\r\n--x\r\n"),
        ] {
            assert_eq!(
                model_field(form.as_bytes(), "x").map(|range| &form[range]),
                Ok("p/whisper")
            );
            for step in [1, 2, 3, 7, 64, form.len()] {
                assert_eq!(
                    scanned(form.as_bytes(), "x", step),
                    (true, Some("p/whisper".into()), Some("3".into())),
                    "{form:?} by {step}"
                );
            }
        }
        // A megabyte of file between the fields is passed over, not kept.
        let big = [
            model.as_bytes(),
            b"--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a\"\r\n\r\n",
            &b"\r\n--\r\n-".repeat(150_000),
            b"\r\n",
            n.as_bytes(),
            b"--x--",
        ]
        .concat();
        let mut scanner = Scanner::new("x", &["model", "n"]);
        for chunk in big.chunks(4096) {
            scanner.feed(chunk);
            assert!(scanner.held.len() < 4096 + 16, "{}", scanner.held.len());
        }
        assert_eq!(
            (scanner.field("model"), scanner.field("n")),
            (Some("p/whisper"), Some("3"))
        );
    }

    #[test]
    fn a_scanner_measures_the_one_file_it_is_asked_to() {
        use crate::audio::tests::wav;
        // Two and a half seconds, with line breaks and dashes in the audio.
        let audio = b"\r\n--\r\n-x".repeat(5_000);
        let recording = wav(8_000, b"", audio.len() as u32, &audio);
        let file = |name: &str, content: &[u8]| {
            [
                format!("--x\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"a.wav\"\r\nContent-Type: audio/wav\r\n\r\n").as_bytes(),
                content,
                b"\r\n",
            ]
            .concat()
        };
        let model = b"--x\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\nwhisper\r\n";
        let measured = |parts: &[&[u8]], step: usize| {
            let form = [parts.concat(), b"--x--\r\n".to_vec()].concat();
            let mut scanner = Scanner::new("x", &["model"]).measuring("file");
            for chunk in form.chunks(step) {
                scanner.feed(chunk);
            }
            (
                scanner.field("model").map(str::to_owned),
                scanner.audio_millis(),
            )
        };
        let whisper = Some("whisper".to_owned());
        for step in [1, 13, 4096, 1 << 20] {
            assert_eq!(
                measured(&[&file("file", &recording), model], step),
                (whisper.clone(), Some(2500)),
                "by {step}"
            );
            assert_eq!(
                measured(
                    &[model, &file("other", b"RIFF"), &file("file", &recording)],
                    step
                ),
                (whisper.clone(), Some(2500)),
                "by {step}"
            );
        }
        // Not audio it can read, not a file, not there, or there twice.
        assert_eq!(
            measured(&[&file("file", b"ID3 mp3"), model], 64),
            (whisper.clone(), None)
        );
        assert_eq!(
            measured(&[&file("audio", &recording), model], 64),
            (whisper.clone(), None)
        );
        assert_eq!(measured(&[model], 64), (whisper.clone(), None));
        assert_eq!(
            measured(
                &[&file("file", &recording), &file("file", &recording), model],
                64
            ),
            (whisper.clone(), None)
        );
        let field = [
            b"--x\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\n".as_slice(),
            &recording,
            b"\r\n",
        ]
        .concat();
        assert_eq!(measured(&[&field, model], 64), (whisper, None));
        // Nothing is measured unless asked for, or until the form is whole.
        let mut scanner = Scanner::new("x", &["model"]);
        scanner.feed(&[file("file", &recording), b"--x--".to_vec()].concat());
        assert_eq!(scanner.audio_millis(), None);
        let mut scanner = Scanner::new("x", &["model"]).measuring("file");
        scanner.feed(&file("file", &recording));
        assert_eq!(scanner.audio_millis(), None);
    }

    #[test]
    fn a_scanner_reports_only_what_it_is_sure_of() {
        let model = "--x\r\nContent-Disposition: form-data; name=model\r\n\r\np/a\r\n";
        let long = format!(
            "--x\r\nContent-Disposition: form-data; name=n\r\n\r\n{}\r\n",
            "9".repeat(VALUE_LIMIT + 1)
        );
        for (form, expected) in [
            // Not yet closed: nothing is known.
            (model.to_owned(), (false, None, None)),
            (format!("{model}--x-"), (false, None, None)),
            // Named twice: the choice is open.
            (format!("{model}{model}--x--"), (true, None, None)),
            // A file called model is not the field.
            (
                "--x\r\nContent-Disposition: form-data; name=model; filename=m\r\n\r\np/a\r\n--x--"
                    .to_owned(),
                (true, None, None),
            ),
            // One value too long to be a count does not hide the other field.
            (
                format!("{long}{model}--x--"),
                (true, Some("p/a".into()), None),
            ),
            // Headers that never end, or run into the next part.
            (
                format!(
                    "--x\r\nContent-Disposition: form-data; name=model\r\np/a\r\n--x--\r\n{model}--x--"
                ),
                (false, None, None),
            ),
            (
                format!(
                    "--x\r\n{}\r\n\r\np/a\r\n--x--",
                    "X: y\r\n".repeat(HEADERS_LIMIT / 6 + 2)
                ),
                (false, None, None),
            ),
            // Another boundary, or no form at all.
            (
                format!("{}--y--", model.replace("--x", "--y")),
                (false, None, None),
            ),
            (r#"{"model":"p/a"}"#.to_owned(), (false, None, None)),
            (String::new(), (false, None, None)),
        ] {
            for step in [1, 5, form.len().max(1)] {
                assert_eq!(
                    scanned(form.as_bytes(), "x", step),
                    expected,
                    "form of {} bytes by {step}",
                    form.len()
                );
            }
        }
    }
}
