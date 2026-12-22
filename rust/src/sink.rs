//! Byte sinks for whole-message outputs.
//!
//! The reference API returns `Vec<u8>`. The native accelerator can hand Rust a
//! caller-owned slice instead, so a large result is written once into the
//! JavaScript-owned ArrayBuffer rather than built in Rust and then copied.
//!
//! `SliceSink` asserts that every byte of the destination was written. That
//! turns a length miscalculation into an error instead of exposing uninitialised
//! memory to JavaScript.

/// Destination for byte-oriented output.
pub trait ByteSink {
    /// Append a byte slice.
    fn write_from(&mut self, src: &[u8]);

    /// Reserve the next `len` output bytes and return them for direct filling.
    fn write_chunk(&mut self, len: usize) -> &mut [u8];

    /// Everything written so far. Used by modes that authenticate their own
    /// plaintext, such as SIV and the committing profiles.
    fn written(&self) -> &[u8];

    /// Append one byte.
    fn push(&mut self, byte: u8) {
        self.write_from(&[byte]);
    }

    /// Wipe bytes accepted by this sink so far after an operation fails.
    ///
    /// The default is a no-op so custom sinks remain source-compatible. The
    /// built-in `Vec<u8>` and `SliceSink` implementations wipe their written
    /// output; callers of custom sinks should override this if the sink stores
    /// unauthenticated plaintext.
    fn wipe_written(&mut self) {}
}

impl ByteSink for Vec<u8> {
    fn write_from(&mut self, src: &[u8]) {
        self.extend_from_slice(src);
    }

    fn write_chunk(&mut self, len: usize) -> &mut [u8] {
        let start = self.len();
        self.resize(start + len, 0);
        &mut self[start..]
    }

    fn written(&self) -> &[u8] {
        self
    }

    fn wipe_written(&mut self) {
        crate::wipe::wipe(self);
    }
}

/// A fixed-size output slice, used by the N-API boundary.
pub struct SliceSink<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> SliceSink<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Check that the destination was filled exactly and return its length.
    pub fn finish(self) -> usize {
        assert_eq!(
            self.pos,
            self.buf.len(),
            "output length does not match the destination"
        );
        self.pos
    }
}

impl ByteSink for SliceSink<'_> {
    fn write_from(&mut self, src: &[u8]) {
        let end = self.pos + src.len();
        assert!(end <= self.buf.len(), "output buffer is too small");
        self.buf[self.pos..end].copy_from_slice(src);
        self.pos = end;
    }

    fn write_chunk(&mut self, len: usize) -> &mut [u8] {
        let start = self.pos;
        let end = start + len;
        assert!(end <= self.buf.len(), "output buffer is too small");
        self.pos = end;
        &mut self.buf[start..end]
    }

    fn written(&self) -> &[u8] {
        &self.buf[..self.pos]
    }

    fn wipe_written(&mut self) {
        crate::wipe::wipe(&mut self.buf[..self.pos]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vec_and_slice_sinks_agree() {
        let mut vec_out = Vec::new();
        vec_out.write_from(b"ab");
        vec_out.push(b'c');
        vec_out.write_chunk(2).copy_from_slice(b"de");
        assert_eq!(vec_out.written(), b"abcde");

        let mut buf = [0u8; 5];
        {
            let mut slice_out = SliceSink::new(&mut buf);
            slice_out.write_from(b"ab");
            slice_out.push(b'c');
            slice_out.write_chunk(2).copy_from_slice(b"de");
            assert_eq!(slice_out.written(), b"abcde");
            assert_eq!(slice_out.finish(), 5);
        }
        assert_eq!(&buf, b"abcde");
    }

    #[test]
    #[should_panic(expected = "output length does not match")]
    fn short_output_is_rejected() {
        let mut buf = [0u8; 4];
        let mut sink = SliceSink::new(&mut buf);
        sink.write_from(b"abc");
        sink.finish();
    }

    #[test]
    fn wipe_written_clears_only_written_prefix() {
        let mut vec_out = Vec::new();
        vec_out.write_from(b"secret");
        vec_out.wipe_written();
        assert_eq!(vec_out, b"\0\0\0\0\0\0");

        let mut buf = *b"XXXXXXXX";
        {
            let mut slice_out = SliceSink::new(&mut buf);
            slice_out.write_from(b"abc");
            slice_out.wipe_written();
            assert_eq!(slice_out.written(), b"\0\0\0");
        }
        assert_eq!(&buf, b"\0\0\0XXXXX");
    }
}
