/// Trait for deterministic binary serialization used prior to hashing and signing.
///
/// Ordinary JSON must never be signed directly because whitespace, field ordering,
/// and number formatting are not guaranteed to be canonical across implementations.
pub trait CanonicalEncode {
    /// Appends the canonical byte representation of `self` to `buf`.
    fn encode_canonical(&self, buf: &mut Vec<u8>);

    /// Returns a freshly allocated canonical byte vector.
    fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        self.encode_canonical(&mut buf);
        buf
    }
}

impl CanonicalEncode for u8 {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        buf.push(*self);
    }
}

impl CanonicalEncode for bool {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        buf.push(u8::from(*self));
    }
}

impl CanonicalEncode for u32 {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.to_be_bytes());
    }
}

impl CanonicalEncode for u64 {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.to_be_bytes());
    }
}

impl CanonicalEncode for u128 {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.to_be_bytes());
    }
}

impl CanonicalEncode for [u8; 32] {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(self);
    }
}

impl CanonicalEncode for [u8; 64] {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(self);
    }
}

impl CanonicalEncode for [u8] {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        let len = u32::try_from(self.len()).expect("canonical byte slice exceeds u32::MAX");
        len.encode_canonical(buf);
        buf.extend_from_slice(self);
    }
}

impl CanonicalEncode for str {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        self.as_bytes().encode_canonical(buf);
    }
}

impl CanonicalEncode for String {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        self.as_str().encode_canonical(buf);
    }
}

impl<T: CanonicalEncode> CanonicalEncode for Option<T> {
    fn encode_canonical(&self, buf: &mut Vec<u8>) {
        match self {
            None => buf.push(0),
            Some(value) => {
                buf.push(1);
                value.encode_canonical(buf);
            }
        }
    }
}
