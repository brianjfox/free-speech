//! Where random bytes come from.
//!
//! Protocol code never reaches for the operating system's generator
//! itself. The shell around it supplies one, and tests supply a fixed
//! sequence so that every run is the same.

/// A source of random bytes fit for making keys.
pub trait Entropy: Send {
    /// Fills `buf` with random bytes.
    fn fill(&mut self, buf: &mut [u8]);

    /// Returns `N` random bytes.
    fn array<const N: usize>(&mut self) -> [u8; N]
    where
        Self: Sized,
    {
        let mut out = [0u8; N];
        self.fill(&mut out);
        out
    }
}

impl<E: Entropy + ?Sized> Entropy for Box<E> {
    fn fill(&mut self, buf: &mut [u8]) {
        (**self).fill(buf)
    }
}

/// A repeatable sequence for tests and simulation: SHA-256 in counter
/// mode over a seed. It must never be used to make real keys.
#[derive(Debug, Clone)]
pub struct TestEntropy {
    seed: [u8; 32],
    counter: u64,
}

impl TestEntropy {
    /// Creates a sequence from a label.
    pub fn new(label: &[u8]) -> Self {
        use fsp_wire::hash::{Sha2, Sha256};
        Self {
            seed: Sha2::hashv(&[b"test entropy", label]),
            counter: 0,
        }
    }
}

impl Entropy for TestEntropy {
    fn fill(&mut self, buf: &mut [u8]) {
        use fsp_wire::hash::{Sha2, Sha256};
        for chunk in buf.chunks_mut(32) {
            let block = Sha2::hashv(&[&self.seed, &self.counter.to_le_bytes()]);
            self.counter += 1;
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequences_repeat_and_differ_by_label() {
        let mut a = TestEntropy::new(b"a");
        let mut a2 = TestEntropy::new(b"a");
        let mut b = TestEntropy::new(b"b");
        let x: [u8; 80] = a.array();
        assert_eq!(x, a2.array::<80>());
        assert_ne!(x, b.array::<80>());
        assert_ne!(a.array::<32>(), a2.array::<16>()[..]);
    }
}
