//! 32-byte ledger values.
//!
//! In the prototype transfer circuit a digest is eight KoalaBear field
//! elements, which encode as 32 bytes. This crate treats every value as
//! opaque bytes. Rejecting a non-canonical encoding (PQ threat model §5.2)
//! is the transaction decoder's job, before a value reaches the ledger.

use core::fmt;

macro_rules! digest_type {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; 32]);

        impl $name {
            /// The raw bytes.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let b = &self.0;
                write!(
                    f,
                    concat!(stringify!($name), "({:02x}{:02x}{:02x}{:02x}…)"),
                    b[0], b[1], b[2], b[3]
                )
            }
        }
    };
}

digest_type!(
    /// A spent note's nullifier. Public. Each may appear on chain once.
    Nullifier
);
digest_type!(
    /// A new note's commitment, appended to the commitment tree.
    NoteCommitment
);
digest_type!(
    /// A commitment-tree root. A spend proves membership under one of these
    /// (its anchor).
    Root
);
