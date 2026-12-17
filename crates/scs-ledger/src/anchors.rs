//! Which past tree roots a spend may use as its anchor.

use std::collections::HashMap;

use crate::types::Root;
use crate::LedgerError;

/// How old an anchor may be.
///
/// This is a consensus rule and it is not decided. There is deliberately no
/// `Default`: the node must state it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorRule {
    /// `None`: any root the tree has had after any earlier block (Zcash's
    /// rule). `Some(n)`: the root must be from one of the last `n` blocks.
    pub max_age: Option<u64>,
}

/// The root after each applied block, with a reverse index.
#[derive(Clone, Debug, Default)]
pub(crate) struct AnchorIndex {
    /// `by_height[h]` is the root after block `h`.
    by_height: Vec<Root>,
    /// For each root, the first and last height it was the root after.
    /// The tree only grows, so a root repeats only over consecutive blocks
    /// that added no commitment.
    span: HashMap<Root, (u64, u64)>,
}

impl AnchorIndex {
    /// Roots after each applied block, height 0 first.
    pub(crate) fn roots(&self) -> &[Root] {
        &self.by_height
    }

    pub(crate) fn push(&mut self, root: Root) {
        let h = self.by_height.len() as u64;
        self.by_height.push(root);
        self.span
            .entry(root)
            .and_modify(|s| s.1 = h)
            .or_insert((h, h));
    }

    pub(crate) fn pop(&mut self) {
        let Some(root) = self.by_height.pop() else {
            return;
        };
        let h = self.by_height.len() as u64;
        if let Some(span) = self.span.get_mut(&root) {
            if span.0 == h {
                self.span.remove(&root);
            } else {
                span.1 = h - 1;
            }
        }
    }

    /// Check `root` as an anchor for a spend in block `height`.
    pub(crate) fn check(
        &self,
        root: &Root,
        height: u64,
        rule: AnchorRule,
    ) -> Result<(), LedgerError> {
        let Some(&(_, last)) = self.span.get(root) else {
            return Err(LedgerError::UnknownAnchor(*root));
        };
        // `last < height` always: only applied blocks are indexed.
        let age = height - last;
        if let Some(max_age) = rule.max_age {
            if age > max_age {
                return Err(LedgerError::AnchorTooOld {
                    anchor: *root,
                    age,
                    max_age,
                });
            }
        }
        Ok(())
    }
}
