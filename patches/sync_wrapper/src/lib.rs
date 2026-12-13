//! A small stand-in for the `sync_wrapper` crate, written for this
//! workspace so the dependency graph carries no Apache-2.0-only licence.
//!
//! `SyncWrapper<T>` only gives access to its value through `&mut self`
//! (or by value). A shared reference to the wrapper therefore cannot reach
//! the value at all, which makes sharing `&SyncWrapper<T>` between threads
//! harmless whatever `T` is.

#![no_std]

use core::fmt;
use core::pin::Pin;

/// Holds a value and exposes it only through exclusive access.
#[repr(transparent)]
pub struct SyncWrapper<T: ?Sized>(T);

impl<T> SyncWrapper<T> {
    /// Wraps a value.
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    /// Returns the wrapped value.
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T: ?Sized> SyncWrapper<T> {
    /// Exclusive access to the value.
    pub fn get_mut(&mut self) -> &mut T {
        &mut self.0
    }

    /// Pinned exclusive access to the value (the pin is structural).
    pub fn get_pin_mut(self: Pin<&mut Self>) -> Pin<&mut T> {
        // SAFETY: the value is never moved out of a pinned wrapper; the
        // only way to move it is `into_inner`, which needs `Self` by value
        // and so cannot be called through a `Pin<&mut Self>`.
        unsafe { self.map_unchecked_mut(|w| &mut w.0) }
    }
}

// SAFETY: `&SyncWrapper<T>` gives no access to `T` at all, so sharing it
// across threads cannot cause a data race on `T`.
unsafe impl<T: ?Sized> Sync for SyncWrapper<T> {}

impl<T: ?Sized> fmt::Debug for SyncWrapper<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SyncWrapper")
    }
}

impl<T: Default> Default for SyncWrapper<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T> From<T> for SyncWrapper<T> {
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

#[cfg(test)]
mod tests {
    use super::SyncWrapper;
    use core::cell::Cell;

    fn needs_sync<T: Sync>(_: &T) {}

    #[test]
    fn cell_becomes_sync() {
        let mut w = SyncWrapper::new(Cell::new(1));
        needs_sync(&w);
        w.get_mut().set(2);
        assert_eq!(w.into_inner().get(), 2);
    }
}
