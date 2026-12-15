//! Windows power and network-change notifications for the sync loop.
//!
//! The callbacks registered here run on arbitrary system threads and must stay
//! short and non-blocking. They only set bits in a shared doorbell and, when
//! the doorbell was previously clear, enqueue a single coalesced
//! [`Command::SystemEvent`] on the unbounded command channel. All draining,
//! generation bumps and reconnects happen in the sync loop itself.

use std::ffi::c_void;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc;

use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
    NotifyIpInterfaceChange, NotifyUnicastIpAddressChange,
};
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

use crate::sync::Command;

/// A network interface or address changed (address added/removed, link up/down).
pub const NETWORK: u8 = 1;
/// The system is suspending.
pub const SUSPEND: u8 = 2;
/// The system resumed from suspend.
pub const RESUME: u8 = 4;

pub type Doorbell = Arc<AtomicU8>;

/// Creates an idle coalescing doorbell shared by the SCM handler, the network
/// watcher callbacks and [`crate::sync::Control`].
pub fn doorbell() -> Doorbell {
    Arc::new(AtomicU8::new(0))
}

/// Records `bits` in the doorbell and enqueues one [`Command::SystemEvent`]
/// only if the doorbell was clear before. Sending on the unbounded channel
/// never blocks; a disconnected receiver is ignored.
pub fn signal(doorbell: &AtomicU8, tx: &mpsc::Sender<Command>, bits: u8) {
    if bits == 0 {
        return;
    }
    if doorbell.fetch_or(bits, Ordering::SeqCst) == 0 {
        let _ = tx.send(Command::SystemEvent);
    }
}

struct CallbackContext {
    doorbell: Doorbell,
    tx: mpsc::Sender<Command>,
}

/// RAII registration of Windows IP interface and unicast address change
/// notifications. Dropping it cancels both registrations; `CancelMibChangeNotify2`
/// waits for in-flight callbacks, and the callback context is kept alive until
/// after cancellation, so no callback can touch freed state.
///
/// Registration failures are returned as messages (never fatal): the sync
/// loop still polls normally without notifications.
pub struct NetworkWatcher {
    handles: Vec<HANDLE>,
    ctx: Arc<CallbackContext>,
}

impl NetworkWatcher {
    pub fn register(doorbell: Doorbell, tx: mpsc::Sender<Command>) -> (Self, Vec<String>) {
        let ctx = Arc::new(CallbackContext { doorbell, tx });
        let context = Arc::as_ptr(&ctx).cast::<c_void>();
        let mut handles = Vec::new();
        let mut errors = Vec::new();

        let mut interface: HANDLE = ptr::null_mut();
        let rc = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(on_interface_change),
                context,
                false,
                &mut interface,
            )
        };
        if rc == NO_ERROR && !interface.is_null() {
            handles.push(interface);
        } else {
            errors.push(format!("NotifyIpInterfaceChange failed (error {rc})"));
        }

        let mut unicast: HANDLE = ptr::null_mut();
        let rc = unsafe {
            NotifyUnicastIpAddressChange(
                AF_UNSPEC,
                Some(on_address_change),
                context,
                false,
                &mut unicast,
            )
        };
        if rc == NO_ERROR && !unicast.is_null() {
            handles.push(unicast);
        } else {
            errors.push(format!("NotifyUnicastIpAddressChange failed (error {rc})"));
        }

        (Self { handles, ctx }, errors)
    }

    fn cancel_all(&mut self, mut cancel: impl FnMut(HANDLE) -> u32) -> bool {
        let mut cancelled = true;
        for handle in self.handles.drain(..) {
            // Still cancel the other registration if the first one fails.
            cancelled &= cancel(handle) == NO_ERROR;
        }
        cancelled
    }

    /// Number of active Windows notifications (0..=2), used by tests.
    #[cfg(test)]
    pub(crate) fn registered(&self) -> usize {
        self.handles.len()
    }
}

impl Drop for NetworkWatcher {
    fn drop(&mut self) {
        // Successful cancellation waits for callbacks. On failure Windows
        // may still call us with the raw context pointer, so retain one
        // reference for the process lifetime rather than free it on shutdown.
        if !self.cancel_all(|handle| unsafe { CancelMibChangeNotify2(handle) }) {
            std::mem::forget(Arc::clone(&self.ctx));
        }
    }
}

unsafe extern "system" fn on_interface_change(
    callercontext: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _notificationtype: MIB_NOTIFICATION_TYPE,
) {
    if callercontext.is_null() {
        return;
    }
    // SAFETY: `callercontext` is the `Arc<CallbackContext>` pointer owned by
    // the watcher for the whole lifetime of the registration.
    let ctx = unsafe { &*callercontext.cast::<CallbackContext>() };
    signal(&ctx.doorbell, &ctx.tx, NETWORK);
}

unsafe extern "system" fn on_address_change(
    callercontext: *const c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    _notificationtype: MIB_NOTIFICATION_TYPE,
) {
    if callercontext.is_null() {
        return;
    }
    // SAFETY: see `on_interface_change`.
    let ctx = unsafe { &*callercontext.cast::<CallbackContext>() };
    signal(&ctx.doorbell, &ctx.tx, NETWORK);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn repeated_events_coalesce_into_one_wake_and_combined_flags() {
        let (tx, rx) = mpsc::channel();
        let doorbell = doorbell();

        signal(&doorbell, &tx, NETWORK);
        signal(&doorbell, &tx, NETWORK);
        signal(&doorbell, &tx, SUSPEND);
        signal(&doorbell, &tx, RESUME);

        assert_eq!(doorbell.load(Ordering::SeqCst), NETWORK | SUSPEND | RESUME);
        assert!(matches!(rx.try_recv(), Ok(Command::SystemEvent)));
        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
    }

    #[test]
    fn event_after_drain_wakes_again() {
        let (tx, rx) = mpsc::channel();
        let doorbell = doorbell();
        signal(&doorbell, &tx, NETWORK);
        assert!(matches!(rx.try_recv(), Ok(Command::SystemEvent)));
        // The sync loop drains the doorbell before waiting again.
        doorbell.swap(0, Ordering::SeqCst);
        signal(&doorbell, &tx, NETWORK);
        assert!(matches!(rx.try_recv(), Ok(Command::SystemEvent)));
    }

    #[test]
    fn send_to_disconnected_receiver_is_harmless() {
        let (tx, rx) = mpsc::channel();
        drop(rx);
        let doorbell = doorbell();
        signal(&doorbell, &tx, SUSPEND);
        assert_eq!(doorbell.load(Ordering::SeqCst), SUSPEND);
        // A second signal must still not panic or block.
        signal(&doorbell, &tx, RESUME);
        assert_eq!(doorbell.load(Ordering::SeqCst), SUSPEND | RESUME);
    }

    #[test]
    fn zero_bits_is_a_noop() {
        let (tx, rx) = mpsc::channel();
        let doorbell = doorbell();
        signal(&doorbell, &tx, 0);
        assert_eq!(doorbell.load(Ordering::SeqCst), 0);
        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
    }

    #[test]
    fn failed_cancellation_is_not_masked_by_the_other_registration() {
        let (tx, _rx) = mpsc::channel();
        let mut watcher = NetworkWatcher {
            handles: vec![ptr::null_mut(); 2],
            ctx: Arc::new(CallbackContext { doorbell: doorbell(), tx }),
        };
        let mut calls = 0;
        let cancelled = watcher.cancel_all(|_| {
            calls += 1;
            if calls == 1 { 1 } else { NO_ERROR }
        });
        assert_eq!(calls, 2);
        assert!(!cancelled);
    }

    #[test]
    fn watcher_registers_and_cancels_safely() {
        let (tx, _rx) = mpsc::channel();
        let (watcher, errors) = NetworkWatcher::register(doorbell(), tx);
        assert!(
            errors.is_empty(),
            "notification registration failed: {errors:?}"
        );
        assert_eq!(watcher.registered(), 2);
        drop(watcher);
        // Dropping cancelled both registrations without invoking a callback.
        std::thread::sleep(Duration::from_millis(20));
    }
}
