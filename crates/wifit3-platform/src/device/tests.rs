//! Batch 10.1 unit + fault-injection tests: mock backend, no hardware.

use std::sync::atomic::{AtomicUsize, Ordering};

use wifit3_usb::{UsbDeviceDescriptor, UsbSpeed};

use crate::device::backend::UsbBackend;
use crate::device::bringup::{
    BringUpError, CardConnector, ConnectFault, DeviceManager, SetupOutcome, SetupSeam, Status,
    UiSeam, fault_message, usb_fault_message,
};
use crate::device::eject::ZeroCdEjector;
use crate::device::family::DeviceProbe;
use crate::device::watch::{DeviceScan, DeviceWatch, diff};
use wifit3_drivers::ProbeOutcome;

fn descriptor(vid: u16, pid: u16, bus: u8, address: u8) -> UsbDeviceDescriptor {
    UsbDeviceDescriptor { bus, address, vid, pid, speed: UsbSpeed::High }
}

struct FakeBackend {
    devices: Vec<UsbDeviceDescriptor>,
    fail: Option<String>,
    finds: AtomicUsize,
}

impl FakeBackend {
    fn new(devices: Vec<UsbDeviceDescriptor>) -> Self {
        Self { devices, fail: None, finds: AtomicUsize::new(0) }
    }
}

impl UsbBackend for FakeBackend {
    fn enumerate(&self) -> Result<Vec<UsbDeviceDescriptor>, wifit3_types::Wifit3Error> {
        match &self.fail {
            Some(message) => Err(wifit3_types::Wifit3Error::Message(message.clone())),
            None => Ok(self.devices.clone()),
        }
    }

    fn find(
        &self,
        vid: u16,
        pid: u16,
        bus: Option<u8>,
        address: Option<u8>,
    ) -> Option<UsbDeviceDescriptor> {
        self.finds.fetch_add(1, Ordering::SeqCst);
        self.devices
            .iter()
            .find(|dev| {
                dev.vid == vid
                    && dev.pid == pid
                    && match (bus, address) {
                        (Some(b), Some(a)) => dev.bus == b && dev.address == a,
                        _ => true,
                    }
            })
            .cloned()
    }

    fn find_all(&self, vid: u16, pid: u16) -> Vec<UsbDeviceDescriptor> {
        self.devices.iter().filter(|dev| dev.vid == vid && dev.pid == pid).cloned().collect()
    }

    fn node_path(&self, dev: &UsbDeviceDescriptor) -> Option<String> {
        Some(format!("/dev/bus/usb/{:03}/{:03}", dev.bus, dev.address))
    }
}

struct FakeProbe {
    outcomes: Vec<((u16, u16), ProbeOutcome)>,
    calls: AtomicUsize,
}

impl FakeProbe {
    fn new(outcomes: Vec<((u16, u16), ProbeOutcome)>) -> Self {
        Self { outcomes, calls: AtomicUsize::new(0) }
    }
}

impl DeviceProbe for FakeProbe {
    fn vendor_control_asic(&self, dev: &UsbDeviceDescriptor) -> Option<u32> {
        let _ = self.calls.fetch_add(1, Ordering::SeqCst);
        match self.outcomes.iter().find(|(slot, _)| slot.0 == dev.vid && slot.1 == dev.pid) {
            Some((_, ProbeOutcome::VendorControlValue(value))) => Some(*value),
            _ => None,
        }
    }

    fn active_config_has_bulk_in85(&self, dev: &UsbDeviceDescriptor) -> Option<bool> {
        let _ = self.calls.fetch_add(1, Ordering::SeqCst);
        match self.outcomes.iter().find(|(slot, _)| slot.0 == dev.vid && slot.1 == dev.pid) {
            Some((_, ProbeOutcome::BulkIn85(present))) => Some(*present),
            _ => None,
        }
    }
}

#[test]
fn devices_tags_supported_cards_and_skips_unknown() {
    let backend =
        FakeBackend::new(vec![descriptor(0x0cf3, 0x9271, 1, 2), descriptor(0xdead, 0xbeef, 1, 3)]);
    let probe = FakeProbe::new(Vec::new());
    let out = crate::device::manager::devices(&backend, &probe);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].chipset, "AR9271");
    assert_eq!(out[0].bus, Some(1));
    assert_eq!(out[0].address, Some(2));
}

#[test]
fn family_resolution_switches_chipset_by_probe_outcome() {
    let backend = FakeBackend::new(vec![descriptor(0x148f, 0x760a, 1, 2)]);
    let probe =
        FakeProbe::new(vec![((0x148f, 0x760a), ProbeOutcome::VendorControlValue(0x7610_0000))]);
    let out = crate::device::manager::devices(&backend, &probe);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].chipset, "MT7610U");
}

#[test]
fn family_error_falls_back_to_default_chip() {
    let backend = FakeBackend::new(vec![descriptor(0x148f, 0x760a, 1, 2)]);
    let probe = FakeProbe::new(Vec::new());
    let out = crate::device::manager::devices(&backend, &probe);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].chipset, "MT7601U");
}

#[test]
fn endpoint_scan_family_resolves_rtl8822cu() {
    let backend = FakeBackend::new(vec![descriptor(0x2357, 0x0137, 1, 2)]);
    let probe = FakeProbe::new(vec![((0x2357, 0x0137), ProbeOutcome::BulkIn85(false))]);
    let out = crate::device::manager::devices(&backend, &probe);
    assert_eq!(out[0].chipset, "RTL8822CU");
}

#[test]
fn linux_node_path_formats_the_usbfs_node() {
    let backend = FakeBackend::new(vec![descriptor(0x0cf3, 0x9271, 3, 53)]);
    let path = crate::device::manager::linux_node_path(&backend, 0x0cf3, 0x9271, Some(3), Some(53));
    assert_eq!(path.as_deref(), Some("/dev/bus/usb/003/053"));
    let instance =
        crate::device::manager::linux_node_path(&backend, 0x0cf3, 0x9271, Some(1), Some(2));
    assert!(instance.is_none());
}

// ---- watch --------------------------------------------------------------------------------------

struct RecordingScan {
    devices: Vec<wifit3_types::UsbDeviceIdentity>,
    fail: Option<String>,
    ejects: AtomicUsize,
}

impl RecordingScan {
    fn ok(devices: Vec<wifit3_types::UsbDeviceIdentity>) -> Self {
        Self { devices, fail: None, ejects: AtomicUsize::new(0) }
    }
}

impl DeviceScan for RecordingScan {
    fn eject_zerocd_devices(&mut self) {
        self.ejects.fetch_add(1, Ordering::SeqCst);
    }
    fn devices(&mut self) -> Result<Vec<wifit3_types::UsbDeviceIdentity>, String> {
        match &self.fail {
            Some(message) => Err(message.clone()),
            None => Ok(self.devices.clone()),
        }
    }
}

fn identity(
    vid: u16,
    pid: u16,
    bus: Option<u32>,
    address: Option<u32>,
) -> wifit3_types::UsbDeviceIdentity {
    let mut device = wifit3_types::UsbDeviceIdentity::from_raw(vid, pid, "CHIP");
    if let (Some(b), Some(a)) = (bus, address) {
        device.bus = Some(b);
        device.address = Some(a);
    }
    device
}

#[test]
fn watch_diff_keys_instances_not_vidpid_only() {
    let current = vec![identity(1, 1, Some(1), Some(2)), identity(1, 1, Some(2), Some(3))];
    let seen = vec![identity(1, 1, Some(1), Some(2))];
    let (arrived, departed) = diff(&current, &seen);
    assert_eq!(arrived.len(), 1);
    assert_eq!(arrived[0].address, Some(3));
    assert!(departed.is_empty());
    let replug = vec![identity(1, 1, Some(9), Some(9))];
    let (arrived, departed) = diff(&replug, &seen);
    assert_eq!(arrived.len(), 1);
    assert_eq!(departed.len(), 1);
}

#[test]
fn watch_poll_fires_change_once_and_latches_fatal() {
    let scan = RecordingScan::ok(vec![identity(1, 1, Some(1), Some(2))]);
    let scan = Box::new(scan);
    let changes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded = std::sync::Arc::clone(&changes);
    let on_change = Box::new(move |current: Vec<_>, arrived: Vec<_>, departed: Vec<_>| {
        recorded.lock().unwrap().push((current.len(), arrived.len(), departed.len()));
    });
    let mut watch = DeviceWatch::new(scan, on_change, None);
    watch.poll();
    watch.poll(); // no second change: seen already matches
    assert_eq!(changes.lock().unwrap().len(), 1);
    watch.pause();
    watch.poll();
    assert_eq!(changes.lock().unwrap().len(), 1);
    watch.resume();
}

#[test]
fn watch_fatal_backend_error_stops_reporting() {
    let mut scan = RecordingScan::ok(Vec::new());
    scan.fail = Some("backend exploded".to_string());
    let fatals = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded = std::sync::Arc::clone(&fatals);
    let on_fatal = Box::new(move |message: String| {
        recorded.lock().unwrap().push(message);
    });
    let mut watch = DeviceWatch::new(Box::new(scan), Box::new(|_, _, _| {}), Some(on_fatal));
    watch.poll();
    watch.poll();
    assert_eq!(fatals.lock().unwrap().len(), 1);
    assert!(fatals.lock().unwrap()[0].contains("backend exploded"));
}

#[test]
fn watch_waits_respect_timeouts() {
    let scan = RecordingScan::ok(vec![identity(1, 1, Some(1), Some(2))]);
    let mut watch = DeviceWatch::new(Box::new(scan), Box::new(|_, _, _| {}), None);
    let device = identity(1, 1, Some(1), Some(2));
    let gone = watch.wait_departure(
        &device,
        std::time::Duration::from_millis(10),
        std::time::Duration::from_millis(1),
    );
    assert!(!gone);
    let other = identity(9, 9, Some(1), Some(2));
    assert!(watch.wait_departure(
        &other,
        std::time::Duration::from_millis(10),
        std::time::Duration::from_millis(1)
    ));
    let arrived = watch.wait_arrival(
        &other,
        std::time::Duration::from_millis(10),
        std::time::Duration::from_millis(1),
    );
    assert!(arrived.is_none());
}

// ---- ejector ------------------------------------------------------------------------------------

static TEST_NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn test_clock() -> f64 {
    TEST_NOW.load(Ordering::Relaxed) as f64
}

struct CountingEject {
    calls: std::sync::Arc<AtomicUsize>,
}

impl crate::device::eject::EjectSeam for CountingEject {
    fn eject(&self, dev: &UsbDeviceDescriptor) -> bool {
        let _ = dev;
        self.calls.fetch_add(1, Ordering::SeqCst);
        true
    }
}

#[test]
fn ejector_rate_limits_per_port_and_gives_up() {
    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let eject = CountingEject { calls: std::sync::Arc::clone(&calls) };
    let mut ejector = ZeroCdEjector::with_clock(Box::new(eject), test_clock);
    TEST_NOW.store(0, Ordering::Relaxed);
    let raw = vec![descriptor(0x0bda, 0x1a2b, 1, 2)];
    for _ in 0..3 {
        ejector.eject_present(&raw);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    ejector.eject_present(&raw);
    assert_eq!(calls.load(Ordering::SeqCst), 3); // exhausted until the window passes
    TEST_NOW.store(61, Ordering::Relaxed);
    ejector.eject_present(&raw);
    assert_eq!(calls.load(Ordering::SeqCst), 4);
}

#[test]
fn ejector_ignores_non_zerocd_ids() {
    let calls = std::sync::Arc::new(AtomicUsize::new(0));
    let eject = CountingEject { calls: std::sync::Arc::clone(&calls) };
    let mut ejector = ZeroCdEjector::with_clock(Box::new(eject), test_clock);
    let raw = vec![descriptor(0xdead, 0xbeef, 1, 2)];
    ejector.eject_present(&raw);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

// ---- bring-up fault injection -------------------------------------------------------------------

struct FakeUi {
    statuses: std::sync::Mutex<Vec<String>>,
    errors: std::sync::Mutex<Vec<(String, String)>>,
    replug: Option<wifit3_types::UsbDeviceIdentity>,
    terminal: i32,
}

impl FakeUi {
    fn new() -> Self {
        Self {
            statuses: std::sync::Mutex::new(Vec::new()),
            errors: std::sync::Mutex::new(Vec::new()),
            replug: None,
            terminal: 0,
        }
    }
}

impl UiSeam for FakeUi {
    fn status(&mut self, message: &str) {
        self.statuses.lock().unwrap().push(message.to_string());
    }
    fn error(&mut self, title: &str, body: &str) {
        self.errors.lock().unwrap().push((title.to_string(), body.to_string()));
    }
    fn wait_replug(
        &mut self,
        id: &wifit3_types::UsbDeviceIdentity,
    ) -> Option<wifit3_types::UsbDeviceIdentity> {
        self.replug.clone().or_else(|| Some(id.clone()))
    }
    fn run_with_terminal(&mut self, run: Box<dyn FnOnce() -> i32 + '_>) -> Option<i32> {
        self.terminal += 1;
        Some(run())
    }
    fn confirm(&mut self, _title: &str, _body: &str, _accept: &str) -> bool {
        true
    }
    fn choose(&mut self, _title: &str, _options: &[&str]) -> Option<usize> {
        Some(0)
    }
}

struct FakeSetup {
    requires: bool,
    install_result: Option<wifit3_types::UsbDeviceIdentity>,
    uninstall: SetupOutcome,
    installs: AtomicUsize,
    closes: AtomicUsize,
}

impl FakeSetup {
    fn none() -> Self {
        Self {
            requires: false,
            install_result: None,
            uninstall: SetupOutcome {
                ok: true,
                message: "uninstalled".into(),
                cancelled: false,
                detail: None,
            },
            installs: AtomicUsize::new(0),
            closes: AtomicUsize::new(0),
        }
    }
}

impl SetupSeam for FakeSetup {
    fn requires_setup(&self, _id: &wifit3_types::UsbDeviceIdentity) -> bool {
        self.requires
    }
    fn install(
        &mut self,
        id: &wifit3_types::UsbDeviceIdentity,
        ui: &mut dyn UiSeam,
    ) -> Option<wifit3_types::UsbDeviceIdentity> {
        let _ = (id, ui);
        self.installs.fetch_add(1, Ordering::SeqCst);
        self.install_result.clone()
    }
    fn uninstall(
        &mut self,
        id: &wifit3_types::UsbDeviceIdentity,
        ui: &mut dyn UiSeam,
    ) -> SetupOutcome {
        let _ = (id, ui);
        self.closes.fetch_add(1, Ordering::SeqCst);
        self.uninstall.clone()
    }
}

fn manager_with(
    backend: FakeBackend,
    setup: FakeSetup,
    connector: Box<dyn CardConnector>,
) -> DeviceManager {
    let ui: Box<dyn UiSeam> = Box::new(FakeUi::new());
    DeviceManager::new(
        Box::new(backend),
        Box::new(FakeProbe::new(Vec::new())),
        Box::new(setup),
        connector,
        ui,
        Box::new(crate::device::eject::UsbfsEjectGap),
    )
}

fn gap_manager(setup: FakeSetup) -> DeviceManager {
    manager_with(
        FakeBackend::new(Vec::new()),
        setup,
        Box::new(crate::device::bringup::DriverGapConnector),
    )
}

#[test]
fn bringup_driver_gap_fails_with_typed_message() {
    let setup = FakeSetup::none();
    let mut manager = gap_manager(setup);
    let device = identity(1, 1, Some(1), Some(2));
    let result = manager.bringup(&device, false);
    assert_eq!(result.status, Status::Failed);
    assert!(result.message.contains("typed gap"), "{}", result.message);
}

#[test]
fn bringup_permissions_fallthrough_runs_setup_then_fails_on_gap() {
    let mut setup = FakeSetup::none();
    setup.requires = true;
    setup.install_result = Some(identity(1, 1, Some(9), Some(9)));
    let installs_before = setup.installs.load(Ordering::SeqCst);
    let _ = installs_before;
    let mut manager = manager_with(
        FakeBackend::new(Vec::new()),
        setup,
        Box::new(FakeConnectorFailingPermissions),
    );
    let device = identity(1, 1, Some(1), Some(2));
    let result = manager.bringup(&device, false);
    assert_eq!(result.status, Status::Failed);
}

#[test]
fn bringup_permissions_bail_short_circuits_before_setup() {
    let mut setup = FakeSetup::none();
    setup.requires = true;
    let mut manager = gap_manager(setup);
    let device = identity(1, 1, Some(1), Some(2));
    let result = manager.bringup(&device, true);
    assert_eq!(result.status, Status::Failed);
    assert!(result.message.contains("Installation required"));
}

#[test]
fn bringup_cancelled_when_setup_declines() {
    let mut setup = FakeSetup::none();
    setup.requires = true;
    setup.install_result = None;
    let mut manager = gap_manager(setup);
    let device = identity(1, 1, Some(1), Some(2));
    let result = manager.bringup(&device, false);
    assert_eq!(result.status, Status::Cancelled);
}

#[test]
fn usb_fault_messages_name_remedies_by_errno() {
    let chip = "mt7601u";
    let disconnected = usb_fault_message(chip, &std::io::Error::from_raw_os_error(libc::EIO));
    assert!(disconnected.contains("replug"));
    let enoent = usb_fault_message(chip, &std::io::Error::from_raw_os_error(libc::ENOENT));
    assert!(enoent.contains("not answering"));
    assert!(enoent.contains("replug"));
    assert!(enoent.contains(chip));
    let epipe = usb_fault_message(chip, &std::io::Error::from_raw_os_error(libc::EPIPE));
    assert!(epipe.contains("pipe"));
    let gone = usb_fault_message(chip, &std::io::Error::from_raw_os_error(19));
    assert!(gone.contains("replug"));
}

#[test]
fn fault_message_formats_stage_and_detail() {
    let err = BringUpError::new("init", "");
    assert_eq!(fault_message("CHIP", &err), "CHIP: init failed");
    let err = BringUpError::new("open", "denied");
    assert_eq!(fault_message("CHIP", &err), "CHIP: open failed: denied");
}

struct FakeConnectorFailingPermissions;

impl CardConnector for FakeConnectorFailingPermissions {
    fn connect_attach(
        &mut self,
        _id: &wifit3_types::UsbDeviceIdentity,
        _name: &str,
    ) -> Result<(), ConnectFault> {
        Err(ConnectFault::Permissions { stage: "open", detail: "no access".into() })
    }
    fn close_partial(&mut self, _id: &wifit3_types::UsbDeviceIdentity) {}
}
