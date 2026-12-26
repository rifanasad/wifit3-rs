//! `UsbDeviceIdentity` (baseline `DeviceID`): one VID:PID a driver claims.

use std::fmt;

use crate::newtypes::{UsbPid, UsbVid};

/// Maximum display width of a product model name (baseline `NAME_MAX`).
pub const NAME_MAX: usize = 16;

/// One retail product name; `model` is the bare model (e.g. `AWUS036NHA`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ProductName {
    pub brand: String,
    pub model: String,
}

impl ProductName {
    pub fn new(brand: impl Into<String>, model: impl Into<String>) -> Self {
        Self { brand: brand.into(), model: model.into() }
    }
}

impl fmt::Display for ProductName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.model == self.brand {
            f.write_str(&self.brand)
        } else {
            write!(f, "{} {}", self.brand, self.model)
        }
    }
}

/// One VID:PID a driver claims.
///
/// `products` is empty (chipset only), one product, or several told apart by
/// the MAC's OUI. `bus`/`address` distinguish a live device from a catalog row.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UsbDeviceIdentity {
    pub vid: UsbVid,
    pub pid: UsbPid,
    pub chipset: String,
    pub products: Vec<ProductName>,
    pub bus: Option<u32>,
    pub address: Option<u32>,
}

/// Baseline class name and plan §22.4 name.
pub type DeviceID = UsbDeviceIdentity;

impl UsbDeviceIdentity {
    pub fn new(vid: UsbVid, pid: UsbPid, chipset: impl Into<String>) -> Self {
        Self {
            vid,
            pid,
            chipset: chipset.into(),
            products: Vec::new(),
            bus: None,
            address: None,
        }
    }

    pub fn from_raw(vid: u16, pid: u16, chipset: impl Into<String>) -> Self {
        Self::new(UsbVid::new(vid), UsbPid::new(pid), chipset)
    }

    pub fn with_products(mut self, products: Vec<ProductName>) -> Self {
        self.products = products;
        self
    }

    pub fn with_location(mut self, bus: u32, address: u32) -> Self {
        self.bus = Some(bus);
        self.address = Some(address);
        self
    }

    /// Identity of one physical card on the bus.
    pub fn instance_key(&self) -> (UsbVid, UsbPid, Option<u32>, Option<u32>) {
        (self.vid, self.pid, self.bus, self.address)
    }

    /// `"Brand Model / Brand Model"`, or `""` when chipset only.
    /// A product whose model is the chipset shows its brand alone.
    pub fn product_names(&self) -> String {
        let mut names = Vec::with_capacity(self.products.len());
        for product in &self.products {
            if product.model == self.chipset {
                names.push(product.brand.clone());
            } else {
                names.push(format!("{} {}", product.brand, product.model));
            }
        }
        names.join(" / ")
    }

    /// `"CHIPSET (product_names)"`, or `"CHIPSET"`.
    pub fn description(&self) -> String {
        if self.products.is_empty() {
            return self.chipset.clone();
        }
        format!("{} ({})", self.chipset, self.product_names())
    }
}
