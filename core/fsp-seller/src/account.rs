//! What a route owes and has paid (Appendix G.7).
//!
//! A seller charges for every RELAY cell it forwards or consumes on a
//! route, in either direction. Prices are quoted per gibibyte and a cell
//! counts as 1,024 bytes, so a gibibyte is 2^20 cells. Amounts are kept in
//! units of 2^-20 of a base unit of the token, so that the price of one
//! cell is a whole number.

/// The account of one route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    relay_price: u64,
    proxy_price: u64,
    credit_limit: u32,
    /// Cells carried.
    cells: u64,
    /// Charged so far, in 2^-20 base units.
    charged: u128,
    /// Expected value of tickets accepted, in 2^-20 base units.
    paid: u128,
}

impl Account {
    /// Opens an account at the given prices, in base units per gibibyte,
    /// with a credit limit in cells.
    pub fn new(relay_price: u64, proxy_price: u64, credit_limit: u32) -> Self {
        Self {
            relay_price,
            proxy_price,
            credit_limit,
            cells: 0,
            charged: 0,
            paid: 0,
        }
    }

    /// Charges one cell. Cells that carry a proxy stream are charged at
    /// the proxy price and all others at the relay price.
    pub fn charge(&mut self, proxy: bool) {
        self.cells += 1;
        self.charged += if proxy {
            self.proxy_price
        } else {
            self.relay_price
        } as u128;
    }

    /// Credits the expected value of an accepted ticket, in base units.
    pub fn pay(&mut self, expected_value: u64) {
        self.paid += (expected_value as u128) << 20;
    }

    /// Whether the route has been carried further beyond what it has paid
    /// for than the credit limit allows. The limit is a number of cells,
    /// valued at the dearer of the two prices.
    pub fn over_limit(&self) -> bool {
        let allowance = self.credit_limit as u128 * self.relay_price.max(self.proxy_price) as u128;
        self.charged > self.paid + allowance
    }

    /// Cells carried.
    pub fn cells(&self) -> u64 {
        self.cells
    }

    /// Charged so far, in base units, rounded down.
    pub fn charged(&self) -> u64 {
        (self.charged >> 20) as u64
    }

    /// Expected value of tickets accepted, in base units.
    pub fn paid(&self) -> u64 {
        (self.paid >> 20) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gibibyte_costs_the_quoted_price() {
        let mut a = Account::new(1_000, 3_000, 0);
        for _ in 0..(1 << 20) {
            a.charge(false);
        }
        assert_eq!(a.charged(), 1_000);
        assert_eq!(a.cells(), 1 << 20);
    }

    #[test]
    fn credit_limit_and_payment() {
        let mut a = Account::new(1 << 20, 1 << 20, 10); // one base unit per cell
        for _ in 0..10 {
            a.charge(false);
            assert!(!a.over_limit());
        }
        a.charge(true);
        assert!(a.over_limit());
        a.pay(1);
        assert!(!a.over_limit());
        assert_eq!(a.paid(), 1);
    }

    #[test]
    fn a_free_seller_is_never_owed() {
        let mut a = Account::new(0, 0, 0);
        for _ in 0..1000 {
            a.charge(true);
        }
        assert!(!a.over_limit());
    }
}
