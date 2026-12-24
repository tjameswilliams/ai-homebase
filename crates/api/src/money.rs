//! Exact decimal amounts for money and prices.
//!
//! Providers report balances as strings, floats, cents and ten-thousandths of
//! a dollar. Doing arithmetic on those as floats produces figures such as
//! 12.340000000000002, so amounts are held as whole billionths instead.

use std::fmt;
use std::str::FromStr;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Digits kept after the decimal point.
const SCALE: u32 = 9;
const ONE: i128 = 10i128.pow(SCALE);

/// A decimal number with nine places, serialised as a string such as
/// `"12.34"`. Accepts a JSON or TOML number as well when read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Decimal(i128);

impl Decimal {
    pub const ZERO: Decimal = Decimal(0);

    pub fn from_int(value: i64) -> Self {
        Decimal(i128::from(value) * ONE)
    }

    /// The amount in billionths, for storage. `None` when it does not fit.
    pub fn to_nanos(self) -> Option<i64> {
        i64::try_from(self.0).ok()
    }

    pub fn from_nanos(nanos: i64) -> Self {
        Decimal(i128::from(nanos))
    }

    pub fn is_zero(self) -> bool {
        self.0 == 0
    }

    pub fn is_negative(self) -> bool {
        self.0 < 0
    }

    pub fn checked_add(self, other: Decimal) -> Option<Decimal> {
        self.0.checked_add(other.0).map(Decimal)
    }

    pub fn checked_sub(self, other: Decimal) -> Option<Decimal> {
        self.0.checked_sub(other.0).map(Decimal)
    }

    /// The product, rounded to the nearest billionth.
    pub fn checked_mul(self, other: Decimal) -> Option<Decimal> {
        let product = self.0.checked_mul(other.0)?;
        Some(Decimal(div_round(product, ONE)))
    }

    /// The cost of `tokens` at this price per million tokens.
    pub fn per_million(self, tokens: u64) -> Option<Decimal> {
        self.for_each(1_000_000, tokens)
    }

    /// The cost of `count` at this price for every `unit` of them, rounded
    /// to the nearest billionth: a price per minute, `unit` 60 000, costs a
    /// count of milliseconds.
    pub fn for_each(self, unit: u64, count: u64) -> Option<Decimal> {
        let product = self.0.checked_mul(i128::from(count))?;
        Some(Decimal(div_round(product, i128::from(unit.max(1)))))
    }

    /// Written with exactly `places` decimals, rounded half away from zero.
    pub fn rounded(self, places: u32) -> String {
        let places = places.min(SCALE);
        let unit = 10i128.pow(SCALE - places);
        let scaled = div_round(self.0, unit);
        let sign = if scaled < 0 { "-" } else { "" };
        let scaled = scaled.unsigned_abs();
        let whole = scaled / 10u128.pow(places);
        if places == 0 {
            return format!("{sign}{whole}");
        }
        let fraction = scaled % 10u128.pow(places);
        format!("{sign}{whole}.{fraction:0width$}", width = places as usize)
    }
}

fn div_round(value: i128, by: i128) -> i128 {
    let half = by / 2;
    if value >= 0 {
        (value + half) / by
    } else {
        (value - half) / by
    }
}

/// The shortest exact form: `12`, `12.5`, `0.000001`.
impl fmt::Display for Decimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.0 < 0 { "-" } else { "" };
        let value = self.0.unsigned_abs();
        let whole = value / ONE.unsigned_abs();
        let fraction = value % ONE.unsigned_abs();
        if fraction == 0 {
            return write!(f, "{sign}{whole}");
        }
        let digits = format!("{fraction:09}");
        write!(f, "{sign}{whole}.{}", digits.trim_end_matches('0'))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseDecimalError;

impl fmt::Display for ParseDecimalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a decimal number (expected digits with an optional decimal point)")
    }
}

impl std::error::Error for ParseDecimalError {}

impl FromStr for Decimal {
    type Err = ParseDecimalError;

    /// Plain decimal notation, with an optional sign and an optional
    /// exponent (floats written by a provider may carry one). Digits beyond
    /// the ninth decimal place are rounded.
    fn from_str(s: &str) -> Result<Self, ParseDecimalError> {
        let s = s.trim();
        let (mantissa, exponent) = match s.find(['e', 'E']) {
            Some(at) => {
                let exponent: i32 = s[at + 1..].parse().map_err(|_| ParseDecimalError)?;
                (&s[..at], exponent)
            }
            None => (s, 0),
        };
        let (negative, digits) = match mantissa.as_bytes().first() {
            Some(b'-') => (true, &mantissa[1..]),
            Some(b'+') => (false, &mantissa[1..]),
            _ => (false, mantissa),
        };
        let (whole, fraction) = digits.split_once('.').unwrap_or((digits, ""));
        if whole.is_empty() && fraction.is_empty() {
            return Err(ParseDecimalError);
        }
        if !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
        {
            return Err(ParseDecimalError);
        }
        if !(-30..=30).contains(&exponent) || whole.len() + fraction.len() > 60 {
            return Err(ParseDecimalError);
        }
        // All digits as one integer, then move the point.
        let mut value: i128 = 0;
        for b in whole.bytes().chain(fraction.bytes()) {
            value = value
                .checked_mul(10)
                .and_then(|v| v.checked_add(i128::from(b - b'0')))
                .ok_or(ParseDecimalError)?;
        }
        let shift = SCALE as i32 - fraction.len() as i32 + exponent;
        let value = if shift >= 0 {
            value
                .checked_mul(10i128.checked_pow(shift as u32).ok_or(ParseDecimalError)?)
                .ok_or(ParseDecimalError)?
        } else {
            match 10i128.checked_pow((-shift) as u32) {
                Some(by) => div_round(value, by),
                None => 0,
            }
        };
        Ok(Decimal(if negative { -value } else { value }))
    }
}

impl Serialize for Decimal {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Decimal {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Number;
        impl Visitor<'_> for Number {
            type Value = Decimal;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a decimal number, as a number or a string")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Decimal, E> {
                v.parse().map_err(E::custom)
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Decimal, E> {
                Ok(Decimal::from_int(v))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Decimal, E> {
                i64::try_from(v)
                    .map(Decimal::from_int)
                    .map_err(|_| E::custom("number out of range"))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> Result<Decimal, E> {
                if !v.is_finite() {
                    return Err(E::custom("not a finite number"));
                }
                // The shortest text that reads back as the same float is the
                // number as it was written.
                v.to_string().parse().map_err(E::custom)
            }
        }
        deserializer.deserialize_any(Number)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Decimal {
        s.parse().unwrap()
    }

    #[test]
    fn reads_and_writes_decimals_exactly() {
        for text in ["0", "12", "12.5", "0.000001", "-3.07", "49.58894", "110"] {
            assert_eq!(d(text).to_string(), text);
        }
        assert_eq!(d("110.00").to_string(), "110");
        assert_eq!(d("+1.50").to_string(), "1.5");
        assert_eq!(d(".5").to_string(), "0.5");
        assert_eq!(d("5.").to_string(), "5");
        assert_eq!(d("1e-7").to_string(), "0.0000001");
        assert_eq!(d("2.5E2").to_string(), "250");
        // Beyond nine places the value is rounded, not refused.
        assert_eq!(d("0.1234567895").to_string(), "0.12345679");
        for bad in [
            "", ".", "-", "1,5", "abc", "1.2.3", "0x10", "1e", "NaN", "1e99",
        ] {
            assert!(bad.parse::<Decimal>().is_err(), "{bad:?} should not parse");
        }
    }

    #[test]
    fn arithmetic_does_not_drift() {
        assert_eq!(
            d("12.34").checked_sub(d("0.01")).unwrap().to_string(),
            "12.33"
        );
        assert_eq!(d("0.1").checked_add(d("0.2")).unwrap(), d("0.3"));
        assert_eq!(
            d("123456").checked_mul(d("0.0001")).unwrap().to_string(),
            "12.3456"
        );
        // 1,234,567 tokens at 0.27 per million.
        assert_eq!(
            d("0.27").per_million(1_234_567).unwrap().to_string(),
            "0.33333309"
        );
        assert_eq!(d("3").per_million(0).unwrap(), Decimal::ZERO);
        // 90.5 seconds at 0.006 a minute; 3 images at 0.04 each.
        assert_eq!(
            d("0.006").for_each(60_000, 90_500).unwrap().to_string(),
            "0.00905"
        );
        assert_eq!(d("0.04").for_each(1, 3).unwrap(), d("0.12"));
        assert!(d("-1").is_negative() && !d("0").is_negative());
        assert_eq!(d("0.00042").to_nanos(), Some(420_000));
        assert_eq!(Decimal::from_nanos(420_000), d("0.00042"));
        assert_eq!(d("99999999999").to_nanos(), None);
    }

    #[test]
    fn rounds_for_display() {
        assert_eq!(d("12.345").rounded(2), "12.35");
        assert_eq!(d("-12.345").rounded(2), "-12.35");
        assert_eq!(d("12").rounded(2), "12.00");
        assert_eq!(d("0.004").rounded(2), "0.00");
        assert_eq!(d("-0.004").rounded(2), "0.00");
        assert_eq!(d("12.5").rounded(0), "13");
        assert_eq!(d("0.33333309").rounded(4), "0.3333");
    }

    #[test]
    fn serde_takes_numbers_and_strings_and_writes_strings() {
        assert_eq!(
            serde_json::from_str::<Decimal>("\"110.00\"").unwrap(),
            d("110")
        );
        assert_eq!(
            serde_json::from_str::<Decimal>("49.58894").unwrap(),
            d("49.58894")
        );
        assert_eq!(serde_json::from_str::<Decimal>("7").unwrap(), d("7"));
        assert_eq!(serde_json::from_str::<Decimal>("-7").unwrap(), d("-7"));
        assert_eq!(serde_json::to_string(&d("0.27")).unwrap(), "\"0.27\"");
        assert!(serde_json::from_str::<Decimal>("true").is_err());
    }
}
