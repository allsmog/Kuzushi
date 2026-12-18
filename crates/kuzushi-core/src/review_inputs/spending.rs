//! Recorded spending from provider receipts (KZ-25).
//!
//! Money is an integer amount of minor units with an explicit currency and
//! scale. Receipts are de-duplicated by provider and receipt id; an identical
//! repeat is one charge, a differing repeat is a conflict. An unpriced
//! receipt keeps the overall state unknown, and the priced subtotal is shown
//! as partial. No receipts means nothing was recorded, not a real zero.
use super::digest::SAFE_INTEGER_MAX;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MinorAmount {
    pub units: u64,
    pub currency: String,
    /// Decimal places represented by one unit, such as 2 for cents.
    pub scale: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UsageReceipt {
    pub provider: String,
    pub receipt: String,
    /// `None` when no price was recorded for this usage.
    pub amount: Option<MinorAmount>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CurrencyTotal {
    pub currency: String,
    pub scale: u8,
    pub units: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SpendState {
    NotRecorded,
    Known,
    /// At least one receipt has no price; totals are partial.
    PriceUnknown,
    /// A receipt id repeats with different content, or a total overflowed.
    Conflicting,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpendingSummary {
    pub state: SpendState,
    pub receipts: usize,
    pub duplicate_deliveries: usize,
    pub totals: Vec<CurrencyTotal>,
    pub unpriced: Vec<String>,
    pub conflicting: Vec<String>,
}

/// Summarize recorded receipts. Reads no live price and never estimates one.
pub fn summarize_spending(receipts: &[UsageReceipt]) -> SpendingSummary {
    let (unique, conflicting) = unique_receipts(receipts);
    let unpriced = unique
        .values()
        .filter(|receipt| receipt.amount.is_none())
        .map(|receipt| receipt_label(receipt))
        .collect::<Vec<_>>();
    let totals = currency_totals(unique.values().copied());
    let overflowed = totals.is_none();
    let kept_deliveries = receipts
        .iter()
        .filter(|receipt| unique.contains_key(&receipt_key(receipt)))
        .count();
    SpendingSummary {
        state: spend_state(unique.len(), &unpriced, &conflicting, overflowed),
        receipts: unique.len(),
        duplicate_deliveries: kept_deliveries.saturating_sub(unique.len()),
        totals: totals.unwrap_or_default(),
        unpriced,
        conflicting,
    }
}

type ReceiptKey<'a> = (&'a str, &'a str);

fn receipt_key(receipt: &UsageReceipt) -> ReceiptKey<'_> {
    (receipt.provider.as_str(), receipt.receipt.as_str())
}

/// Identical repeats collapse; every copy of a conflicting id is dropped
/// from the totals and listed.
fn unique_receipts(
    receipts: &[UsageReceipt],
) -> (BTreeMap<ReceiptKey<'_>, &UsageReceipt>, Vec<String>) {
    let mut unique = BTreeMap::new();
    let mut conflicting = BTreeSet::new();
    for receipt in receipts {
        let key = receipt_key(receipt);
        let previous = unique.insert(key, receipt);
        if previous.is_some_and(|previous| previous != receipt) {
            conflicting.insert(key);
        }
    }
    for key in &conflicting {
        unique.remove(key);
    }
    let labels = conflicting
        .iter()
        .map(|(provider, id)| format!("{provider}:{id}"))
        .collect();
    (unique, labels)
}

fn receipt_label(receipt: &UsageReceipt) -> String {
    format!("{}:{}", receipt.provider, receipt.receipt)
}

/// Sum per (currency, scale). `None` when any total leaves the safe range.
fn currency_totals<'a>(
    receipts: impl Iterator<Item = &'a UsageReceipt>,
) -> Option<Vec<CurrencyTotal>> {
    let mut totals = BTreeMap::<(String, u8), u64>::new();
    for amount in receipts.filter_map(|receipt| receipt.amount.as_ref()) {
        let total = totals
            .entry((amount.currency.clone(), amount.scale))
            .or_default();
        *total = total
            .checked_add(amount.units)
            .filter(|sum| *sum <= SAFE_INTEGER_MAX)?;
    }
    Some(
        totals
            .into_iter()
            .map(|((currency, scale), units)| CurrencyTotal {
                currency,
                scale,
                units,
            })
            .collect(),
    )
}

fn spend_state(
    receipts: usize,
    unpriced: &[String],
    conflicting: &[String],
    overflowed: bool,
) -> SpendState {
    match (
        receipts + conflicting.len(),
        conflicting.is_empty() && !overflowed,
    ) {
        (0, _) => SpendState::NotRecorded,
        (_, false) => SpendState::Conflicting,
        _ if !unpriced.is_empty() => SpendState::PriceUnknown,
        _ => SpendState::Known,
    }
}
