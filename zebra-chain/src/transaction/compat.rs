//! Conversions between Zebra and `zcash_primitives` transaction types.

use zcash_protocol::value::Zatoshis;

use zcash_primitives::transaction::{
    self as zp_tx,
    bytes::{PqOutputBytes, TransparentOutPointBytes, TransparentOutputBytes},
};

use crate::{
    amount::Amount,
    block,
    serialization::SerializationError,
    transaction::{self, LockTime},
    transparent::{self, OutPoint, Script},
};

// ── Transparent Input ────────────────────────────────────────────────

/// Transparent input as encoded, shared by the V1-V6 and V7 wire layouts
#[allow(missing_docs)]
#[derive(Clone, Copy, Debug)]
pub struct TransparentInput<'a> {
    pub prevout: &'a TransparentOutPointBytes,
    pub script_sig: &'a [u8],
    pub sequence: u32,
}

impl TransparentInput<'_> {
    /// Returns `true` for a coinbase input, which has a null prevout.
    pub fn has_null_prevout(&self) -> bool {
        is_null_prevout(self.prevout)
    }

    /// Outpoint this input spends, as a Zebra type
    pub fn outpoint(&self) -> OutPoint {
        outpoint_from_bytes(self.prevout)
    }
}

/// Returns `true` for the prevout of a coinbase input: an all-zero hash and index `u32::MAX`.
pub(crate) fn is_null_prevout(prevout: &TransparentOutPointBytes) -> bool {
    zcash_transparent::bundle::OutPoint::from(*prevout) == zcash_transparent::bundle::OutPoint::NULL
}

/// Convert a transparent input's wire fields into a Zebra `transparent::Input`.
///
/// Coinbase inputs are detected by checking for the null prevout.
pub(crate) fn input_from_bytes(
    input: TransparentInput<'_>,
) -> Result<transparent::Input, SerializationError> {
    if is_null_prevout(input.prevout) {
        // Coinbase input: the script_sig contains the encoded height + miner data.
        //
        // The genesis coinbase predates BIP-34, so its script has no height prefix and must be
        // special-cased, exactly as `Input::zcash_deserialize` does. Parsing it as a height push
        // would otherwise yield a bogus height instead of `Height::MIN`.
        let (height, data) =
            if input.script_sig == crate::transparent::serialize::GENESIS_COINBASE_SCRIPT_SIG {
                (
                    block::Height::MIN,
                    crate::transparent::serialize::GENESIS_COINBASE_SCRIPT_SIG.to_vec(),
                )
            } else {
                crate::transparent::serialize::parse_coinbase_height(input.script_sig)?
            };
        Ok(transparent::Input::Coinbase {
            height,
            data,
            sequence: input.sequence,
        })
    } else {
        Ok(transparent::Input::PrevOut {
            outpoint: outpoint_from_bytes(input.prevout),
            unlock_script: Script::new(input.script_sig),
            sequence: input.sequence,
        })
    }
}

/// Prevout wire fields → Zebra `transparent::OutPoint`
pub(crate) fn outpoint_from_bytes(prevout: &TransparentOutPointBytes) -> OutPoint {
    OutPoint {
        hash: transaction::Hash(*prevout.hash().as_ref()),
        index: prevout.index(),
    }
}

/// Convert a Zebra `transparent::Input` into a librustzcash `TxIn<Authorized>`.
#[cfg(any(test, feature = "proptest-impl"))]
pub fn input_to_txin(
    input: &transparent::Input,
) -> zcash_transparent::bundle::TxIn<zcash_transparent::bundle::Authorized> {
    match input {
        transparent::Input::PrevOut {
            outpoint,
            unlock_script,
            sequence,
        } => {
            let zp_outpoint =
                zcash_transparent::bundle::OutPoint::new(outpoint.hash.0, outpoint.index);
            zcash_transparent::bundle::TxIn::from_parts(
                zp_outpoint,
                zcash_transparent::address::Script(zcash_script::script::Code(
                    unlock_script.as_raw_bytes().to_vec(),
                )),
                *sequence,
            )
        }
        transparent::Input::Coinbase { sequence, .. } => {
            // Reconstruct the full script_sig (encoded height followed by the miner data),
            // matching the wire format. `coinbase_script` handles the genesis special case, and
            // only returns `None` for a hand-built genesis-height input whose data is not the
            // genesis coinbase, which cannot come from a deserialized transaction.
            let script_bytes = input
                .coinbase_script()
                .expect("coinbase_script reconstructs from a deserialized coinbase input");

            zcash_transparent::bundle::TxIn::from_parts(
                zcash_transparent::bundle::OutPoint::NULL,
                zcash_transparent::address::Script(zcash_script::script::Code(script_bytes)),
                *sequence,
            )
        }
    }
}

// ── Transparent Output ───────────────────────────────────────────────

/// Convert a transparent output's wire fields into a Zebra `transparent::Output`.
///
/// Returns an error if the value is outside the monetary range.
pub(crate) fn output_from_bytes(
    output: &TransparentOutputBytes,
) -> Result<transparent::Output, SerializationError> {
    Ok(transparent::Output {
        value: Amount::try_from(output.value().to_i64())
            .map_err(|_| SerializationError::Parse("transparent output value out of range"))?,
        lock_script: Script::new(output.script_pubkey().as_bytes()),
    })
}

/// Post-quantum output wire fields → Zebra `transparent::PqOutput` (error = value out of range)
pub(crate) fn pq_output_from_bytes(
    output: &PqOutputBytes,
) -> Result<transparent::PqOutput, SerializationError> {
    Ok(transparent::PqOutput {
        value: Amount::try_from(output.value().to_i64())
            .map_err(|_| SerializationError::Parse("post-quantum output value out of range"))?,
        lock: transparent::PqLock {
            format: transparent::PqFormat::from_u8(output.format().to_byte()),
            scheme: transparent::PqScheme::from_u8(output.scheme().to_byte()),
            commitment: *output.commitment().as_bytes(),
        },
    })
}

/// Convert a Zebra `transparent::Output` into a librustzcash `TxOut`.
#[cfg(any(test, feature = "proptest-impl"))]
pub fn output_to_txout(output: &transparent::Output) -> zcash_transparent::bundle::TxOut<Zatoshis> {
    let zatoshis = Zatoshis::from_nonnegative_i64(output.value.into())
        .expect("Zebra Amount<NonNegative> is always a valid Zatoshis");
    zcash_transparent::bundle::TxOut::new(
        zatoshis,
        zcash_transparent::address::Script(zcash_script::script::Code(
            output.lock_script.as_raw_bytes().to_vec(),
        )),
    )
}

// ── LockTime ─────────────────────────────────────────────────────────

/// Convert a librustzcash `u32` lock_time into a Zebra `LockTime`.
///
/// Values below 500_000_000 are interpreted as block heights, values at or above
/// as Unix timestamps.
pub fn u32_to_lock_time(lock_time: u32) -> LockTime {
    // Reuse the deserialization logic which implements the same threshold check.
    use crate::serialization::ZcashDeserialize;
    let bytes = lock_time.to_le_bytes();
    LockTime::zcash_deserialize(&bytes[..]).expect("all u32 values are valid LockTimes")
}

/// Convert a Zebra `LockTime` into a `u32` for librustzcash.
#[cfg(any(test, feature = "proptest-impl"))]
pub fn lock_time_to_u32(lock_time: &LockTime) -> u32 {
    use crate::serialization::ZcashSerialize;
    let mut buf = Vec::with_capacity(4);
    lock_time
        .zcash_serialize(&mut buf)
        .expect("serializing LockTime to vec should not fail");
    u32::from_le_bytes(
        buf.try_into()
            .expect("LockTime serializes to exactly 4 bytes"),
    )
}

// ── Height ───────────────────────────────────────────────────────────

/// Convert a Zebra `block::Height` into a librustzcash `BlockHeight`.
#[cfg(any(test, feature = "proptest-impl"))]
pub fn height_to_block_height(h: block::Height) -> zcash_protocol::consensus::BlockHeight {
    h.into()
}

/// Returns an error if the height is out of the valid Zebra range.
#[cfg(any(test, feature = "proptest-impl"))]
pub fn block_height_to_height(
    bh: zcash_protocol::consensus::BlockHeight,
) -> Result<block::Height, SerializationError> {
    block::Height::try_from(bh)
        .map_err(|_| SerializationError::Parse("block height out of valid range"))
}

// ── NetworkUpgrade / BranchId ────────────────────────────────────────

/// Convert a librustzcash `BranchId` into a Zebra `NetworkUpgrade`.
///
/// Returns `None` for unknown branch IDs (e.g., `Sprout` which has branch ID 0).
pub(crate) fn branch_id_to_network_upgrade(
    branch_id: zcash_protocol::consensus::BranchId,
) -> Option<crate::parameters::NetworkUpgrade> {
    crate::parameters::NetworkUpgrade::try_from(u32::from(branch_id)).ok()
}

// ── Rebuilding transaction data ──────────────────────────────────────

/// The transparent bundle of an authorized transaction.
pub(crate) type TransparentBundle =
    zcash_transparent::bundle::Bundle<zcash_transparent::bundle::Authorized, Zatoshis>;

/// The Sapling bundle of an authorized transaction.
pub(crate) type SaplingBundle =
    sapling_crypto::Bundle<sapling_crypto::bundle::Authorized, zcash_protocol::value::ZatBalance>;

/// An Orchard-shaped bundle of an authorized transaction, used by both the Orchard and
/// Ironwood pools.
pub(crate) type OrchardBundle =
    orchard::Bundle<orchard::bundle::Authorized, zcash_protocol::value::ZatBalance>;

/// Parts of a transaction that the test helpers replace when they rebuild it
#[cfg(any(test, feature = "proptest-impl"))]
pub(crate) struct TransactionParts {
    pub branch_id: zcash_protocol::consensus::BranchId,
    pub expiry_height: zcash_protocol::consensus::BlockHeight,
    pub transparent: Option<TransparentBundle>,
    pub sapling: Option<SaplingBundle>,
    pub orchard: Option<OrchardBundle>,
}

/// Builds [`TransactionData`] from its parts, routing v6 transactions through
/// [`TransactionData::from_parts_v6`].
///
/// Use this instead of [`TransactionData::from_parts`] whenever an existing transaction is being
/// rebuilt. `from_parts` hard-codes `ironwood_bundle: None`, so rebuilding a v6 transaction
/// through it silently drops the Ironwood bundle. That changes the transaction ID, and if the
/// result reaches the verifier it also skips the Ironwood proof check, because the verifier only
/// queues that check when the bundle is present.
///
/// Taking `ironwood_bundle` as a required argument is the point: the compiler will not let a
/// caller forget to carry it across. This is the only place the version dispatch is made.
///
/// [`TransactionData`]: zcash_primitives::transaction::TransactionData
/// [`TransactionData::from_parts`]: zcash_primitives::transaction::TransactionData::from_parts
/// [`TransactionData::from_parts_v6`]: zcash_primitives::transaction::TransactionData::from_parts_v6
#[allow(clippy::too_many_arguments)]
pub(crate) fn transaction_data_from_parts(
    version: zp_tx::TxVersion,
    branch_id: zcash_protocol::consensus::BranchId,
    lock_time: u32,
    expiry_height: zcash_protocol::consensus::BlockHeight,
    transparent_bundle: Option<TransparentBundle>,
    sprout_bundle: Option<zp_tx::components::sprout::Bundle>,
    sapling_bundle: Option<SaplingBundle>,
    orchard_bundle: Option<OrchardBundle>,
    ironwood_bundle: Option<OrchardBundle>,
) -> zp_tx::TransactionData<zp_tx::Authorized> {
    if version == zp_tx::TxVersion::V6 {
        // v6 has no Sprout component, so `sprout_bundle` is intentionally dropped here.
        zp_tx::TransactionData::from_parts_v6(
            branch_id,
            lock_time,
            expiry_height,
            transparent_bundle,
            sapling_bundle,
            orchard_bundle,
            ironwood_bundle,
        )
    } else {
        debug_assert!(
            version != zp_tx::TxVersion::V7 && ironwood_bundle.is_none(),
            "only v6 and v7 transactions have an Ironwood bundle, and these parts can't make a v7",
        );

        zp_tx::TransactionData::from_parts(
            version,
            branch_id,
            lock_time,
            expiry_height,
            transparent_bundle,
            sprout_bundle,
            sapling_bundle,
            orchard_bundle,
        )
        .expect("only v7 needs explicit value pool accounting")
    }
}

/// Rebuilds `data` with a different branch ID, expiry height, transparent bundle, Sapling bundle
/// and Orchard bundle, keeping its other parts.
///
/// Unlike [`transaction_data_from_parts`], this also rebuilds a v7 transaction: it keeps the
/// stated value pool deltas, the coinbase bundle and the retained bundles. The deltas are kept
/// as stated, so a new transparent, Sapling or Orchard bundle can leave them unbalanced.
#[cfg(any(test, feature = "proptest-impl"))]
pub(crate) fn rebuild_transaction_data(
    data: &zp_tx::TransactionData<zp_tx::Authorized>,
    branch_id: zcash_protocol::consensus::BranchId,
    expiry_height: zcash_protocol::consensus::BlockHeight,
    transparent_bundle: Option<TransparentBundle>,
    sapling_bundle: Option<SaplingBundle>,
    orchard_bundle: Option<OrchardBundle>,
) -> zp_tx::TransactionData<zp_tx::Authorized> {
    if data.version() == zp_tx::TxVersion::V7 {
        return zp_tx::TransactionData::from_parts_with_value_pool_deltas(
            data.version(),
            branch_id,
            data.lock_time(),
            expiry_height,
            data.value_pool_deltas().clone(),
            transparent_bundle,
            data.sprout_bundle().cloned(),
            sapling_bundle,
            orchard_bundle,
            data.ironwood_bundle().cloned(),
            data.coinbase_bundle().cloned(),
            data.uninterpreted_bundles().clone(),
        )
        .expect("the parts of a valid v7 transaction stay consistent when a bundle is replaced");
    }

    transaction_data_from_parts(
        data.version(),
        branch_id,
        data.lock_time(),
        expiry_height,
        transparent_bundle,
        data.sprout_bundle().cloned(),
        sapling_bundle,
        orchard_bundle,
        data.ironwood_bundle().cloned(),
    )
}
