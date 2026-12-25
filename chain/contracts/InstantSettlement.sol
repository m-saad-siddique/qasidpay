// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "./Operated.sol";

/// @title InstantSettlement - shared settlement receipts for QasidPay merchants.
/// @notice The money moves in the Postgres double-entry ledger (the legal book).
///         This contract is the shared, final, tamper-evident RECEIPT layer:
///         each settlement leg is written once, keyed by the SHA-256 of its
///         ledger reference, and is final as soon as its block is (QBFT gives
///         immediate finality - no confirmations to wait for, no reorgs).
///
///         Idempotent by reference: re-sending the same record is a no-op
///         (emits SettlementDuplicate). Sending a DIFFERENT record under an
///         existing reference reverts - that would be a forged receipt.
///         No customer data on-chain: merchants appear as a salted hash.
contract InstantSettlement is Operated {
    uint8 public constant KIND_INSTANT = 0;   // payment settled to merchant at once
    uint8 public constant KIND_REFUND = 1;    // refund clawed back from settled funds
    uint8 public constant KIND_BATCH = 2;     // daily batch payout to the merchant's bank

    struct Record {
        bytes32 merchant;      // sha256("merchant:" + public id)
        bytes32 entryHash;     // the ledger journal entry hash (sha256)
        uint128 amountMinor;   // paisa, integer, never floating point
        uint64 ledgerTime;     // unix ms the ledger entry was written
        uint64 recordedAt;     // chain block timestamp
        uint8 mode;            // 0 test, 1 live
        uint8 kind;
    }

    mapping(bytes32 => Record) private records;
    mapping(bytes32 => mapping(uint8 => uint256)) public settledTotal;   // merchant => mode => paisa
    mapping(bytes32 => mapping(uint8 => uint256)) public refundedTotal;
    uint256 public recordCount;

    event SettlementRecorded(
        bytes32 indexed ref,
        bytes32 indexed merchant,
        uint8 indexed kind,
        uint8 mode,
        uint128 amountMinor,
        bytes32 entryHash,
        uint64 ledgerTime
    );
    event SettlementDuplicate(bytes32 indexed ref);

    error BadMode(uint8 mode);
    error BadKind(uint8 kind);
    error ZeroAmount();
    error ConflictingRecord(bytes32 ref);

    /// One settlement leg as sent by the relayer.
    struct Leg {
        bytes32 ref;           // sha256 of the ledger reference, e.g. "settle:instant:pi_..."
        bytes32 merchant;
        uint128 amountMinor;
        uint8 mode;
        uint8 kind;
        bytes32 entryHash;
        uint64 ledgerTime;
    }

    function record(Leg calldata leg) external onlyOperator returns (bool created) {
        return _record(leg);
    }

    /// Micro-batch: many legs in one transaction (one signature, one block slot).
    function recordBatch(Leg[] calldata legs) external onlyOperator returns (uint256 created) {
        for (uint256 i = 0; i < legs.length; i++) {
            if (_record(legs[i])) created++;
        }
    }

    function getRecord(bytes32 ref) external view returns (Record memory) {
        return records[ref];
    }

    function _record(Leg calldata l) private returns (bool) {
        if (l.mode > 1) revert BadMode(l.mode);
        if (l.kind > KIND_BATCH) revert BadKind(l.kind);
        if (l.amountMinor == 0) revert ZeroAmount();
        Record storage r = records[l.ref];
        if (r.recordedAt != 0) {
            if (r.merchant != l.merchant || r.amountMinor != l.amountMinor || r.mode != l.mode
                || r.kind != l.kind || r.entryHash != l.entryHash) revert ConflictingRecord(l.ref);
            emit SettlementDuplicate(l.ref);
            return false;
        }
        records[l.ref] = Record(l.merchant, l.entryHash, l.amountMinor, l.ledgerTime, uint64(block.timestamp), l.mode, l.kind);
        if (l.kind == KIND_REFUND) refundedTotal[l.merchant][l.mode] += l.amountMinor;
        else settledTotal[l.merchant][l.mode] += l.amountMinor;
        recordCount += 1;
        emit SettlementRecorded(l.ref, l.merchant, l.kind, l.mode, l.amountMinor, l.entryHash, l.ledgerTime);
        return true;
    }
}
