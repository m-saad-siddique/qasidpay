// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "./Operated.sol";

/// @title LedgerAnchor - notarises every sealed QasidPay ledger block.
/// @notice Postgres stays the legal book of record. Every few seconds the app
///         seals new journal entries into a SHA-256 Merkle block; this contract
///         stores that block's hash on a shared, replicated, append-only chain.
///         Afterwards nobody - not even a DBA with superuser rights - can edit
///         history without the mismatch being provable from 4 independent nodes.
///
///         Rules enforced on-chain (per mode: 0 = test book, 1 = live book):
///           * heights are contiguous: height must be latest + 1 (no gaps)
///           * no duplicates / no rewrites: a height can be written once
///           * links: prevHash must equal the stored hash of height - 1
contract LedgerAnchor is Operated {
    struct Anchor {
        bytes32 blockHash;
        bytes32 prevHash;
        bytes32 merkleRoot;
        uint32 entriesCount;
        uint64 sealedAt;    // unix seconds the DB sealed the block
        uint64 anchoredAt;  // chain block timestamp
    }

    mapping(uint8 => uint64) public latestHeight;
    mapping(uint8 => mapping(uint64 => Anchor)) private anchors;
    uint256 public totalAnchors;

    event BlockAnchored(
        uint8 indexed mode,
        uint64 indexed height,
        bytes32 indexed blockHash,
        bytes32 prevHash,
        bytes32 merkleRoot,
        uint32 entriesCount,
        uint64 sealedAt
    );

    error BadMode(uint8 mode);
    error HeightOutOfOrder(uint8 mode, uint64 expected, uint64 got);
    error PrevHashMismatch(uint8 mode, uint64 height);
    error EmptyHash();

    function anchor(
        uint8 mode,
        uint64 height,
        bytes32 blockHash,
        bytes32 prevHash,
        bytes32 merkleRoot,
        uint32 entriesCount,
        uint64 sealedAt
    ) external onlyOperator {
        if (mode > 1) revert BadMode(mode);
        if (blockHash == bytes32(0)) revert EmptyHash();
        uint64 expected = latestHeight[mode] + 1;
        if (height != expected) revert HeightOutOfOrder(mode, expected, height);
        // genesis block links to 0x00..00, every other block to its predecessor
        bytes32 wantPrev = height == 1 ? bytes32(0) : anchors[mode][height - 1].blockHash;
        if (prevHash != wantPrev) revert PrevHashMismatch(mode, height);

        anchors[mode][height] = Anchor(blockHash, prevHash, merkleRoot, entriesCount, sealedAt, uint64(block.timestamp));
        latestHeight[mode] = height;
        totalAnchors += 1;
        emit BlockAnchored(mode, height, blockHash, prevHash, merkleRoot, entriesCount, sealedAt);
    }

    function getAnchor(uint8 mode, uint64 height) external view returns (Anchor memory) {
        return anchors[mode][height];
    }

    /// Cheap integrity probe used by the app's verifier: true if the stored hash matches.
    function isAnchored(uint8 mode, uint64 height, bytes32 blockHash) external view returns (bool) {
        return blockHash != bytes32(0) && anchors[mode][height].blockHash == blockHash;
    }
}
