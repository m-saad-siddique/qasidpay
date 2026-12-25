// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title Operated - minimal role-based access for QasidChain contracts.
/// @notice The deployer is the owner. Only accounts granted the OPERATOR role
///         (the QasidPay relayer key) may write. The network itself is
///         permissioned too (account allowlist), so this is defence in depth.
abstract contract Operated {
    address public owner;
    address public pendingOwner;
    mapping(address => bool) public isOperator;

    event OperatorGranted(address indexed account);
    event OperatorRevoked(address indexed account);
    event OwnershipTransferStarted(address indexed from, address indexed to);
    event OwnershipTransferred(address indexed from, address indexed to);

    error NotOwner();
    error NotOperator();
    error ZeroAddress();

    constructor() {
        owner = msg.sender;
        isOperator[msg.sender] = true;
        emit OwnershipTransferred(address(0), msg.sender);
        emit OperatorGranted(msg.sender);
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier onlyOperator() {
        if (!isOperator[msg.sender]) revert NotOperator();
        _;
    }

    function grantOperator(address account) external onlyOwner {
        if (account == address(0)) revert ZeroAddress();
        isOperator[account] = true;
        emit OperatorGranted(account);
    }

    function revokeOperator(address account) external onlyOwner {
        isOperator[account] = false;
        emit OperatorRevoked(account);
    }

    /// Two-step ownership transfer: the new owner must accept (no typo lock-out).
    function transferOwnership(address to) external onlyOwner {
        if (to == address(0)) revert ZeroAddress();
        pendingOwner = to;
        emit OwnershipTransferStarted(owner, to);
    }

    function acceptOwnership() external {
        if (msg.sender != pendingOwner) revert NotOwner();
        emit OwnershipTransferred(owner, msg.sender);
        owner = msg.sender;
        pendingOwner = address(0);
    }
}
