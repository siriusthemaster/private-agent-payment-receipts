// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title Agent1271Wallet
/// @notice Local test fixture. An ERC-1271 wallet whose owner is a single EOA.
///         Not a production account and not part of the settlement path.
contract Agent1271Wallet {
    address public immutable owner;

    error ZeroOwner();

    constructor(address owner_) {
        if (owner_ == address(0)) revert ZeroOwner();
        owner = owner_;
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (signature.length != 65) return 0xffffffff;
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }
        if (v < 27) v += 27;
        if (v != 27 && v != 28) return 0xffffffff;
        if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) return 0xffffffff;
        address recovered = ecrecover(hash, v, r, s);
        if (recovered != address(0) && recovered == owner) return 0x1626ba7e;
        return 0xffffffff;
    }
}
