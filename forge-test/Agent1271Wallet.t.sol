// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Agent1271Wallet} from "../contracts/Agent1271Wallet.sol";

contract Agent1271WalletTest is Test {
    uint256 internal constant OWNER_KEY = 0xA11CE;
    Agent1271Wallet internal wallet;
    address internal owner;

    function setUp() public {
        owner = vm.addr(OWNER_KEY);
        wallet = new Agent1271Wallet(owner);
    }

    function test_ownerSignatureReturnsMagic() public view {
        bytes32 digest = keccak256("receipt");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, digest);
        bytes memory signature = abi.encodePacked(r, s, v);
        assertEq(wallet.isValidSignature(digest, signature), bytes4(0x1626ba7e));
    }

    function test_wrongSignerIsRejected() public view {
        bytes32 digest = keccak256("receipt");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(0xB0B, digest);
        bytes memory signature = abi.encodePacked(r, s, v);
        assertEq(wallet.isValidSignature(digest, signature), bytes4(0xffffffff));
    }

    function test_shortSignatureIsRejected() public view {
        assertEq(wallet.isValidSignature(keccak256("receipt"), hex"1234"), bytes4(0xffffffff));
    }

    function testFuzz_nonOwnerNeverReturnsMagic(uint256 key, bytes32 digest) public view {
        key = bound(key, 1, type(uint128).max);
        vm.assume(vm.addr(key) != owner);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        bytes memory signature = abi.encodePacked(r, s, v);
        assertEq(wallet.isValidSignature(digest, signature), bytes4(0xffffffff));
    }

    function testFuzz_ownerSignatureAlwaysReturnsMagic(bytes32 digest) public view {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, digest);
        bytes memory signature = abi.encodePacked(r, s, v);
        assertEq(wallet.isValidSignature(digest, signature), bytes4(0x1626ba7e));
    }
}

contract WalletHandler is Test {
    Agent1271Wallet public wallet;
    address public owner;
    bool public sawMagicFromNonOwner;

    constructor(Agent1271Wallet wallet_, address owner_) {
        wallet = wallet_;
        owner = owner_;
    }

    function check(bytes32 digest, uint256 key) external {
        key = bound(key, 1, type(uint128).max);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        bytes4 result = wallet.isValidSignature(digest, abi.encodePacked(r, s, v));
        if (result == 0x1626ba7e && vm.addr(key) != owner) sawMagicFromNonOwner = true;
        if (result == 0x1626ba7e) assertEq(vm.addr(key), owner);
    }
}

contract Agent1271WalletInvariant is Test {
    Agent1271Wallet internal wallet;
    WalletHandler internal handler;
    address internal owner;

    function setUp() public {
        owner = vm.addr(0xA11CE);
        wallet = new Agent1271Wallet(owner);
        handler = new WalletHandler(wallet, owner);
        targetContract(address(handler));
    }

    function invariant_magicOnlyForOwner() public view {
        assertEq(handler.sawMagicFromNonOwner(), false);
        assertEq(wallet.owner(), owner);
    }
}
