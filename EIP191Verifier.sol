
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract EIP191Verifier {

    // EIP-191 message hash
    function getMessageHash(
        string memory message
    ) public pure returns (bytes32) {

        return keccak256(
            abi.encodePacked(
                "\x19Ethereum Signed Message:\n",
                uintToString(bytes(message).length),
                message
            )
        );
    }

    // Recover signer address from signature
    function recoverSigner(
        string memory message,
        bytes memory signature
    ) public pure returns (address) {

        require(signature.length == 65, "Invalid signature length");

        bytes32 r;
        bytes32 s;
        uint8 v;

        assembly {
            r := mload(add(signature, 32))
            s := mload(add(signature, 64))
            v := byte(0, mload(add(signature, 96)))
        }

        if (v < 27) {
            v += 27;
        }

        require(v == 27 || v == 28, "Invalid signature v");

        // Prevent signature malleability
        require(
            uint256(s) <=
            0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0,
            "Invalid signature s"
        );

        bytes32 messageHash = getMessageHash(message);

        return ecrecover(messageHash, v, r, s);
    }

    // Verify whether the expected signer signed the message
    function verify(
        address expectedSigner,
        string memory message,
        bytes memory signature
    ) public pure returns (bool) {

        return recoverSigner(message, signature) == expectedSigner;
    }

    // Convert number into decimal string
    function uintToString(
        uint256 value
    ) internal pure returns (string memory) {

        if (value == 0) {
            return "0";
        }

        uint256 temp = value;
        uint256 digits;

        while (temp != 0) {
            digits++;
            temp /= 10;
        }

        bytes memory buffer = new bytes(digits);

        while (value != 0) {
            digits--;
            buffer[digits] = bytes1(
                uint8(48 + value % 10)
            );
            value /= 10;
        }

        return string(buffer);
    }
}
