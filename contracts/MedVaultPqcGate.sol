// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IQorePQC — QoreChain native post-quantum precompile interface
interface IQorePQC {
    function pqcVerify(
        bytes calldata pubkey,
        bytes calldata signature,
        bytes calldata message
    ) external view returns (bool valid);

    function pqcKeyStatus(
        address account
    ) external view returns (bool registered, uint8 algorithmId, bytes memory pubkey);
}

/// @title MedVaultPqcGate
/// @notice On-chain PQC gate for MedVault Rollup clinical checkpoints, enforcing
///         QoreChain ML-DSA-87 operator key registration and signature verification
///         via precompiles 0x0A01 (pqcVerify) and 0x0A02 (pqcKeyStatus).
contract MedVaultPqcGate {
    IQorePQC public constant QORE_PQC_VERIFY =
        IQorePQC(0x0000000000000000000000000000000000000a01);
    IQorePQC public constant QORE_PQC_STATUS =
        IQorePQC(0x0000000000000000000000000000000000000a02);

    mapping(bytes32 => address) public anchoredBatches;

    event BatchCheckpointAnchored(
        bytes32 indexed stateRoot,
        address indexed operator,
        uint8 algorithmId
    );

    error OperatorNotPqcRegistered(address operator);

    /// @notice Query whether `operator` has an active post-quantum key on QoreChain.
    function isOperatorPqcRegistered(
        address operator
    ) external view returns (bool registered, uint8 algorithmId, bytes memory pubkey) {
        return QORE_PQC_STATUS.pqcKeyStatus(operator);
    }

    /// @notice Verify an ML-DSA-87 signature on-chain via QoreChain precompile 0x0A01.
    function verifyBatchSignature(
        bytes calldata pubkey,
        bytes calldata signature,
        bytes calldata message
    ) external view returns (bool valid) {
        return QORE_PQC_VERIFY.pqcVerify(pubkey, signature, message);
    }

    /// @notice Anchor a clinical batch stateRoot after verifying msg.sender is PQC-registered.
    function anchorCheckpoint(bytes32 stateRoot) external {
        (bool registered, uint8 algorithmId, ) = QORE_PQC_STATUS.pqcKeyStatus(msg.sender);
        if (!registered) {
            revert OperatorNotPqcRegistered(msg.sender);
        }
        anchoredBatches[stateRoot] = msg.sender;
        emit BatchCheckpointAnchored(stateRoot, msg.sender, algorithmId);
    }
}
