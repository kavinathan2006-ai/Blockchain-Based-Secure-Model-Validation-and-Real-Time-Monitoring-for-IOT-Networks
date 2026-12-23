// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title ModelRegistry
 * @dev Manages one-time IoT device registration, signed model update submissions,
 *      validation audit outcomes, and global model checkpoints for Federated Learning.
 */
contract ModelRegistry {
    address public owner;

    struct Device {
        string deviceId;
        address deviceAddress;
        string publicKeyPem;
        bool isRegistered;
        uint256 registeredAt;
    }

    struct ModelUpdate {
        uint256 updateId;
        string deviceId;
        address submitter;
        uint256 round;
        string ipfsCid;
        bytes32 sha256Hash;
        bytes signature;
        uint256 timestamp;
        bool validated;
        bool verified;
        bool accepted;
        string statusReason;
    }

    struct GlobalModelRecord {
        uint256 round;
        string ipfsCid;
        bytes32 sha256Hash;
        uint256 acceptedCount;
        uint256 rejectedCount;
        uint256 accuracyBps; // e.g., 9931 = 99.31%
        uint256 f1Bps;       // e.g., 9738 = 97.38%
        uint256 timestamp;
    }

    mapping(string => Device) private devices;
    string[] private deviceIds;

    ModelUpdate[] private updates;
    mapping(uint256 => mapping(string => bool)) private submittedInRound;

    GlobalModelRecord[] private globalModels;

    event DeviceRegistered(string indexed deviceIdHash, string deviceId, address indexed deviceAddress, uint256 timestamp);
    event ModelUpdateSubmitted(uint256 indexed updateId, string deviceId, uint256 indexed round, string ipfsCid, bytes32 sha256Hash, uint256 timestamp);
    event ModelUpdateValidated(uint256 indexed updateId, string deviceId, uint256 indexed round, bool verified, bool accepted, string statusReason);
    event GlobalModelRecorded(uint256 indexed round, string ipfsCid, bytes32 sha256Hash, uint256 acceptedCount, uint256 rejectedCount, uint256 accuracyBps, uint256 f1Bps);

    modifier onlyOwner() {
        require(msg.sender == owner, "Only aggregator/owner can perform this action");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    /**
     * @dev One-time registration of an IoT device with its public key.
     */
    function registerDevice(string calldata deviceId, string calldata publicKeyPem) external {
        require(bytes(deviceId).length > 0, "Device ID required");
        require(bytes(publicKeyPem).length > 0, "Public key required");
        require(!devices[deviceId].isRegistered, "Device already registered");

        devices[deviceId] = Device({
            deviceId: deviceId,
            deviceAddress: msg.sender,
            publicKeyPem: publicKeyPem,
            isRegistered: true,
            registeredAt: block.timestamp
        });
        deviceIds.push(deviceId);

        emit DeviceRegistered(deviceId, deviceId, msg.sender, block.timestamp);
    }

    /**
     * @dev Submit an off-chain IPFS model update along with its SHA-256 hash and digital signature.
     */
    function submitModelUpdate(
        string calldata deviceId,
        uint256 round,
        string calldata ipfsCid,
        bytes32 sha256Hash,
        bytes calldata signature
    ) external returns (uint256) {
        Device storage dev = devices[deviceId];
        require(dev.isRegistered, "Device is not registered");
        require(dev.deviceAddress == msg.sender, "Sender address does not match registered device");
        require(bytes(ipfsCid).length > 0, "IPFS CID required");
        require(sha256Hash != bytes32(0), "SHA-256 hash required");
        require(signature.length > 0, "Digital signature required");
        require(!submittedInRound[round][deviceId], "Device already submitted for this round");

        uint256 updateId = updates.length;
        updates.push(
            ModelUpdate({
                updateId: updateId,
                deviceId: deviceId,
                submitter: msg.sender,
                round: round,
                ipfsCid: ipfsCid,
                sha256Hash: sha256Hash,
                signature: signature,
                timestamp: block.timestamp,
                validated: false,
                verified: false,
                accepted: false,
                statusReason: "PENDING"
            })
        );
        submittedInRound[round][deviceId] = true;

        emit ModelUpdateSubmitted(updateId, deviceId, round, ipfsCid, sha256Hash, block.timestamp);
        return updateId;
    }

    /**
     * @dev Record the aggregator's cryptographic verification & model quality validation outcome.
     */
    function recordValidationResult(
        uint256 updateId,
        bool verified,
        bool accepted,
        string calldata statusReason
    ) external onlyOwner {
        require(updateId < updates.length, "Invalid updateId");
        ModelUpdate storage upd = updates[updateId];
        upd.validated = true;
        upd.verified = verified;
        upd.accepted = accepted;
        upd.statusReason = statusReason;

        emit ModelUpdateValidated(updateId, upd.deviceId, upd.round, verified, accepted, statusReason);
    }

    /**
     * @dev Record an aggregated global model checkpoint on-chain.
     */
    function recordGlobalModel(
        uint256 round,
        string calldata ipfsCid,
        bytes32 sha256Hash,
        uint256 acceptedCount,
        uint256 rejectedCount,
        uint256 accuracyBps,
        uint256 f1Bps
    ) external onlyOwner {
        globalModels.push(
            GlobalModelRecord({
                round: round,
                ipfsCid: ipfsCid,
                sha256Hash: sha256Hash,
                acceptedCount: acceptedCount,
                rejectedCount: rejectedCount,
                accuracyBps: accuracyBps,
                f1Bps: f1Bps,
                timestamp: block.timestamp
            })
        );

        emit GlobalModelRecorded(round, ipfsCid, sha256Hash, acceptedCount, rejectedCount, accuracyBps, f1Bps);
    }

    function getDevice(string calldata deviceId) external view returns (Device memory) {
        return devices[deviceId];
    }

    function isDeviceRegistered(string calldata deviceId) external view returns (bool) {
        return devices[deviceId].isRegistered;
    }

    function getRegisteredDeviceIds() external view returns (string[] memory) {
        return deviceIds;
    }

    function getUpdatesCount() external view returns (uint256) {
        return updates.length;
    }

    function getUpdate(uint256 updateId) external view returns (ModelUpdate memory) {
        require(updateId < updates.length, "Invalid updateId");
        return updates[updateId];
    }

    function getGlobalRoundsCount() external view returns (uint256) {
        return globalModels.length;
    }

    function getGlobalModel(uint256 index) external view returns (GlobalModelRecord memory) {
        require(index < globalModels.length, "Invalid index");
        return globalModels[index];
    }
}
