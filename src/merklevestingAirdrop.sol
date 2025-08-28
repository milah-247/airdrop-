// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Multi-round Merkle Airdrop / Vesting contract.
/// - Supports multiple rounds/tranches, each with its own merkle root.
/// - Users can claim from any round (tracked per round to avoid double-claim in a round).
/// - Useful for multi-stage airdrops, vesting tranches, or repeated distribution rounds.
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/security/Pausable.sol";
import "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";

contract MerkleVestingAirdrop is Ownable, Pausable {
    using SafeERC20 for IERC20;

    IERC20 public immutable token;

    // roundId => merkleRoot
    mapping(uint256 => bytes32) public merkleRootOf;

    // roundId => (user => claimed)
    mapping(uint256 => mapping(address => bool)) public claimed;

    event Claimed(uint256 indexed roundId, address indexed user, uint256 amount);
    event RoundRootSet(uint256 indexed roundId, bytes32 root);
    event TokensRecovered(address indexed to, uint256 amount);
    event Funded(address indexed from, uint256 amount);

    constructor(address tokenAddress) {
        require(tokenAddress != address(0), "Invalid token");
        token = IERC20(tokenAddress);
    }

    /// @notice Fund the contract
    function fund(uint256 amount) external {
        require(amount > 0, "Amount zero");
        token.safeTransferFrom(msg.sender, address(this), amount);
        emit Funded(msg.sender, amount);
    }

    /// @notice Owner sets merkle root for a round. Can be updated if needed.
    function setRoundRoot(uint256 roundId, bytes32 root) external onlyOwner {
        merkleRootOf[roundId] = root;
        emit RoundRootSet(roundId, root);
    }

    /// @notice Claim from a specific round.
    /// `amount` is expressed in token's smallest units.
    function claim(uint256 roundId, uint256 amount, bytes32[] calldata proof) external whenNotPaused {
        require(!claimed[roundId][msg.sender], "Already claimed this round");
        require(amount > 0, "Zero amount");

        bytes32 root = merkleRootOf[roundId];
        require(root != bytes32(0), "Round not configured");

        bytes32 leaf = keccak256(abi.encodePacked(msg.sender, amount));
        require(MerkleProof.verify(proof, root, leaf), "Invalid proof");

        claimed[roundId][msg.sender] = true;
        token.safeTransfer(msg.sender, amount);

        emit Claimed(roundId, msg.sender, amount);
    }

    /// @notice Recover tokens (e.g., leftovers after all rounds completed).
    function recoverTokens(address to, uint256 amount) external onlyOwner {
        require(to != address(0), "Invalid to");
        token.safeTransfer(to, amount);
        emit TokensRecovered(to, amount);
    }

    /// @notice Pause/unpause
    function pause() external onlyOwner {
        _pause();
    }
    function unpause() external onlyOwner {
        _unpause();
    }

    /// @notice View helper to verify claim off-chain
    function verifyClaim(uint256 roundId, address who, uint256 amount, bytes32[] calldata proof) external view returns (bool) {
        bytes32 root = merkleRootOf[roundId];
        if (root == bytes32(0)) return false;
        bytes32 leaf = keccak256(abi.encodePacked(who, amount));
        return MerkleProof.verify(proof, root, leaf);
    }
}
