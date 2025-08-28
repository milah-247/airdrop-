// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Single-round Merkle Airdrop contract (claim-based).
/// - Owner sets merkleRoot and funds the contract with the ERC20 token.
/// - Users call `claim(amount, proof)` to receive their allocation.
/// - Uses SafeERC20 to handle non-standard ERC20s.
/// - Owner can pause/unpause, update the root, recover leftover tokens.
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/security/Pausable.sol";
import "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";

contract MerkleAirdrop is Ownable, Pausable {
    using SafeERC20 for IERC20;

    IERC20 public immutable token;
    bytes32 public merkleRoot;

    // tracks claims per address
    mapping(address => bool) public hasClaimed;

    event Claimed(address indexed user, uint256 amount);
    event MerkleRootUpdated(bytes32 indexed newRoot);
    event TokensRecovered(address indexed to, uint256 amount);
    event Funded(address indexed from, uint256 amount);

    constructor(address tokenAddress, bytes32 initialRoot) {
        require(tokenAddress != address(0), "Invalid token");
        token = IERC20(tokenAddress);
        merkleRoot = initialRoot;
    }

    /// @notice Fund the contract by transferring tokens to it (convenience).
    /// @dev Caller must `approve` the contract beforehand or transfer tokens directly.
    function fund(uint256 amount) external {
        require(amount > 0, "Amount zero");
        token.safeTransferFrom(msg.sender, address(this), amount);
        emit Funded(msg.sender, amount);
    }

    /// @notice Claim tokens given a Merkle proof and amount (amount in token's smallest unit).
    function claim(uint256 amount, bytes32[] calldata proof) external whenNotPaused {
        require(!hasClaimed[msg.sender], "Already claimed");
        require(amount > 0, "Zero amount");

        // reconstruct leaf and verify
        bytes32 leaf = keccak256(abi.encodePacked(msg.sender, amount));
        require(MerkleProof.verify(proof, merkleRoot, leaf), "Invalid proof");

        // mark claimed then transfer (prevents reentrancy issues)
        hasClaimed[msg.sender] = true;
        token.safeTransfer(msg.sender, amount);

        emit Claimed(msg.sender, amount);
    }

    /// @notice Owner updates merkle root (e.g., new airdrop round).
    function updateMerkleRoot(bytes32 newRoot) external onlyOwner {
        merkleRoot = newRoot;
        emit MerkleRootUpdated(newRoot);
    }

    /// @notice Owner recovers any ERC20 tokens from contract (except if you want to restrict).
    function recoverTokens(address to, uint256 amount) external onlyOwner {
        require(to != address(0), "Invalid to");
        token.safeTransfer(to, amount);
        emit TokensRecovered(to, amount);
    }

    /// @notice Pause/unpause the contract
    function pause() external onlyOwner {
        _pause();
    }
    function unpause() external onlyOwner {
        _unpause();
    }

    /// @notice View helper: check proof off-chain (no gas)
    function verifyClaim(address who, uint256 amount, bytes32[] calldata proof) external view returns (bool) {
        bytes32 leaf = keccak256(abi.encodePacked(who, amount));
        return MerkleProof.verify(proof, merkleRoot, leaf);
    }
}
