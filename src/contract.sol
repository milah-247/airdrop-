// SPDX-License-Identifier: MIT
pragma solidity ^0.8.13;

/**
 * @title SecureMerkleAirdrop
 * @notice Claim-style airdrop for ERC-20 tokens using a Merkle tree with safety hardening:
 *  - SafeERC20 for transfers
 *  - Ownable + Pausable for admin control
 *  - ReentrancyGuard + CEI pattern for reentrancy protection
 *  - Bitmap to avoid double claims
 *  - Claim window enforcement
 *
 *  Make sure your off-chain leaf creation matches the leaf() function below.
 */

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

import "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";

import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
import "@openzeppelin/contracts/security/Pausable.sol";

import "@openzeppelin/contracts/access/Ownable.sol";

contract SecureMerkleAirdrop is Ownable, Pausable, ReentrancyGuard {
    using SafeERC20 for IERC20;

    IERC20 public immutable token;
    bytes32 public immutable merkleRoot;

    // Optional claim window (0 disables)
    uint64 public immutable claimStart;
    uint64 public immutable claimEnd;

    // claimed bitmap: index => bitset
    mapping(uint256 => uint256) private claimedBitMap;

    event Claimed(uint256 indexed index, address indexed account, uint256 amount);
    event EmergencyWithdraw(address indexed to, uint256 amount);

    error AlreadyClaimed();
    error InvalidProof();
    error NotInWindow();
    error ZeroAmount();

    /**
     * @param _token ERC20 token to distribute
     * @param _merkleRoot Merkle root computed off-chain
     * @param _claimStart unix timestamp, 0 to disable
     * @param _claimEnd unix timestamp, 0 to disable
     * @dev Use a multisig/guardian as owner in production
     */
    constructor(
        IERC20 _token,
        bytes32 _merkleRoot,
        uint64 _claimStart,
        uint64 _claimEnd
    ) {
        require(address(_token) != address(0), "token=0");
        token = _token;
        merkleRoot = _merkleRoot;
        claimStart = _claimStart;
        claimEnd = _claimEnd;
    }

    // ------------------ Claim tracking ------------------

    function isClaimed(uint256 index) public view returns (bool) {
        uint256 wordIndex = index >> 5;       // index / 32
        uint256 bitIndex = index & 31;        // index % 32
        uint256 word = claimedBitMap[wordIndex];
        uint256 mask = (1 << bitIndex);
        return (word & mask) == mask;
    }

    function _setClaimed(uint256 index) private {
        uint256 wordIndex = index >> 5;
        uint256 bitIndex = index & 31;
        claimedBitMap[wordIndex] = claimedBitMap[wordIndex] | (1 << bitIndex);
    }

    // ------------------ Utilities ------------------

    /**
     * @dev Construct the leaf used to build the Merkle tree off-chain.
     * MUST match the off-chain leaf building logic exactly.
     *
     * Example off-chain (JS/node):
     * const leaf = keccak256(Buffer.from(web3.eth.abi.encodeParameters(
     *   ['uint256','address','uint256'], [index, account, amount]
     * )));
     *
     * Note: double-hashing (hashing the ABI-encoded bytes then hashing again)
     * is a recommended best practice for Merkle trees to avoid second-preimage
     * edge cases described in some libraries. OpenZeppelin's Merkle utilities
     * expect consistent leaf construction. See docs/issues. :contentReference[oaicite:4]{index=4}
     */
    function leaf(uint256 index, address account, uint256 amount) public pure returns (bytes32) {
        // We double-hash the ABI-encoded input to match many off-chain implementations.
        return keccak256(bytes.concat(keccak256(abi.encode(index, account, amount))));
    }

    // ------------------ Core: claim ------------------

    /**
     * @notice Claim allocated tokens.
     * @param index Index assigned to the claim (unique per entry)
     * @param account Recipient address (must equal msg.sender or you design otherwise)
     * @param amount Amount allocated (must match off-chain allocation)
     * @param merkleProof Sibling hashes to reconstruct the Merkle root
     *
     * Security notes:
     * - CEI pattern: checks -> effects (_setClaimed) -> interactions (safeTransfer)
     * - Uses ReentrancyGuard as extra safety
     */
    function claim(
        uint256 index,
        address account,
        uint256 amount,
        bytes32[] calldata merkleProof
    ) external whenNotPaused nonReentrant {
        // Window checks (optional)
        if ((claimStart != 0 && block.timestamp < claimStart) ||
            (claimEnd   != 0 && block.timestamp > claimEnd)) {
            revert NotInWindow();
        }

        if (amount == 0) revert ZeroAmount();

        if (isClaimed(index)) revert AlreadyClaimed();

        // Validate merkle proof
        bytes32 node = leaf(index, account, amount);
        bool ok = MerkleProof.verify(merkleProof, merkleRoot, node);
        if (!ok) revert InvalidProof();

        // Effects: mark claimed first (CEI)
        _setClaimed(index);

        // Interactions: safe transfer using OpenZeppelin SafeERC20
        token.safeTransfer(account, amount);

        emit Claimed(index, account, amount);
    }

    // ------------------ Admin / emergency ------------------

    /**
     * @notice Emergency withdraw leftover tokens to owner. Use multisig owner in production.
     * @param to recipient
     * @param amount amount to withdraw
     */
    function emergencyWithdraw(address to, uint256 amount) external onlyOwner {
        require(to != address(0), "to=0");
        token.safeTransfer(to, amount);
        emit EmergencyWithdraw(to, amount);
    }

    function pause() external onlyOwner {
        _pause();
    }
    function unpause() external onlyOwner {
        _unpause();
    }
}
